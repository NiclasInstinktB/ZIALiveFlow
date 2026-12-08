"""Top Talker on several cores: one worker process per session and feed.

The main process reads the feeds like before, splits the lines for the live flow and the
diagnostics, and additionally hands the whole blocks of lines to the workers (stdin, see
``worker.py``). The counting happens over there, with exactly the same Talker code as
before. A query goes to every worker of the session, the partial results get merged
here (``finish_query``), and only then ranked.

If a worker cant keep up, ingest brakes: above ``_HIGH_WATER`` of backlog the feed
connection waits until the worker has caught up. Nothing gets lost that way, but the
live flow and the log API lag behind for that feed meanwhile, and NSS backs up.
Braking for a bit is no big deal (NSS likes to deliver in bursts, a few minutes of delay
bother nobody). It only gets shown and logged as overload when the feed waited more than
``_OVERLOAD_AFTER`` in total within the last ``_STALL_WINDOW`` seconds. Then the server
really cant keep up anymore (``overload()``).
"""
from __future__ import annotations

import asyncio
import pickle
import sys
import time
from collections import deque

from backend.config import PROJECT_ROOT, settings
from backend.logging_config import get_logger
from backend.toptalk.aggregator import DIMENSIONS, finish_many, finish_query
from backend.toptalk.worker import HEADER, SETTINGS_KEYS

log = get_logger("toptalk.workers")

# this much may be in flight per worker before ingest waits. soaks up short spikes (a fat
# query in the worker, NSS catching up after a reconnect) without braking right away
_HIGH_WATER = 64 * 1024 * 1024
# overload means: braked for more than 2 minutes in total within the last 5. short bursts
# after an NSS reconnect or a slow feed never get there
_STALL_WINDOW = 300.0
_OVERLOAD_AFTER = 120.0
# a query queues up behind the backlog, with 64 MB that can take a while. after this the
# worker counts as hung and the session as broken
_QUERY_TIMEOUT = 120.0
_LOG_EVERY = 60.0


class WorkerError(RuntimeError):
    """A worker is gone or answered garbage, the session stops collecting."""


def _settings_now() -> dict:
    return {k: getattr(settings, k) for k in SETTINGS_KEYS}


def _head(kind: bytes, payload: bytes) -> bytes:
    return HEADER.pack(kind, len(payload))


class WorkerTalker:
    """Looks like a Talker to sessions.py and the routes, but counts in worker
    processes (one per feed)."""

    def __init__(self, source, started_at: float) -> None:
        self.source = source
        self.started_at = started_at
        self.failed = False
        self.newest: dict[str, float] = {"web": 0.0, "fw": 0.0}
        self.stall_seconds = 0.0
        self.last_stall = 0.0
        self._last_log = 0.0
        # per feed: (end, duration) of every brake inside the window, and since when it is
        # braking right now (0 = not at all). per feed because every feed lags by its own wait
        self._stalls: dict[str, deque[tuple[float, float]]] = {}
        self._stall_since: dict[str, float] = {}
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._watchers: list[asyncio.Task] = []
        self._lock = asyncio.Lock()
        self._closed = False

    # ── Start / end ───────────────────────────────────────────────
    @classmethod
    async def spawn(cls, source, feeds: list[str], now: float | None = None) -> WorkerTalker:
        t = cls(source, now if now is not None else time.time())
        init = pickle.dumps({
            "mode": source.mode, "values": list(source.values),
            "started_at": t.started_at, "settings": _settings_now(),
        })
        try:
            for feed in feeds:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable, "-m", "backend.toptalk.worker",
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    cwd=str(PROJECT_ROOT),
                )
                proc.stdin.transport.set_write_buffer_limits(high=_HIGH_WATER)
                proc.stdin.write(_head(b"I", init))
                proc.stdin.write(init)
                t._procs[feed] = proc
                t._watchers.append(asyncio.create_task(t._watch(feed, proc)))
        except BaseException:
            # also on cancel (tab closed while starting): dont leave anything half started around
            t.close()
            raise
        _alive.add(t)
        log.info("toptalk.workers_started", feeds=feeds, source=source.describe())
        return t

    async def _watch(self, feed: str, proc: asyncio.subprocess.Process) -> None:
        rc = await proc.wait()
        if not self._closed:
            self._fail(f"worker {feed} exited (code {rc})")

    def _fail(self, why: str) -> None:
        if self.failed:
            return
        self.failed = True
        active.discard(self)
        log.error("toptalk.worker_failed", reason=why[-2000:])
        self.close()

    def close(self) -> None:
        """Kill the workers. The sums are gone after that."""
        self._closed = True
        active.discard(self)
        _alive.discard(self)
        for proc in self._procs.values():
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            if proc.stdin is not None:
                # whatever is still buffered is useless now, so close without drain
                proc.stdin.transport.abort()
        # the watchers collect the exit (no zombies), after _closed they dont report anything

    async def aclose(self) -> None:
        """close() and wait until the processes are really gone (shutdown, tests)."""
        self.close()
        await asyncio.gather(*self._watchers, return_exceptions=True)
        for proc in self._procs.values():
            # private, but otherwise nobody closes the stdout pipe before the loop ends
            tr = getattr(proc, "_transport", None)
            if tr is not None:
                tr.close()
        await asyncio.sleep(0)

    # ── Lines ─────────────────────────────────────────────────────
    async def forward(self, feed: str, block: bytes) -> None:
        proc = self._procs.get(feed)
        if proc is None or self.failed:
            return
        w = proc.stdin
        # header and data with no await in between, so nothing can sneak in the middle
        w.write(_head(b"L", block))
        w.write(block)
        if w.transport.get_write_buffer_size() <= _HIGH_WATER:
            return
        t0 = time.monotonic()
        # two NSS connections on the same port can wait at the same time, for the feed
        # thats still just one delay. so only whoever waits first counts
        first = not self._stall_since.get(feed)
        if first:
            self._stall_since[feed] = t0
        try:
            await w.drain()
        except (ConnectionError, RuntimeError) as exc:
            self._fail(f"worker {feed}: {exc}")
            return
        finally:
            if first:
                self._stall_since[feed] = 0.0
        end = time.monotonic()
        if first:
            self._stalls.setdefault(feed, deque()).append((end, end - t0))
            self.stall_seconds += end - t0
        self.last_stall = time.time()
        if self.last_stall - self._last_log >= _LOG_EVERY and self.overload() is not None:
            self._last_log = self.last_stall
            log.warning(
                "toptalk.worker_overload", feed=feed, source=self.source.describe(),
                stall_seconds_5min=round(self._recent_stall(feed, end), 1),
                hint="Top Talker cant keep up, the feed intake is waiting for it.",
            )

    def _recent_stall(self, feed: str, now: float) -> float:
        """How long this feed waited for this session inside the window."""
        lo = now - _STALL_WINDOW
        stalls = self._stalls.get(feed)
        total = 0.0
        if stalls:
            while stalls and stalls[0][0] <= lo:
                stalls.popleft()
            for end, dur in stalls:
                total += min(dur, end - lo)  # the part before the window doesnt count
        since = self._stall_since.get(feed)
        if since:
            total += now - max(since, lo)
        return total

    # ── Queries ───────────────────────────────────────────────────
    async def _read(self, feed: str, proc: asyncio.subprocess.Process):
        try:
            hdr = await proc.stdout.readexactly(HEADER.size)
            kind, n = HEADER.unpack(hdr)
            data = await proc.stdout.readexactly(n)
        except (asyncio.IncompleteReadError, ConnectionError) as exc:
            raise WorkerError(f"worker {feed} stopped answering") from exc
        if kind == b"R":
            return pickle.loads(data)
        if kind == b"V":
            return ValueError(data.decode("utf-8", "replace"))
        raise WorkerError(f"worker {feed}: {data.decode('utf-8', 'replace')}")

    async def _ask(self, req: dict) -> list:
        if self.failed or self._closed:
            raise WorkerError("the Top Talker workers are gone")
        async with self._lock:
            payload = pickle.dumps(req)
            items = list(self._procs.items())
            for _feed, proc in items:
                proc.stdin.write(_head(b"Q", payload))
                proc.stdin.write(payload)
            try:
                results = await asyncio.wait_for(
                    asyncio.gather(*(self._read(f, p) for f, p in items), return_exceptions=True),
                    _QUERY_TIMEOUT,
                )
            except TimeoutError:
                self._fail(f"no answer after {_QUERY_TIMEOUT:.0f} s")
                raise WorkerError("Top Talker worker hangs") from None
        for r in results:
            if isinstance(r, WorkerError):
                self._fail(str(r))
                raise r
            if isinstance(r, BaseException) and not isinstance(r, ValueError):
                self._fail(repr(r))
                raise WorkerError(repr(r))
        for r in results:
            if isinstance(r, ValueError):
                raise r
        return results

    async def aquery(
        self,
        group: str,
        where: list[tuple[str, str]],
        feeds: frozenset[str],
        include_blocked: bool,
        sort: str = "total",
        now: float | None = None,
        limit: int | None = None,
    ) -> dict:
        if group not in DIMENSIONS:
            raise ValueError(f"Unknown grouping: {group}")
        now = now if now is not None else time.time()
        parts = await self._ask({
            "kind": "query", "args": (group, list(where), feeds, include_blocked),
            "now": now, "settings": _settings_now(),
        })
        for p in parts:
            for f, ts in p["newest"].items():
                if ts > self.newest.get(f, 0.0):
                    self.newest[f] = ts
        return finish_query(parts, group, where, sort, limit)

    async def aquery_many(
        self,
        specs: list[tuple[list[tuple[str, str]], str]],
        feeds: frozenset[str],
        include_blocked: bool,
        sort: str = "total",
        limit: int = 7,
        now: float | None = None,
        limits: list[int] | None = None,
    ) -> list[dict]:
        now = now if now is not None else time.time()
        parts = await self._ask({
            "kind": "many", "args": ([(list(w), g) for w, g in specs], feeds, include_blocked),
            "now": now, "settings": _settings_now(),
        })
        return finish_many(parts, specs, sort, limit, limits)

    def overload(self) -> dict | None:
        """For the UI: None as long as the server keeps up. Otherwise how long the feed
        intake waited for this session inside the window."""
        now = time.monotonic()
        feed, recent = max(((f, self._recent_stall(f, now)) for f in self._procs), key=lambda x: x[1],
                           default=("", 0.0))
        if recent < _OVERLOAD_AFTER:
            return None
        return {
            "feed": feed,
            "stall_seconds": round(recent, 1),
            "window_seconds": int(_STALL_WINDOW),
            "stall_total": round(self.stall_seconds, 1),
        }


# sessions collecting right now (they get lines) and all whose workers are still alive
active: set[WorkerTalker] = set()
_alive: set[WorkerTalker] = set()


async def forward(feed: str, block: bytes) -> None:
    """Called by the TCP listener per block read. Only waits when a worker is too far behind."""
    for t in tuple(active):
        await t.forward(feed, block)


async def close_all() -> None:
    await asyncio.gather(*(t.aclose() for t in tuple(_alive)), return_exceptions=True)
