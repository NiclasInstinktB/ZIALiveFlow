"""The log stream: one HTTP response, one JSON object per line (NDJSON).

A stream is a :class:`~backend.ingest.hub.View` with two differences:

* **The source IPs are separate from the filter** and always apply on top of it (AND).
  As a normal filter group, ``join="or"`` would simply walk around them.
* **It has its own buffer, and that buffer is limited.** If the client cannot keep up,
  new records are dropped and counted. That includes "unlimited" API users. One slow
  client must never eat the memory and take everybody's live view down with it.

Everything runs in the event loop of the hub, so there are no locks. A stream registers
when it starts sending and unregisters in a ``finally``, so none can be left behind.
That matters, every open stream costs time on every single log line.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import signal
import threading
import time
from collections import deque
from typing import Awaitable, Callable

from fastapi.responses import JSONResponse, StreamingResponse

from backend import audit
from backend.config import COL_SRC_IP
from backend.ingest.hub import View, get_hub
from backend.ingest.models import FilterGroup, FilterOp, FlowRecord
from backend.ingest.parser import NO_PREFIX_LIMIT
from backend.ingest.redact import REDACTED_FIELDS
from backend.logapi import users
from backend.logapi.scope import IPScope
from backend.logging_config import get_logger

log = get_logger("logapi.streams")

BUFFER_MAX = 2_000
# Without a filter it rains thousands of lines a second. The small buffer would be full
# before the client has even finished its coffee.
BUFFER_MAX_UNFILTERED = 20_000
BATCH = 200
STATS_SECONDS = 2.5
WRITE_TIMEOUT_SECONDS = 5.0
RETRY_AFTER_SECONDS = 10

END_REVOKED = "revoked"
END_DURATION = "max_duration"
END_RECORDS = "max_records"
END_SHUTDOWN = "shutdown"


class LogStream(View):
    # no size limit in the API, the API user decides what it may see. the live flow
    # setting must not drop filters here
    prefix_limits = NO_PREFIX_LIMIT

    __slots__ = (
        "id", "username", "rev", "actor", "ip", "end_code", "accepted", "wake",
        "max_streams", "_max_records", "_personal_data", "_scope", "_items", "_capacity", "_hard_end",
    )

    def __init__(
        self,
        entry: dict,
        *,
        actor: str,
        ip: str,
        scope: IPScope | None,
        groups: list[FilterGroup],
        join: FilterOp,
        feeds: frozenset[str],
    ) -> None:
        super().__init__()
        self.set_filters(groups, join, feeds)
        self.id = secrets.token_hex(4)  # only to match audit entries, it opens nothing
        self.username: str = entry["username"]
        self.rev: int = entry["rev"]
        self.actor = actor
        self.ip = ip
        self.end_code = ""
        self.accepted = 0
        self.wake = asyncio.Event()
        self.max_streams: int = entry["max_streams"]
        self._max_records: int = entry["max_records"]
        self._personal_data = entry.get("personal_data") is True
        self._scope = scope
        self._items: deque[FlowRecord] = deque()
        self._capacity = BUFFER_MAX_UNFILTERED if entry.get("unfiltered") is True else BUFFER_MAX
        minutes = entry["max_minutes"]
        self._hard_end = time.monotonic() + minutes * 60 if minutes else None

    # ── Intake (hot path) ─────────────────────────────────────────
    @property
    def _full(self) -> bool:
        return bool(self._max_records) and self.accepted >= self._max_records

    def wants(self, fields: list[str]) -> bool:
        if self.end_code or self._full:
            return False
        if self._feeds is not None and (not fields or fields[0].strip().lower() not in self._feeds):
            return False
        if self._scope is not None and (
            len(fields) <= COL_SRC_IP or not self._scope.matches(fields[COL_SRC_IP])
        ):
            return False
        # No groups means the source IPs decide alone. Having neither only gets past
        # filters.py with "unfiltered".
        return super().wants(fields) if self._groups else True

    def deliver(self, record: FlowRecord, payload: dict) -> None:
        if len(self._items) >= self._capacity:
            self._dropped_slow += 1
            return
        self._items.append(record)
        self.accepted += 1
        self.wake.set()

    @property
    def buffered(self) -> int:
        return len(self._items)

    # ── Output ────────────────────────────────────────────────────
    @property
    def dropped(self) -> int:
        return self._dropped_slow

    @property
    def exhausted(self) -> bool:
        """Record limit reached and everything is out of the door."""
        return self._full and not self._items

    @property
    def expires_in(self) -> int | None:
        """Seconds left, ``None`` = unlimited."""
        return None if self._hard_end is None else max(0, int(self._hard_end - time.monotonic()))

    def take(self) -> bytes:
        """The next batch of records as NDJSON, empty if there is nothing right now."""
        lines: list[str] = []
        items = self._items
        while items and len(lines) < BATCH:
            record = items.popleft().as_dict()
            if not self._personal_data:
                for field in REDACTED_FIELDS:
                    record.pop(field, None)
            lines.append(_line({"type": "record", "record": record}))
        return "".join(lines).encode("ascii")

    def end(self, code: str) -> None:
        """Stop. Whatever is still in the buffer is thrown away, not sent."""
        if not self.end_code:
            self.end_code = code
            self._items.clear()
            self.wake.set()

    def check(self) -> None:
        """Check rights and runtime again, also catches edits made directly in the file."""
        try:
            entry = users.get_active(self.username)
        except users.StoreUnavailable:
            entry = None  # cannot check the rights, so there are none
        if entry is None or entry["rev"] != self.rev:
            self.end(END_REVOKED)
        elif self._hard_end is not None and time.monotonic() >= self._hard_end:
            self.end(END_DURATION)


def _line(message: dict) -> str:
    # ensure_ascii (the default) keeps this valid, even with wierd characters in a log.
    return json.dumps(message, separators=(",", ":")) + "\n"


# ── Running streams ────────────────────────────────────────────────
_streams: set[LogStream] = set()
_shutting_down = False


def count(username: str) -> int:
    return sum(1 for s in _streams if s.username == username)


def end_user(username: str) -> None:
    for stream in [s for s in _streams if s.username == username]:
        stream.end(END_REVOKED)


def end_all() -> None:
    for stream in list(_streams):
        stream.end(END_SHUTDOWN)


def install_shutdown_hook() -> Callable[[], None]:
    """End the streams as soon as the stop signal comes in. Returns the undo function.

    On shutdown uvicorn waits for open HTTP responses and only runs the shutdown part of
    the lifespan AFTER that. An endless stream and a server that politely waits for it
    to finish, you can guess how that goes: every restart, including the one from the
    updater, would hang until systemd loses patience and kills the process.
    """
    global _shutting_down
    _shutting_down = False
    if threading.current_thread() is not threading.main_thread():
        return lambda: None  # signals only work in the main thread (tests run elsewhere)
    loop = asyncio.get_running_loop()
    previous = {}

    def begin_shutdown() -> None:
        global _shutting_down
        _shutting_down = True
        end_all()

    def handler(sig, frame) -> None:
        loop.call_soon_threadsafe(begin_shutdown)
        before = previous.get(sig)
        if callable(before):
            before(sig, frame)

    for sig in (signal.SIGTERM, signal.SIGINT):
        before = signal.getsignal(sig)
        if callable(before):  # only hook in where somebody (uvicorn) listens already
            previous[sig] = before
            signal.signal(sig, handler)

    def remove() -> None:
        for sig, before in previous.items():
            if signal.getsignal(sig) is handler:
                signal.signal(sig, before)

    return remove


def _audit(event: str, stream: LogStream, detail: str) -> None:
    """Audit without losing anything. The log cuts long details, so they are split here."""
    head = f"id={stream.id} actor={stream.actor}"
    size = 480 - len(head)
    parts = [detail[i:i + size] for i in range(0, len(detail), size)] or [""]
    for n, part in enumerate(parts, 1):
        mark = f" [{n}/{len(parts)}]" if len(parts) > 1 else ""
        audit.record(event, user=f"api:{stream.username}", ip=stream.ip, detail=f"{head}{mark} {part}")


class LogStreamResponse(StreamingResponse):
    """Sends a :class:`LogStream` until one side has enough.

    It has its own ``__call__`` instead of a generator because three things come
    together: a time limit per write, cleaning up the moment the client is gone (even if
    no records are coming in), and the stream limit, which has to kick in before the
    first byte.
    """

    def __init__(self, stream: LogStream, *, feed_state: Callable[[], dict], description: str) -> None:
        super().__init__(
            iter(()),
            media_type="application/x-ndjson",
            # nginx buffers responses by default, "live" would come in chunks then
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        self._stream = stream
        self._feed_state = feed_state
        self._description = description

    async def __call__(self, scope, receive, send) -> None:
        stream = self._stream
        if _shutting_down or (stream.max_streams and count(stream.username) >= stream.max_streams):
            refused = JSONResponse(
                {"detail": {"code": "too_many_streams", "message": "Too many streams at the same time."}},
                status_code=429,
                headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
            )
            await refused(scope, receive, send)
            return

        hub = get_hub()
        tasks: list[asyncio.Task] = []
        reason = "client_disconnected"
        try:
            _streams.add(stream)
            hub.register(stream)
            _audit(audit.API_STREAM_START, stream, self._description)
            pump = asyncio.create_task(self._pump(send))
            tasks = [pump, asyncio.create_task(self._disconnected(receive))]
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if pump in done:
                error = pump.exception()
                if error is None:
                    reason = stream.end_code
                elif isinstance(error, TimeoutError):
                    reason = "client_too_slow"
                elif not isinstance(error, OSError):  # OSError = the connection is gone
                    reason = "error"
                    log.error("logapi.stream_failed", user=stream.username, error=str(error))
        finally:
            # unregister first, before any await, so the slot is free right away
            hub.unregister(stream)
            _streams.discard(stream)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            _audit(
                audit.API_STREAM_END, stream,
                f"reason={reason} records={stream.accepted} dropped={stream.dropped}",
            )

    @staticmethod
    async def _disconnected(receive) -> None:
        while (await receive())["type"] != "http.disconnect":
            pass

    async def _pump(self, send: Callable[[dict], Awaitable[None]]) -> None:
        stream = self._stream

        async def write(body: bytes, more: bool = True) -> None:
            message = {"type": "http.response.body", "body": body, "more_body": more}
            await asyncio.wait_for(send(message), WRITE_TIMEOUT_SECONDS)

        start = {"type": "http.response.start", "status": 200, "headers": self.raw_headers}
        await asyncio.wait_for(send(start), WRITE_TIMEOUT_SECONDS)
        await write(_line({
            "type": "start", "expires_in": stream.expires_in, "feed": self._feed_state(),
        }).encode("ascii"))

        next_stats = time.monotonic() + STATS_SECONDS
        while True:
            if stream.exhausted:
                stream.end(END_RECORDS)
            if not stream.end_code and time.monotonic() >= next_stats:
                next_stats = time.monotonic() + STATS_SECONDS
                stream.check()
                if not stream.end_code:
                    await write(_line({
                        "type": "stats", "dropped": stream.dropped, "feed": self._feed_state(),
                    }).encode("ascii"))
            if stream.end_code:
                end = {"type": "end", "code": stream.end_code, "dropped": stream.dropped}
                await write(_line(end).encode("ascii"), more=False)
                return

            stream.wake.clear()  # before looking, or we sleep right through a wake-up
            batch = stream.take()
            if batch:
                await write(batch)
                # send() only gives up control when the socket is backed up. Without
                # this line a full buffer would block the ingest for everybody, so
                # please dont "clean it up".
                await asyncio.sleep(0)
            else:
                try:
                    await asyncio.wait_for(stream.wake.wait(), max(0.0, next_stats - time.monotonic()))
                except TimeoutError:
                    pass
