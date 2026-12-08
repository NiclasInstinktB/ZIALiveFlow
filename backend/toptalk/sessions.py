"""Who is collecting right now.

A session belongs to one browser tab (``sid`` comes from sessionStorage) and one user.
It only collects while someone is around:

  * Tab closed or connection gone: 60 s of grace (``GRACE_SECONDS``), so an F5 does
    not throw away the minutes collected so far. If the tab does not come back,
    everything is gone.
  * No more signs of life (tab in the background, nobody clicking): after
    ``toptalk_idle_minutes`` it stops. The data stays until the tab closes or a new
    start happens, nothing new gets added.
  * At most ``toptalk_max_sessions`` collect at the same time. A /0 session costs CPU
    for every single feed line. With ``toptalk_processes`` every session counts in
    worker processes of its own (workers.py) instead of the same loop that also serves
    everybody else's live flow.
"""
from __future__ import annotations

import asyncio
import re
import time

from backend.config import settings
from backend.ingest.hub import get_hub
from backend.logging_config import get_logger
from backend.toptalk import workers
from backend.toptalk.aggregator import Talker
from backend.toptalk.workers import WorkerTalker

log = get_logger("toptalk.sessions")

GRACE_SECONDS = 60
_SID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class Busy(Exception):
    """Too many sessions are collecting right now."""


class TalkSession:
    __slots__ = ("sid", "username", "talker", "last_active", "stopped_reason", "connected", "_grace")

    def __init__(self, sid: str, username: str) -> None:
        self.sid = sid
        self.username = username
        self.talker: Talker | None = None
        self.last_active = time.time()
        # "" running or never started, "idle" stopped for inactivity, "user" via the button,
        # "error" when offer() blew up
        self.stopped_reason = ""
        self.connected = True
        self._grace: asyncio.TimerHandle | None = None

    @property
    def running(self) -> bool:
        return self.talker is not None and not self.stopped_reason

    def touch(self) -> None:
        self.last_active = time.time()

    def check_slot(self) -> None:
        """Busy when all slots are collecting already. Ask before starting workers,
        those arent free either."""
        # running_count doesnt count us if we arent running right now
        if not self.running and running_count() >= settings.toptalk_max_sessions:
            raise Busy()

    def start(self, source, talker=None) -> None:
        """Start over, the old sums are gone afterwards. ``talker`` comes from
        :func:`new_talker` (maybe with workers), without one it counts in process."""
        if self.talker is not None:
            _unfeed(self.talker)
        try:
            self.check_slot()
        except Busy:
            if talker is not None:
                _close(talker)
            raise
        if self.talker is not None and self.talker is not talker:
            _close(self.talker)
        self.talker = talker if talker is not None else Talker(source)
        self.stopped_reason = ""
        self.touch()
        _feed(self.talker)

    def halt(self, reason: str) -> None:
        """Stop, the sums stay around to look at."""
        if self.talker is not None:
            _unfeed(self.talker)
        if self.talker is not None and not self.stopped_reason:
            self.stopped_reason = reason

    def discard(self) -> None:
        if self.talker is not None:
            _unfeed(self.talker)
            _close(self.talker)
        self.talker = None
        self.stopped_reason = ""


def _feed(talker) -> None:
    """Lines to the talker: in process through the hub, otherwise through the workers."""
    if isinstance(talker, WorkerTalker):
        workers.active.add(talker)
    else:
        get_hub().register_talker(talker)


def _unfeed(talker) -> None:
    if isinstance(talker, WorkerTalker):
        workers.active.discard(talker)
    else:
        get_hub().unregister_talker(talker)


def _close(talker) -> None:
    if isinstance(talker, WorkerTalker):
        talker.close()


async def new_talker(source):
    """With workers when switched on (``toptalk_processes``), otherwise in process like
    before. If the workers wont start, it counts in process too, just on one core."""
    if settings.toptalk_processes and settings.ingest_enabled:
        feeds = [f for f, port in (("web", settings.ingest_web_port), ("fw", settings.ingest_fw_port)) if port > 0]
        if feeds:
            try:
                return await WorkerTalker.spawn(source, feeds)
            except (OSError, NotImplementedError) as exc:
                log.warning("toptalk.workers_unavailable", error=str(exc), hint="Counting in the main process.")
    return Talker(source)


_sessions: dict[str, TalkSession] = {}


def valid_sid(sid: object) -> bool:
    return isinstance(sid, str) and bool(_SID.match(sid))


def running_count() -> int:
    return sum(1 for s in _sessions.values() if s.running)


def attach(sid: str, username: str) -> TalkSession:
    """Get or create the session for this tab. Never hands out somebody else's sid,
    in that case the tab just gets a fresh one (under a new id)."""
    s = _sessions.get(sid)
    if s is not None and s.username == username:
        if s.connected:
            # same tab open twice (duplicated?). the old one keeps its session,
            # the new one simply starts empty
            return _new(sid + "-" + str(int(time.time() * 1000))[-6:], username)
        if s._grace is not None:
            s._grace.cancel()
            s._grace = None
        s.connected = True
        s.touch()
        log.info("toptalk.reattach", user=username)
        return s
    if s is not None:
        return _new(sid + "-" + str(int(time.time() * 1000))[-6:], username)
    return _new(sid, username)


def _new(sid: str, username: str) -> TalkSession:
    s = TalkSession(sid[:64], username)
    _sessions[s.sid] = s
    return s


def detach(s: TalkSession) -> None:
    """Connection gone. If the session is running it may keep collecting during the grace time."""
    s.connected = False
    if s.talker is None:
        _drop(s)
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # no loop anymore (shutdown), so just drop it right away
        _drop(s)
        return
    s._grace = loop.call_later(GRACE_SECONDS, _expire, s)


def _expire(s: TalkSession) -> None:
    if not s.connected:
        log.info("toptalk.expired", user=s.username)
        _drop(s)


def _drop(s: TalkSession) -> None:
    s.discard()
    if _sessions.get(s.sid) is s:
        del _sessions[s.sid]


def check_idle(s: TalkSession, now: float | None = None) -> bool:
    """Stopped because of inactivity (or an error)? Then True, once, when it flips."""
    if not s.running:
        return False
    if s.talker is not None and s.talker.failed:
        s.halt("error")
        return True
    now = now if now is not None else time.time()
    if now - s.last_active < settings.toptalk_idle_minutes * 60:
        return False
    s.halt("idle")
    log.info("toptalk.idle_stop", user=s.username)
    return True


def reset_all() -> None:
    """For tests only."""
    for s in list(_sessions.values()):
        if s._grace is not None:
            s._grace.cancel()
        _drop(s)
