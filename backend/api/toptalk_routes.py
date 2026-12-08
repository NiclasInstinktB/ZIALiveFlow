"""Top talker over a WebSocket: who talks how much (permission ``toptalk``).

Its own connection, separate from the live flow. The server only keeps sums
(``backend/toptalk``) and sends the result of the current query every few seconds.
Drilling down simply means: a new query with one more condition.

Users are only visible to someone who also holds ``logs`` (clear text). Without that,
"user" is allowed neither as a grouping nor as a condition, otherwise this would be the
very oracle the filter lock in the live flow is there to prevent.

Protocol (JSON text frames):
  Client to server {"type":"hello","sid":"<tab-id>"}                  first, always
                   {"type":"start","mode":"src_ip"|"location","values":[...]}
                   {"type":"halt"}      stop, the sums stay around
                   {"type":"discard"}   throw everything away
                   {"type":"query","group":"src_ip","where":[["dest","x"]],
                    "feeds":["web","fw"],"blocked":true,"sort":"total","limit":100}
                   {"type":"detail","value":"10.0.0.1","group":"dest"}
                                        expand a row: its top 10 by "group", null = collapse
                   {"type":"expand","limit":7,"nodes":[{"id":"...","where":[["domain","x"]],"group":"dest"}]}
                                        open nodes in the management view (replaces the list)
                   {"type":"active"}    sign of life (tab visible / click)
  Server to client {"type":"state",...}   session, source, running/stopped, limits
                   {"type":"result",...}  rows, totals, window, time series
                   {"type":"detail",...}  top 10 of the expanded row
                   {"type":"expanded","nodes":[...]}  breakdown per open node
                   {"type":"error","code":...,"message":...}
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend import audit
from backend.auth.deps import principal_from_cookie
from backend.auth.models import PERM_LOGS, PERM_TOPTALK
from backend.config import settings
from backend.logging_config import get_logger
from backend.toptalk import sessions
from backend.toptalk.aggregator import DIMENSIONS, SORTS
from backend.toptalk.source import SourceError, compile_source
from backend.toptalk.workers import WorkerError

router = APIRouter(prefix="/api/toptalk", tags=["toptalk"])
log = get_logger("api.toptalk")

_TICK_S = 2.5
_MAX_WHERE = 6
_MAX_VALUE_LEN = 512
_FEEDS = frozenset({"web", "fw"})
# this many entries show up in an expanded row
_DETAIL_ROWS = 10
_MAX_LIMIT = 1000
# management view: this many nodes may be open at once, this deep and this many entries
# per node. all of them together cost one pass per tick, but capped is better
_MAX_NODES = 16
_MAX_DEPTH = 6
_MAX_NODE_ROWS = 20

_USER_DENIED = "Users are only visible with the 'Logs (live flow)' permission."


def _parse_nodes(msg: dict, obfuscated: bool) -> list[dict]:
    """Check the open nodes from the UI. Broken ones get dropped silently, and so do
    users without the clear text permission (same as everywhere: no oracle on people)."""
    raw = msg.get("nodes")
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    for n in raw[:_MAX_NODES]:
        if not isinstance(n, dict):
            continue
        node_id = n.get("id")
        group = n.get("group")
        where_raw = n.get("where")
        if not isinstance(node_id, str) or group not in DIMENSIONS or not isinstance(where_raw, list):
            continue
        where: list[tuple[str, str]] = []
        for item in where_raw[:_MAX_DEPTH]:
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] in DIMENSIONS:
                where.append((str(item[0]), str(item[1])[:_MAX_VALUE_LEN]))
        if not where or len(where) != len(where_raw):
            continue
        dims = {d for d, _ in where}
        if obfuscated and ("user" in dims or group == "user"):
            continue
        # dont split by something thats already pinned down (hosts of a domain are fine)
        if group in dims or (group == "domain" and "dest" in dims):
            continue
        # own top N per node, without one the limit of the message applies
        lim = n.get("limit")
        lim = max(1, min(_MAX_NODE_ROWS, lim)) if isinstance(lim, int) and not isinstance(lim, bool) else None
        out.append({"id": node_id[:300], "where": where, "group": group, "limit": lim})
    return out


def _default_query() -> dict:
    return {"group": "src_ip", "where": [], "feeds": _FEEDS, "blocked": True, "sort": "total", "limit": None}


def _parse_query(msg: dict, obfuscated: bool) -> dict:
    """Check a query from the UI. Raises ValueError with a text for the UI."""
    group = str(msg.get("group") or "src_ip")
    if group not in DIMENSIONS:
        raise ValueError(f"Unknown grouping '{group}'.")
    where: list[tuple[str, str]] = []
    raw = msg.get("where")
    if isinstance(raw, list):
        for item in raw[:_MAX_WHERE]:
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] in DIMENSIONS:
                where.append((str(item[0]), str(item[1])[:_MAX_VALUE_LEN]))
    if obfuscated and (group == "user" or any(d == "user" for d, _ in where)):
        raise PermissionError(_USER_DENIED)
    feeds_raw = msg.get("feeds")
    feeds = frozenset(str(f).lower() for f in feeds_raw) & _FEEDS if isinstance(feeds_raw, list) else _FEEDS
    sort = str(msg.get("sort") or "total")
    # how many rows: the client says so (management view: top N for the chart),
    # otherwise the setting. capped at the top, no chart wants more than that anyway
    limit = None
    raw_limit = msg.get("limit")
    if isinstance(raw_limit, int) and not isinstance(raw_limit, bool):
        limit = max(1, min(_MAX_LIMIT, raw_limit))
    return {
        "group": group,
        "where": where,
        # none selected gives an empty table, more honest than quietly using both
        "feeds": feeds,
        "blocked": bool(msg.get("blocked", True)),
        "sort": sort if sort in SORTS else "total",
        "limit": limit,
    }


@router.websocket("/ws")
async def ws_toptalk(websocket: WebSocket) -> None:
    token = websocket.cookies.get(settings.session_cookie_name)
    principal = principal_from_cookie(token)
    if principal is None or not principal.has(PERM_TOPTALK):
        await websocket.close(code=1008)
        return
    client_host = websocket.client.host if websocket.client else ""
    ip = audit.client_ip(websocket.headers, client_host)
    await websocket.accept()

    send_lock = asyncio.Lock()
    session: sessions.TalkSession | None = None
    query = _default_query()
    # the expanded row (value in the current grouping) and what it gets split by,
    # None = nothing open
    detail: str | None = None
    detail_group = "dest"
    # open nodes in the management view, and how many entries per node
    nodes: list[dict] = []
    node_rows = 7
    obfuscated = not principal.has(PERM_LOGS)
    revoked = False

    async def send(msg: dict) -> None:
        async with send_lock:
            await websocket.send_json(msg)

    def state() -> dict:
        talker = session.talker if session else None
        return {
            "type": "state",
            "sid": session.sid if session else "",
            "running": bool(session and session.running),
            "has_data": talker is not None,
            "stopped_reason": session.stopped_reason if session else "",
            "source": {"mode": talker.source.mode, "values": list(talker.source.values)} if talker else None,
            "obfuscated": obfuscated,
            "query": {**query, "feeds": sorted(query["feeds"]), "where": [list(w) for w in query["where"]]},
            "limits": {
                "slots": settings.toptalk_slots,
                "display_rows": settings.toptalk_display_rows,
                "max_sessions": settings.toptalk_max_sessions,
                "running_sessions": sessions.running_count(),
                "idle_minutes": settings.toptalk_idle_minutes,
                "window_minutes": settings.retention_minutes,
                "grace_seconds": sessions.GRACE_SECONDS,
            },
        }

    async def push_result() -> None:
        talker = session.talker if session else None
        if talker is None:
            return
        # worker queries are async. if a worker died, talker.failed is set and the next
        # tick reports "stopped (error)" (sessions.check_idle)
        try:
            res = await talker.aquery(
                query["group"], query["where"], query["feeds"], query["blocked"], query["sort"], limit=query["limit"],
            )
        except ValueError as exc:
            await send({"type": "error", "code": "query", "message": str(exc)})
            return
        except WorkerError:
            return
        await send({
            "type": "result", "running": session.running, **res,
            # newest log per feed plus server time, the browser works out the lag from that
            "newest": {f: talker.newest[f] or None for f in ("web", "fw")},
            "server_now": time.time(),
            # only with workers and only on real overload, None = server keeps up
            "overload": talker.overload(),
        })
        if detail is not None:
            # the open row split by detail_group, same feeds/blocked choice as the table
            try:
                d = await talker.aquery(
                    detail_group, [*query["where"], (query["group"], detail)], query["feeds"], query["blocked"],
                    query["sort"], limit=_DETAIL_ROWS,
                )
            except (ValueError, WorkerError):
                return
            await send({"type": "detail", "value": detail, **d})
        if nodes:
            try:
                parts = await talker.aquery_many(
                    [(n["where"], n["group"]) for n in nodes], query["feeds"], query["blocked"],
                    query["sort"], limit=node_rows, limits=[n["limit"] or node_rows for n in nodes],
                )
            except (ValueError, WorkerError):
                return
            await send({
                "type": "expanded",
                "nodes": [{"id": n["id"], **part} for n, part in zip(nodes, parts)],
            })

    async def error(code: str, message: str) -> None:
        await send({"type": "error", "code": code, "message": message})

    async def ticker() -> None:
        # the tick doubles as re-auth, same as the live stream: permission gone, account
        # disabled or token expired means out, within a few seconds
        nonlocal revoked, obfuscated, query, nodes, detail, detail_group
        while True:
            await asyncio.sleep(_TICK_S)
            current = principal_from_cookie(token)
            if current is None or not current.has(PERM_TOPTALK):
                revoked = True
                log.info("toptalk.ws_revoked", user=principal.username)
                return
            now_obf = not current.has(PERM_LOGS)
            if now_obf != obfuscated:
                obfuscated = now_obf
                if obfuscated:
                    # clear text is gone: everything that groups, filters or splits by user
                    # has to go right now, open nodes and the expanded detail too. otherwise
                    # exactly the thing you may no longer see would keep running
                    if query["group"] == "user" or any(d == "user" for d, _ in query["where"]):
                        query = _default_query()
                    nodes = [
                        n for n in nodes
                        if n["group"] != "user" and not any(d == "user" for d, _ in n["where"])
                    ]
                    if detail_group == "user":
                        detail = None
                await send(state())
            if session is None:
                continue
            if sessions.check_idle(session):
                await send(state())
            if session.running:
                await push_result()

    async def receiver() -> None:
        nonlocal session, query, detail, detail_group, nodes, node_rows
        while True:
            message = await websocket.receive()
            if message["type"] != "websocket.receive":
                return
            raw = message.get("text")
            if raw is None:
                continue
            try:
                msg = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if not isinstance(msg, dict):
                continue
            mtype = msg.get("type")

            if mtype == "hello":
                if session is not None:
                    continue
                sid = msg.get("sid")
                if not sessions.valid_sid(sid):
                    sid = uuid.uuid4().hex
                session = sessions.attach(sid, principal.username)
                await send(state())
                await push_result()
                continue
            if session is None:
                await error("hello", "Send hello first.")
                continue
            session.touch()

            if mtype == "start":
                try:
                    source = compile_source(msg.get("mode"), msg.get("values"))
                except SourceError as exc:
                    await error("source", str(exc))
                    continue
                try:
                    session.check_slot()
                    # starting workers takes a moment (a fresh python process per feed)
                    talker = await sessions.new_talker(source)
                    session.start(source, talker)
                except sessions.Busy:
                    await error(
                        "busy",
                        f"{sessions.running_count()} of {settings.toptalk_max_sessions} allowed sessions "
                        "are already collecting. Try again later or stop another one.",
                    )
                    await send(state())
                    continue
                audit.record(audit.TOPTALK_START, user=principal.username, ip=ip, detail=source.describe())
                log.info("toptalk.start", user=principal.username, source=source.describe())
                await send(state())
                await push_result()
            elif mtype == "halt":
                session.halt("user")
                await send(state())
                await push_result()
            elif mtype == "discard":
                session.discard()
                await send(state())
            elif mtype == "query":
                try:
                    query = _parse_query(msg, obfuscated)
                except PermissionError as exc:
                    await error("denied", str(exc))
                    continue
                except ValueError as exc:
                    await error("query", str(exc))
                    continue
                detail = None  # different query, the open row doesnt exist anymore
                await push_result()
            elif mtype == "detail":
                value = msg.get("value")
                g = str(msg.get("group") or "")
                if obfuscated and g == "user":
                    await error("denied", _USER_DENIED)
                    continue
                # splitting by what the table already groups by would give exactly one row
                if g not in DIMENSIONS or g == query["group"]:
                    g = "src_ip" if query["group"] != "src_ip" else "dest"
                detail_group = g
                detail = str(value)[:_MAX_VALUE_LEN] if isinstance(value, str) else None
                await push_result()
            elif mtype == "expand":
                nodes = _parse_nodes(msg, obfuscated)
                raw_rows = msg.get("limit")
                if isinstance(raw_rows, int) and not isinstance(raw_rows, bool):
                    node_rows = max(1, min(_MAX_NODE_ROWS, raw_rows))
                if nodes:
                    await push_result()
                else:
                    await send({"type": "expanded", "nodes": []})
            # "active": the touch() above is all it needs

    tasks = [asyncio.create_task(c()) for c in (ticker, receiver)]
    try:
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        if revoked:
            if session is not None:
                # permission gone also means: stop collecting, grace time or not
                session.discard()
            try:
                await websocket.close(code=1008)
            except RuntimeError:  # pragma: no cover, socket might already be closed
                pass
    except WebSocketDisconnect:
        pass
    finally:
        for t in tasks:
            t.cancel()
        if session is not None:
            sessions.detach(session)
