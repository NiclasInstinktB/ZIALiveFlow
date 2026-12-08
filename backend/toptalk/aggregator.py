"""Adding things up without throwing anything away: lists with fixed slots, a rest for the small stuff.

Every 5 minute bucket has six lists: one per dimension (source IP, user, location,
destination, app) and one with the full combination, which is what drilling down needs.
Every line lands in all six.

Each list has ``toptalk_slots`` slots. When it fills up, the smallest entries get
kicked out and their bytes move into the list's rest. So new stuff always gets in, and
whoever really talks a lot climbs to the top right away and stays there. The most that
can go missing: the little bit an entry had before it got big and an earlier cleanup
caught it. Grand totals are always exact, they run separately and are never pruned.

Direction is always from the client's point of view:
  Web  upload = %d{reqsize}   download = %d{respsize}
  FW   upload = %ld{outbytes} download = %ld{inbytes}   (inbytes = server to client)
DNS never even gets here, it has no bytes.

FW entries whose service or app is in ``toptalk_fw_skip`` (default http, https) do not
count. Those are the connections to the web proxy, their content is in the web feed in
detail. Counting them would count every download twice. What gets skipped is still
tracked exactly and shown.

FW only logs a session when it ends, with all its bytes. A two hour video call came in
as one big lump that way. So: if a FW entry has a duration, only the share since the
session start counts, and in the time series the bytes are spread over the duration.
Aggregated entries (``numsessions`` > 1, with aggregate logging) count as 15 minutes,
their duration there is the SUM of all sessions and is useless.

The time series goes by the time IN THE LOG, not by arrival. NSS likes to deliver in
bursts (backlog after a reconnect), and by arrival time that looked like 26 Gbit/s
that never happened.
"""
from __future__ import annotations

import ipaddress
import random
import sys
import time
from collections import deque

from backend.config import FEED_COLUMNS, settings
from backend.ingest.timestamps import to_epoch

BUCKET_SECONDS = 300
SERIES_SECONDS = 10
# with aggregate logging Zscaler rolls things up in windows of roughly 15 minutes
AGGREGATE_SPAN = 900
# we dont believe a session duration longer than this, thats more likely junk in the field
_MAX_SPAN = 6 * 3600
# prune only at 125 % and then down to 75 %. otherwise with a full list every new
# line would trigger a cleanup, and that sorts the whole list
_PRUNE_AT = 1.25
_PRUNE_TO = 0.75
# closed buckets only keep a quarter of their slots
_CLOSED_KEEP = 0.25

# position in the combo key
K_FEED, K_BLOCKED, K_SRC, K_USER, K_LOC, K_DEST, K_APP = range(7)

# dimensions with their own list. "domain" has none, it gets derived from the
# destination at query time.
TABLE_DIMS = ("src_ip", "user", "location", "dest", "app")
DIMENSIONS = (*TABLE_DIMS, "domain")
_DIM_INDEX = {"src_ip": K_SRC, "user": K_USER, "location": K_LOC, "dest": K_DEST, "app": K_APP}
_COMBO = "combo"
TABLES = (*TABLE_DIMS, _COMBO)
SORTS = ("total", "down", "up", "logs")

_BLOCK_WORDS = ("block", "drop", "deny", "denied", "reset")


def _pos(feed: str, name: str) -> int:
    return FEED_COLUMNS[feed].index(name)


# work out the column positions once, the hot path only indexes
_W_SRC, _W_DST, _W_USER, _W_LOC = (_pos("web", c) for c in ("src_ip", "dst_ip", "user", "location"))
_W_ACTION, _W_UP, _W_DOWN = (_pos("web", c) for c in ("action", "bytes_tx", "bytes_rx"))
_W_HOST, _W_APP, _W_TS = _pos("web", "host"), _pos("web", "app_name"), _pos("web", "ts")
_W_NEED = max(_W_SRC, _W_DST, _W_USER, _W_LOC, _W_ACTION, _W_UP, _W_DOWN, _W_HOST, _W_APP, _W_TS) + 1

_F_SRC, _F_DST, _F_USER, _F_LOC = (_pos("fw", c) for c in ("src_ip", "dst_ip", "user", "location"))
_F_ACTION, _F_UP, _F_DOWN = (_pos("fw", c) for c in ("action", "bytes_tx", "bytes_rx"))
_F_SERVER, _F_APP, _F_TS = _pos("fw", "server_ip"), _pos("fw", "app_name"), _pos("fw", "ts")
_F_SVC, _F_DUR, _F_NSESS = _pos("fw", "nwservice"), _pos("fw", "duration_ms"), _pos("fw", "num_sessions")
_F_NEED = max(_F_SRC, _F_DST, _F_USER, _F_LOC, _F_ACTION, _F_UP, _F_DOWN, _F_SERVER, _F_APP, _F_TS,
              _F_SVC, _F_DUR, _F_NSESS) + 1

# action -> blocked? there are only a handful of distinct values, so remember them
_blocked_cache: dict[str, bool] = {}


def _is_blocked(action: str) -> bool:
    hit = _blocked_cache.get(action)
    if hit is None:
        low = action.lower()
        hit = any(w in low for w in _BLOCK_WORDS)
        if len(_blocked_cache) < 512:  # in case someone sends garbage, this doesnt grow forever
            _blocked_cache[action] = hit
    return hit


def _num(s: str) -> int:
    try:
        n = int(s)
    except ValueError:
        return 0
    return n if n > 0 else 0


# second level labels where the actual domain sits one level deeper
# (example.co.uk, example.com.au). not a full public suffix list, but good enough to
# fold windowsupdate.com & co together. an odd one out just ends up on its own.
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gv", "mil", "nhs", "ltd", "plc"})


def registered_domain(host: str) -> str:
    """``a.b.download.windowsupdate.com`` to ``windowsupdate.com``. IPs stay as they are."""
    h = host.strip().lower().rstrip(".")
    if not h:
        return h
    if h.count(":") == 1:  # host:port, IPv6 has several colons
        h = h.split(":", 1)[0]
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    labels = h.split(".")
    if len(labels) <= 2:
        return h
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class _Bucket:
    """One 5 minute bucket: six lists, their rest and the exact totals."""

    __slots__ = ("start", "tables", "rest", "totals", "fw_skipped")

    def __init__(self, start: int) -> None:
        self.start = start
        # {list: {key: [down, up, logs]}}; a dimension key is (feed, blocked, value),
        # a combo key is the full tuple (see K_*)
        self.tables: dict[str, dict[tuple, list[int]]] = {t: {} for t in TABLES}
        # {list: {(feed, blocked): [down, up, logs]}} whatever got kicked out while pruning
        self.rest: dict[str, dict[tuple, list[int]]] = {t: {} for t in TABLES}
        # {(feed, blocked): [down, up, logs]}, exact
        self.totals: dict[tuple, list[int]] = {}
        # FW entries that dont count because they are web proxy connections: {blocked: [down, up, logs]}
        self.fw_skipped: dict[bool, list[int]] = {}


def _prune(table: dict, rest: dict, keep: int) -> dict:
    """Cut the list down to roughly ``keep`` entries, the smallest (by bytes) go into
    the rest. Returns the new list.

    No full sort, in the profile that was a third of the entire time. Instead estimate
    the threshold from a sample and filter in one pass. Whether it ends up at 74 or
    76 % doesnt matter.
    """
    n = len(table)
    if n <= keep:
        return table
    sizes = [e[0] + e[1] for e in table.values()]
    sample = sorted(random.sample(sizes, 2048) if n > 2048 else sizes)
    cut = sample[min(len(sample) - 1, int(len(sample) * (1 - keep / n)))]
    kept: dict = {}
    for key, e in table.items():
        if e[0] + e[1] > cut:
            kept[key] = e
            continue
        rk = (key[0], key[1])  # (feed, blocked) is up front in every list
        r = rest.get(rk)
        if r is None:
            r = rest[rk] = [0, 0, 0]
        r[0] += e[0]
        r[1] += e[1]
        r[2] += e[2]
    if len(kept) > keep * 1.15:
        # lots of equally sized entries right at the threshold (a pile of 0 byte lines
        # for example), so sort after all, otherwise we'd be pruning again right away
        ranked = sorted(kept.items(), key=lambda kv: kv[1][0] + kv[1][1], reverse=True)
        kept = dict(ranked[:keep])
        for key, e in ranked[keep:]:
            r = rest.setdefault((key[0], key[1]), [0, 0, 0])
            r[0] += e[0]
            r[1] += e[1]
            r[2] += e[2]
    return kept


class Talker:
    """The sums of one top talker session. Lives in the ingest loop, so no locks."""

    def __init__(self, source, now: float | None = None) -> None:
        self.source = source
        self.started_at = now if now is not None else time.time()
        self._buckets: deque[_Bucket] = deque()
        # {slot (log time): [web_down, web_up, fw_down, fw_up]}
        self._series: dict[int, list[int]] = {}
        self.seen = 0
        self.pruned_entries = 0
        # the hub sets this when offer() blew up, the session stops collecting then
        self.failed = False
        # consecutive lines of one feed almost always share the same timestamp.
        # kept per feed, web and fw arrive interleaved and use different formats
        self._last_ts: dict[str, tuple[str, float | None]] = {"web": ("", None), "fw": ("", None)}
        # newest log time per feed, 0 = nothing yet. the UI shows it so you can see how far NSS lags behind
        self.newest: dict[str, float] = {"web": 0.0, "fw": 0.0}
        # time series for entries with a duration: deltas instead of filling every 10 s
        # slot one by one. {slot: [web_down, web_up, fw_down, fw_up]}, the rate applies
        # from slot on. whatever falls out of the window on cleanup moves into _delta_base
        self._deltas: dict[int, list[float]] = {}
        self._delta_base = [0.0, 0.0, 0.0, 0.0]
        self.aggregated_logs = 0
        self.prorated_logs = 0
        self._limit = 0
        self._skip: frozenset[str] = frozenset()
        self._refresh_limits()

    def _refresh_limits(self) -> None:
        # dont read the settings per line, on bucket change and per query is plenty
        self._limit = int(settings.toptalk_slots * _PRUNE_AT)
        self._skip = fw_skip_set()

    # ── Hot path ──────────────────────────────────────────────────
    def offer(self, fields: list[str], feed: str, now: float) -> None:
        """Offer one line. Called by the hub for every web/fw line.

        Everything is inline on purpose, no helper functions. with /0 this runs for
        every single line, and function calls are noticeably expensive in Python.
        Ugly but fast.
        """
        if not self.source.matches(fields):
            return
        n = len(fields)
        if feed == "web":
            if n < _W_NEED:
                return
            src, user, loc = fields[_W_SRC], fields[_W_USER].lower(), fields[_W_LOC]
            dest = fields[_W_HOST].lower() or fields[_W_DST]
            app = fields[_W_APP]
            blocked = _is_blocked(fields[_W_ACTION])
            down, up = _num(fields[_W_DOWN]), _num(fields[_W_UP])
            ts = fields[_W_TS]
        else:
            if n < _F_NEED:
                return
            src, user, loc = fields[_F_SRC], fields[_F_USER].lower(), fields[_F_LOC]
            server = fields[_F_SERVER]
            dest = server if server and server != "0.0.0.0" else fields[_F_DST]
            app = fields[_F_APP]
            blocked = _is_blocked(fields[_F_ACTION])
            down, up = _num(fields[_F_DOWN]), _num(fields[_F_UP])
            ts = fields[_F_TS]
        self.seen += 1

        # log time. anything unparseable or from the future counts from arrival
        last_ts, t_log = self._last_ts[feed]
        if ts != last_ts:
            t_log = to_epoch(ts)
            self._last_ts[feed] = (ts, t_log)
            # only checked when the timestamp changes, saves the compare on every line
            if t_log is not None and self.newest[feed] < t_log <= now + 60:
                self.newest[feed] = t_log
        if t_log is None or t_log > now + 60:
            t_log = now

        start = int(now) // BUCKET_SECONDS * BUCKET_SECONDS
        buckets = self._buckets
        if not buckets or buckets[-1].start != start:
            self._roll(start, now)
        b = buckets[-1]

        span = 0.0
        if feed == "fw":
            skip = self._skip
            if skip and (fields[_F_SVC].lower() in skip or app.lower() in skip):
                # connection to the web proxy, its in the web feed. just keep count of what we skip
                sk = b.fw_skipped.get(blocked)
                if sk is None:
                    sk = b.fw_skipped[blocked] = [0, 0, 0]
                sk[0] += down
                sk[1] += up
                sk[2] += 1
                return
            if _num(fields[_F_NSESS]) > 1:
                span = AGGREGATE_SPAN
                self.aggregated_logs += 1
            else:
                span = min(_num(fields[_F_DUR]) / 1000.0, _MAX_SPAN)
            if span > SERIES_SECONDS:
                self._spread(t_log, span, down, up)
                begin = t_log - span
                if begin < self.started_at:
                    # was already running before the start, only the share since then belongs in the window
                    frac = max(0.0, (t_log - self.started_at) / span)
                    down, up = int(down * frac), int(up * frac)
                    self.prorated_logs += 1

        tk = (feed, blocked)
        tot = b.totals.get(tk)
        if tot is None:
            tot = b.totals[tk] = [0, 0, 0]
        tot[0] += down
        tot[1] += up
        tot[2] += 1

        tables = b.tables
        limit = self._limit
        intern = sys.intern
        # create new keys with interned strings. otherwise every list (and every bucket)
        # holds its own copy of the same string from whichever line it came from
        for dim, value in (("src_ip", src), ("user", user), ("location", loc), ("dest", dest), ("app", app)):
            t = tables[dim]
            e = t.get((feed, blocked, value))
            if e is None:
                t[(feed, blocked, intern(value))] = [down, up, 1]
                if len(t) > limit:
                    self._prune_table(b, dim)
            else:
                e[0] += down
                e[1] += up
                e[2] += 1
        combo = tables[_COMBO]
        e = combo.get((feed, blocked, src, user, loc, dest, app))
        if e is None:
            combo[(feed, blocked, intern(src), intern(user), intern(loc), intern(dest), intern(app))] = [down, up, 1]
            if len(combo) > limit:
                self._prune_table(b, _COMBO)
        else:
            e[0] += down
            e[1] += up
            e[2] += 1

        if span > SERIES_SECONDS:
            return  # series already spread (_spread)
        slot = int(t_log) // SERIES_SECONDS * SERIES_SECONDS
        point = self._series.get(slot)
        if point is None:
            point = self._series[slot] = [0, 0, 0, 0]
        if feed == "web":
            point[0] += down
            point[1] += up
        else:
            point[2] += down
            point[3] += up

    def _spread(self, t_log: float, span: float, down: int, up: int) -> None:
        """Spread FW bytes evenly over [t_log - span, t_log] in the time series. Two
        entries in the delta table, no matter how long the session was."""
        s0 = int(t_log - span) // SERIES_SECONDS * SERIES_SECONDS
        s1 = int(t_log) // SERIES_SECONDS * SERIES_SECONDS + SERIES_SECONDS
        slots = (s1 - s0) / SERIES_SECONDS
        pd, pu = down / slots, up / slots
        d = self._deltas
        a = d.get(s0)
        if a is None:
            a = d[s0] = [0.0, 0.0, 0.0, 0.0]
        a[2] += pd
        a[3] += pu
        e = d.get(s1)
        if e is None:
            e = d[s1] = [0.0, 0.0, 0.0, 0.0]
        e[2] -= pd
        e[3] -= pu

    # ── Pruning ───────────────────────────────────────────────────
    def _prune_table(self, b: _Bucket, name: str, keep: int | None = None) -> None:
        table = b.tables[name]
        before = len(table)
        if keep is None:
            keep = int(settings.toptalk_slots * _PRUNE_TO)
        b.tables[name] = _prune(table, b.rest[name], keep)
        self.pruned_entries += before - len(b.tables[name])

    def _roll(self, start: int, now: float) -> None:
        """New 5 minute bucket. The old one is done now and gets compacted: the big
        ones stay as they are, the rest moves into its rest. Saves most of the memory,
        and the small fry would never make it into the top N anyway."""
        self._refresh_limits()
        if self._buckets:
            last = self._buckets[-1]
            keep = max(1, int(settings.toptalk_slots * _CLOSED_KEEP))
            for name in TABLES:
                if len(last.tables[name]) > keep:
                    self._prune_table(last, name, keep)
        self._expire(now)
        self._buckets.append(_Bucket(start))

    def _expire(self, now: float) -> None:
        cutoff = now - settings.retention_minutes * 60
        while self._buckets and self._buckets[0].start + BUCKET_SECONDS <= cutoff:
            self._buckets.popleft()
        if len(self._series) > 4 * settings.retention_minutes * 60 // SERIES_SECONDS:
            # drop old log times. generous, because NSS can lag behind by minutes
            for slot in [s for s in self._series if s < cutoff - 600]:
                del self._series[slot]
        if self._deltas:
            # fold old deltas into the base, otherwise the running sum is off
            old = [s for s in self._deltas if s < cutoff - 600]
            base = self._delta_base
            for slot in old:
                for i, v in enumerate(self._deltas.pop(slot)):
                    base[i] += v

    # ── Queries ───────────────────────────────────────────────────
    def coverage(self, now: float) -> dict:
        self._refresh_limits()  # so a changed setting kicks in within seconds
        self._expire(now)
        first = self._buckets[0].start if self._buckets else now
        since = max(self.started_at, first)
        return {
            "seconds": max(0, int(now - since)),
            "window_seconds": settings.retention_minutes * 60,
            "bucket_seconds": BUCKET_SECONDS,
            "seen": self.seen,
            "slots": settings.toptalk_slots,
            "pruned_entries": self.pruned_entries,
            "aggregated_logs": self.aggregated_logs,
            "prorated_logs": self.prorated_logs,
        }

    def query(
        self,
        group: str,
        where: list[tuple[str, str]],
        feeds: frozenset[str],
        include_blocked: bool,
        sort: str = "total",
        now: float | None = None,
        limit: int | None = None,
    ) -> dict:
        now = now if now is not None else time.time()
        part = self.partial(group, where, feeds, include_blocked, now)
        return finish_query([part], group, where, sort, limit)

    def query_many(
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
        part = self.partial_many(specs, feeds, include_blocked, now)
        return finish_many([part], specs, sort, limit, limits)

    # the routes await both, no matter if the talker lives in this process or in
    # worker processes (workers.WorkerTalker)
    async def aquery(self, *args, **kwargs) -> dict:
        return self.query(*args, **kwargs)

    async def aquery_many(self, *args, **kwargs) -> list[dict]:
        return self.query_many(*args, **kwargs)

    def overload(self) -> dict | None:
        return None  # in process nothing brakes, it just eats CPU in the ingest loop

    def partial(
        self,
        group: str,
        where: list[tuple[str, str]],
        feeds: frozenset[str],
        include_blocked: bool,
        now: float,
    ) -> dict:
        """What this talker contributes to a query, not ranked yet. Several of these
        (one worker per feed) get merged by :func:`finish_query`. Ranking, top N and
        "more" only happen after the merge, otherwise someone who sits just below the
        cut in both feeds would go missing."""
        cov = self.coverage(now)
        if group not in DIMENSIONS:
            raise ValueError(f"Unknown grouping: {group}")
        conds = [(d, v) for d, v in where if d in DIMENSIONS]

        def wanted(feed: str, blocked: bool) -> bool:
            return feed in feeds and (include_blocked or not blocked)

        domain_cache: dict[str, str] = {}

        def dom(host: str) -> str:
            hit = domain_cache.get(host)
            if hit is None:
                hit = domain_cache[host] = registered_domain(host)
            return hit

        totals = [0, 0, 0, 0, 0]  # down, up, logs, web, fw
        fw_skipped = [0, 0, 0, 0, 0]
        for b in self._buckets:
            for (feed, blocked), t in b.totals.items():
                if wanted(feed, blocked):
                    _acc(totals, feed, t)
            for blocked, t in b.fw_skipped.items():
                if wanted("fw", blocked):
                    _acc(fw_skipped, "fw", t)

        groups: dict[str, list[int]] = {}
        small = [0, 0, 0, 0, 0]  # what went into the rest while pruning
        reference: list[int] | None = None  # exact-ish sum of the condition, for the rest when drilling down

        if not conds:
            # top level: straight from the dimension's list
            table_name = "dest" if group == "domain" else group
            for b in self._buckets:
                for (feed, blocked, value), e in b.tables[table_name].items():
                    if not wanted(feed, blocked):
                        continue
                    g = dom(value) if group == "domain" else value
                    acc = groups.get(g)
                    if acc is None:
                        acc = groups[g] = [0, 0, 0, 0, 0]
                    _acc(acc, feed, e)
                for (feed, blocked), r in b.rest[table_name].items():
                    if wanted(feed, blocked):
                        _acc(small, feed, r)
        else:
            # drill down: from the combo list. the rest is then whatever the dimension
            # list counts for the first condition, minus what the combos add up to.
            # with a single condition thats pretty accurate
            d0, v0 = conds[0]
            if len(conds) == 1:
                reference = [0, 0, 0, 0, 0]
                ref_table = "dest" if d0 == "domain" else d0
                for b in self._buckets:
                    for (feed, blocked, value), e in b.tables[ref_table].items():
                        if wanted(feed, blocked) and (dom(value) if d0 == "domain" else value) == v0:
                            _acc(reference, feed, e)
            for b in self._buckets:
                for key, e in b.tables[_COMBO].items():
                    if not wanted(key[K_FEED], key[K_BLOCKED]):
                        continue
                    ok = True
                    for d, v in conds:
                        have = dom(key[K_DEST]) if d == "domain" else key[_DIM_INDEX[d]]
                        if have != v:
                            ok = False
                            break
                    if not ok:
                        continue
                    g = dom(key[K_DEST]) if group == "domain" else key[_DIM_INDEX[group]]
                    acc = groups.get(g)
                    if acc is None:
                        acc = groups[g] = [0, 0, 0, 0, 0]
                    _acc(acc, key[K_FEED], e)

        return {
            "groups": groups,
            # top level: whatever went into the rest while pruning. when drilling down
            # finish_query works the rest out from the reference, after the merge
            "small": small,
            "reference": reference,
            "totals": totals,
            "fw_skipped": fw_skipped,
            "coverage": cov,
            "series": self._series_points(now, feeds),
            "newest": dict(self.newest),
        }

    def partial_many(
        self,
        specs: list[tuple[list[tuple[str, str]], str]],
        feeds: frozenset[str],
        include_blocked: bool,
        now: float,
    ) -> list[dict[str, list[int]]]:
        """Many expanded nodes at once (management view): per node the path to it
        (``where``) and what to split it by. ONE pass over the combo list for all of
        them, pre-sorted by the first condition. Doing each node on its own would mean
        ten passes over the whole list with ten open segments.

        No rest against a reference like in query(): the share the combos dont hold is
        worked out by the client from the parent's value ("Other").
        Not ranked, :func:`finish_many` turns it into the cards.
        """
        self.coverage(now)
        domain_cache: dict[str, str] = {}

        def value(key: tuple, dim: str) -> str:
            if dim == "domain":
                d = key[K_DEST]
                hit = domain_cache.get(d)
                if hit is None:
                    hit = domain_cache[d] = registered_domain(d)
                return hit
            return key[_DIM_INDEX[dim]]

        by_first: dict[tuple[str, str], list[int]] = {}
        for i, (where, _group) in enumerate(specs):
            by_first.setdefault((where[0][0], where[0][1]), []).append(i)
        first_dims = {d for d, _ in by_first}
        accs: list[dict[str, list[int]]] = [{} for _ in specs]

        for b in self._buckets:
            for key, e in b.tables[_COMBO].items():
                if key[K_FEED] not in feeds or (key[K_BLOCKED] and not include_blocked):
                    continue
                for d in first_dims:
                    idxs = by_first.get((d, value(key, d)))
                    if not idxs:
                        continue
                    for i in idxs:
                        where, group = specs[i]
                        ok = True
                        for cd, cv in where[1:]:
                            if value(key, cd) != cv:
                                ok = False
                                break
                        if not ok:
                            continue
                        g = value(key, group)
                        acc = accs[i].get(g)
                        if acc is None:
                            acc = accs[i][g] = [0, 0, 0, 0, 0]
                        _acc(acc, key[K_FEED], e)
        return accs

    def _series_points(self, now: float, feeds: frozenset[str]) -> list[tuple[int, int, int]]:
        """Points plus the running rate from the deltas, per 10 s, within the window.

        Only from the session start on (plus a minute for logs NSS stamped just before).
        Before that we only know about long FW sessions, and the chart would look like
        almost nothing for 25 minutes with the real data squished at the far right.
        """
        lo = int(now - settings.retention_minutes * 60) // SERIES_SECONDS * SERIES_SECONDS
        lo = max(lo, int(self.started_at) // SERIES_SECONDS * SERIES_SECONDS - SERIES_SECONDS * 6)
        hi = int(now) // SERIES_SECONDS * SERIES_SECONDS
        use_web, use_fw = "web" in feeds, "fw" in feeds
        running = list(self._delta_base)
        dkeys = sorted(self._deltas)
        i = 0
        while i < len(dkeys) and dkeys[i] < lo:
            for k, v in enumerate(self._deltas[dkeys[i]]):
                running[k] += v
            i += 1
        if any(abs(v) > 0.5 for v in running):
            first = lo  # a long session is already running, so continuous from the window start
        else:
            first = min([s for s in self._series if lo <= s <= hi] + [s for s in dkeys if lo <= s <= hi] + [hi + 1])
        out = []
        slot = first
        while slot <= hi:
            while i < len(dkeys) and dkeys[i] <= slot:
                for k, v in enumerate(self._deltas[dkeys[i]]):
                    running[k] += v
                i += 1
            p = self._series.get(slot, (0, 0, 0, 0))
            down = (p[0] + running[0] if use_web else 0) + (p[2] + running[2] if use_fw else 0)
            up = (p[1] + running[1] if use_web else 0) + (p[3] + running[3] if use_fw else 0)
            out.append((slot, max(0, round(down)), max(0, round(up))))
            slot += SERIES_SECONDS
        return out


def _sort_key(sort: str):
    return {
        "down": lambda kv: kv[1][0],
        "up": lambda kv: kv[1][1],
        "logs": lambda kv: kv[1][2],
    }.get(sort, lambda kv: kv[1][0] + kv[1][1])


def _merge_groups(dicts: list[dict[str, list[int]]]) -> dict[str, list[int]]:
    if len(dicts) == 1:
        return dicts[0]
    # biggest one is the base, the others get added in. the lists come fresh out of
    # pickle or partial(), so changing them in place is fine
    dicts = sorted(dicts, key=len, reverse=True)
    out = dicts[0]
    for d in dicts[1:]:
        for k, a in d.items():
            have = out.get(k)
            if have is None:
                out[k] = a
            else:
                for i in range(5):
                    have[i] += a[i]
    return out


def _merge_coverage(covs: list[dict]) -> dict:
    out = dict(covs[0])
    for c in covs[1:]:
        out["seconds"] = max(out["seconds"], c["seconds"])
        for k in ("seen", "pruned_entries", "aggregated_logs", "prorated_logs"):
            out[k] += c[k]
    return out


def _merge_series(parts: list[list[tuple[int, int, int]]]) -> list[tuple[int, int, int]]:
    if len(parts) == 1:
        return parts[0]
    # all of them ran with the same "now", so they end in the same slot. put together
    # thats one stretch again without a gap
    acc: dict[int, list[int]] = {}
    for p in parts:
        for slot, down, up in p:
            a = acc.get(slot)
            if a is None:
                acc[slot] = [down, up]
            else:
                a[0] += down
                a[1] += up
    return [(s, a[0], a[1]) for s, a in sorted(acc.items())]


def finish_query(
    parts: list[dict],
    group: str,
    where: list[tuple[str, str]],
    sort: str = "total",
    limit: int | None = None,
) -> dict:
    """Build the answer for the UI from partial results (one per talker or worker,
    see :meth:`Talker.partial`)."""
    if group not in DIMENSIONS:
        raise ValueError(f"Unknown grouping: {group}")
    sort = sort if sort in SORTS else "total"
    # expanded rows only fetch their top 10, otherwise the setting applies
    limit = limit if limit is not None else settings.toptalk_display_rows
    conds = [(d, v) for d, v in where if d in DIMENSIONS]

    groups = _merge_groups([p["groups"] for p in parts])
    totals = _sum(p["totals"] for p in parts)
    fw_skipped = _sum(p["fw_skipped"] for p in parts)
    refs = [p["reference"] for p in parts if p["reference"] is not None]
    reference = _sum(refs) if refs else None
    if reference is not None:
        shown = _sum(groups.values())
        small = [max(0, reference[i] - shown[i]) for i in range(5)]
    else:
        small = _sum(p["small"] for p in parts)

    # what the shares and the total tiles refer to: at the top everything, when
    # drilling down the selection (with several conditions all we have is "what the
    # combos hold", no rest)
    if not conds:
        scope = totals
    elif reference is not None:
        scope = reference
    else:
        scope = _sum(groups.values())

    ranked = sorted(groups.items(), key=_sort_key(sort), reverse=True)
    top, more = ranked[:limit], ranked[limit:]
    more_acc = _sum(a for _, a in more)

    series = _merge_series([p["series"] for p in parts])
    return {
        "group": group,
        "where": [[d, v] for d, v in conds],
        "sort": sort,
        "limit": limit,
        "rows": [_row(k, a) for k, a in top],
        "groups": len(groups),
        # more entries that just dont fit into the displayed top N
        "more": _row("", more_acc) if more else None,
        # tiny traffic that isnt tracked on its own (pruned)
        "small": _row("", small) if any(small) else None,
        "totals": _row("", totals),
        "scope": _row("", scope),
        "reference": _row("", reference) if reference is not None else None,
        "fw_skipped": _row("", fw_skipped) if fw_skipped[2] else None,
        "fw_skip": sorted(fw_skip_set()),
        "coverage": _merge_coverage([p["coverage"] for p in parts]),
        "series": [{"t": s, "down": d, "up": u} for s, d, u in series],
        "series_seconds": SERIES_SECONDS,
    }


def finish_many(
    parts: list[list[dict[str, list[int]]]],
    specs: list[tuple[list[tuple[str, str]], str]],
    sort: str = "total",
    limit: int = 7,
    limits: list[int] | None = None,
) -> list[dict]:
    """Counterpart to :meth:`Talker.partial_many`: merge per node, rank, top N."""
    sort = sort if sort in SORTS else "total"
    key_fn = _sort_key(sort)
    out = []
    for i, (where, group) in enumerate(specs):
        groups = _merge_groups([p[i] for p in parts])
        ranked = sorted(groups.items(), key=key_fn, reverse=True)
        # every card can have its own top N, otherwise limit applies
        n = limits[i] if limits and i < len(limits) and limits[i] else limit
        top, more = ranked[:n], ranked[n:]
        out.append({
            "where": [[d, v] for d, v in where],
            "group": group,
            "rows": [_row(k, a) for k, a in top],
            "more": _row("", _sum(a for _, a in more)) if more else None,
            "groups": len(groups),
        })
    return out


def fw_skip_set() -> frozenset[str]:
    return frozenset(x.strip().lower() for x in settings.toptalk_fw_skip.split(",") if x.strip())


def _acc(acc: list[int], feed: str, e: list[int]) -> None:
    acc[0] += e[0]
    acc[1] += e[1]
    acc[2] += e[2]
    acc[3 if feed == "web" else 4] += e[0] + e[1]


def _sum(rows) -> list[int]:
    out = [0, 0, 0, 0, 0]
    for a in rows:
        for i in range(5):
            out[i] += a[i]
    return out


def _row(name: str, a: list[int]) -> dict:
    return {"key": name, "down": a[0], "up": a[1], "logs": a[2], "web": a[3], "fw": a[4]}
