"""Top talker: source, summing up, window/limit, sessions and the WebSocket."""
from __future__ import annotations

import asyncio
import threading

import pytest
from fastapi.testclient import TestClient

from backend.auth import store as store_module
from backend.auth.models import ALL_PERMISSIONS, PERM_LOGS, PERM_LOGS_OBF, PERM_TOPTALK
from backend.auth.store import AdminStore, get_admin_store
from backend.config import DNS_COLUMNS, FW_COLUMNS, WEB_COLUMNS, settings
from backend.ingest.hub import get_hub
from backend.toptalk import sessions
from backend.toptalk.aggregator import Talker, registered_domain
from backend.toptalk.source import SourceError, compile_source

T0 = 1_800_000_000.0  # a round minute, makes the bucket math in your head easier


def web(**values: str) -> list[str]:
    row = [""] * len(WEB_COLUMNS)
    for key, value in {"type": "web", "action": "Allowed", **values}.items():
        row[WEB_COLUMNS.index(key)] = value
    return row


def fw(**values: str) -> list[str]:
    row = [""] * len(FW_COLUMNS)
    for key, value in {"type": "fw", "action": "Allow", **values}.items():
        row[FW_COLUMNS.index(key)] = value
    return row


@pytest.fixture(autouse=True)
def _clean_sessions(monkeypatch):
    # most tests feed the hub directly, that only works in process. the workers have
    # their own tests at the bottom
    monkeypatch.setattr(settings, "toptalk_processes", False)
    sessions.reset_all()
    yield
    sessions.reset_all()


# ── Source ────────────────────────────────────────────────────────
def test_slash_zero_matches_every_ipv4_but_not_garbage():
    src = compile_source("src_ip", ["0.0.0.0/0"])
    assert src.matches(web(src_ip="10.1.2.3"))
    assert src.matches(web(src_ip="192.0.2.99"))
    assert not src.matches(web(src_ip="2001:db8::1"))
    assert not src.matches(web(src_ip=""))


def test_networks_ranges_and_single_ips():
    src = compile_source("src_ip", ["10.0.0.0/8, 192.0.2.10-20", "198.51.100.7"])
    assert src.matches(web(src_ip="10.200.1.1"))
    assert src.matches(web(src_ip="192.0.2.15"))
    assert not src.matches(web(src_ip="192.0.2.21"))
    assert src.matches(web(src_ip="198.51.100.7"))
    assert not src.matches(web(src_ip="198.51.100.8"))
    assert not src.matches(web(src_ip="broken"))


def test_location_glob_is_case_insensitive():
    src = compile_source("location", "Site-HQ*")
    assert src.matches(web(location="site-hq->warehouse"))
    assert not src.matches(web(location="Site-B"))


@pytest.mark.parametrize("mode,values", [
    ("src_ip", []),
    ("src_ip", ["  "]),
    ("src_ip", ["10.0.0.0/33"]),
    ("src_ip", ["not-an-ip"]),
    ("location", ["****a"]),
    ("dst_ip", ["10.0.0.1"]),
])
def test_source_is_required_and_validated(mode, values):
    with pytest.raises(SourceError):
        compile_source(mode, values)


# ── Summing up ────────────────────────────────────────────────────
def _talker(spec="0.0.0.0/0") -> Talker:
    return Talker(compile_source("src_ip", [spec]), now=T0)


def test_direction_destination_and_blocked():
    t = _talker()
    # web: reqsize = upload, respsize = download, destination = host
    t.offer(web(src_ip="10.0.0.1", host="Dl.Example.com", bytes_tx="100", bytes_rx="5000"), "web", T0 + 1)
    # fw: outbytes = upload, inbytes = download, destination = server IP after NAT
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", server_ip="198.51.100.9",
               bytes_tx="40", bytes_rx="700"), "fw", T0 + 2)
    # no server IP (or 0.0.0.0) means the client's destination IP
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", server_ip="0.0.0.0", bytes_rx="1"), "fw", T0 + 3)
    t.offer(web(src_ip="10.0.0.2", host="bad.example.com", action="Blocked", bytes_tx="10"), "web", T0 + 4)

    res = t.query("dest", [], frozenset({"web", "fw"}), True, now=T0 + 5)
    by = {r["key"]: r for r in res["rows"]}
    assert by["dl.example.com"]["down"] == 5000 and by["dl.example.com"]["up"] == 100
    assert by["dl.example.com"]["web"] == 5100 and by["dl.example.com"]["fw"] == 0
    assert by["198.51.100.9"]["down"] == 700 and by["198.51.100.9"]["up"] == 40
    assert by["192.0.2.1"]["down"] == 1
    assert res["totals"]["logs"] == 4

    no_blocked = t.query("dest", [], frozenset({"web", "fw"}), False, now=T0 + 5)
    assert "bad.example.com" not in {r["key"] for r in no_blocked["rows"]}

    only_fw = t.query("dest", [], frozenset({"fw"}), True, now=T0 + 5)
    assert {r["key"] for r in only_fw["rows"]} == {"198.51.100.9", "192.0.2.1"}


def test_drill_down_from_source_to_destination():
    t = _talker()
    for src, host, size in [("10.0.0.1", "a.example.com", 900), ("10.0.0.1", "b.example.com", 100),
                            ("10.0.0.2", "a.example.com", 50)]:
        t.offer(web(src_ip=src, user="Alice@Example.com", host=host, bytes_rx=str(size)), "web", T0 + 1)
    top = t.query("src_ip", [], frozenset({"web"}), True, now=T0 + 2)
    assert [r["key"] for r in top["rows"]] == ["10.0.0.1", "10.0.0.2"]
    drill = t.query("dest", [("src_ip", "10.0.0.1")], frozenset({"web"}), True, now=T0 + 2)
    assert [(r["key"], r["down"]) for r in drill["rows"]] == [("a.example.com", 900), ("b.example.com", 100)]
    users = t.query("user", [], frozenset({"web"}), True, now=T0 + 2)
    assert users["rows"][0]["key"] == "alice@example.com"  # lowercase, otherwise its two rows for one person


def test_domain_groups_subdomains():
    t = _talker()
    t.offer(web(src_ip="10.0.0.1", host="au.download.windowsupdate.com", bytes_rx="10"), "web", T0)
    t.offer(web(src_ip="10.0.0.1", host="ctldl.windowsupdate.com", bytes_rx="5"), "web", T0)
    res = t.query("domain", [], frozenset({"web"}), True, now=T0 + 1)
    assert res["rows"] == [{"key": "windowsupdate.com", "down": 15, "up": 0, "logs": 2, "web": 15, "fw": 0}]
    drill = t.query("src_ip", [("domain", "windowsupdate.com")], frozenset({"web"}), True, now=T0 + 1)
    assert drill["rows"][0]["down"] == 15


@pytest.mark.parametrize("host,expected", [
    ("a.b.example.com", "example.com"),
    ("www.example.co.uk", "example.co.uk"),
    ("example.com", "example.com"),
    ("Example.COM.", "example.com"),
    ("host.example.com:8443", "example.com"),
    ("192.0.2.4", "192.0.2.4"),
    ("2001:db8::1", "2001:db8::1"),
    ("", ""),
])
def test_registered_domain(host, expected):
    assert registered_domain(host) == expected


def test_display_limit_and_more_row(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_display_rows", 2)
    t = _talker()
    for i in range(5):
        t.offer(web(src_ip=f"10.0.0.{i}", host="x.example.com", bytes_rx=str(100 * (i + 1))), "web", T0)
    res = t.query("src_ip", [], frozenset({"web"}), True, now=T0 + 1)
    assert [r["key"] for r in res["rows"]] == ["10.0.0.4", "10.0.0.3"]
    assert res["groups"] == 5 and res["limit"] == 2
    assert res["more"]["down"] == 100 + 200 + 300
    assert res["small"] is None  # nothing pruned


# ── Full lists: never discard anything ────────────────────────────
def test_full_lists_never_lose_bytes_and_newcomers_get_in(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_slots", 1000)
    t = _talker()
    # 5000 different tiny sources, way more than there are slots
    for i in range(5000):
        t.offer(web(src_ip=f"10.1.{i // 250}.{i % 250}", host=f"h{i}.example.com", bytes_rx="10"), "web", T0 + 1)
    # and then late in the game one shows up that really pulls
    for _ in range(20):
        t.offer(web(src_ip="10.9.9.9", host="dl.example.com", bytes_rx="1000000"), "web", T0 + 2)

    res = t.query("src_ip", [], frozenset({"web"}), True, now=T0 + 3)
    assert res["rows"][0] == {"key": "10.9.9.9", "down": 20_000_000, "up": 0, "logs": 20, "web": 20_000_000, "fw": 0}
    # totals exact, and whatever isnt tracked on its own sits in the rest instead of being gone
    assert res["totals"]["down"] == 5000 * 10 + 20_000_000
    assert res["totals"]["logs"] == 5020
    listed = sum(r["down"] for r in res["rows"]) + (res["more"] or {"down": 0})["down"]
    assert listed + res["small"]["down"] == res["totals"]["down"]
    assert res["coverage"]["pruned_entries"] > 0
    assert t.coverage(T0 + 3)["seen"] == 5020

    # drilling into the big one: exact, no rest
    drill = t.query("dest", [("src_ip", "10.9.9.9")], frozenset({"web"}), True, now=T0 + 3)
    assert drill["rows"][0]["key"] == "dl.example.com" and drill["rows"][0]["down"] == 20_000_000
    assert drill["small"] is None
    assert drill["reference"]["down"] == 20_000_000


def test_drill_rest_shows_what_the_combos_do_not_hold(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_slots", 1000)
    t = _talker()
    # one source with loads of small destinations, the combo list cant hold all of them
    for i in range(3000):
        t.offer(web(src_ip="10.0.0.1", host=f"h{i}.example.com", bytes_rx="10"), "web", T0 + 1)
    drill = t.query("dest", [("src_ip", "10.0.0.1")], frozenset({"web"}), True, now=T0 + 2)
    shown = sum(r["down"] for r in drill["rows"]) + (drill["more"] or {"down": 0})["down"]
    assert drill["reference"]["down"] == 30_000  # the source itself is exact
    assert shown + drill["small"]["down"] == 30_000


# ── Window ────────────────────────────────────────────────────────
def test_old_buckets_fall_out_after_retention(monkeypatch):
    monkeypatch.setattr(settings, "retention_minutes", 5)
    t = _talker()
    t.offer(web(src_ip="10.0.0.1", host="old.example.com", bytes_rx="1"), "web", T0)
    t.offer(web(src_ip="10.0.0.1", host="new.example.com", bytes_rx="1"), "web", T0 + 11 * 60)
    res = t.query("dest", [], frozenset({"web"}), True, now=T0 + 11 * 60)
    assert [r["key"] for r in res["rows"]] == ["new.example.com"]
    assert res["coverage"]["seconds"] == 60  # new bucket from T0+10min


def _series(t, feeds=("web", "fw"), now=None):
    res = t.query("src_ip", [], frozenset(feeds), True, now=now)
    return {p["t"] - int(T0): (p["down"], p["up"]) for p in res["series"] if p["down"] or p["up"]}


def test_series_uses_the_log_time_not_arrival():
    t = _talker()
    # fw delivers epoch ms. both lines arrive at the same moment (backlog) but belong
    # in different 10 s slots
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", ts=str(int((T0 + 5) * 1000)), bytes_rx="20", bytes_tx="2"),
            "fw", T0 + 100)
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", ts=str(int((T0 + 35) * 1000)), bytes_rx="30", bytes_tx="3"),
            "fw", T0 + 100)
    # without a parseable time the arrival counts
    t.offer(web(src_ip="10.0.0.1", host="a.example.com", bytes_rx="10", bytes_tx="1"), "web", T0 + 100)
    assert _series(t, now=T0 + 101) == {0: (20, 2), 30: (30, 3), 100: (10, 1)}
    assert _series(t, feeds=("web",), now=T0 + 101) == {100: (10, 1)}


def test_newest_log_time_per_feed():
    t = _talker()
    assert t.newest == {"web": 0.0, "fw": 0.0}
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", ts=str(int((T0 + 35) * 1000))), "fw", T0 + 100)
    # older than what we already saw: stays at the newest
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", ts=str(int((T0 + 5) * 1000))), "fw", T0 + 100)
    # from the future doesnt count, otherwise the UI would show a lag of minus one hour
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", ts=str(int((T0 + 3700) * 1000))), "fw", T0 + 100)
    # no readable time either
    t.offer(web(src_ip="10.0.0.1", host="a.example.com"), "web", T0 + 100)
    assert t.newest == {"web": 0.0, "fw": T0 + 35}


# ── FW: web proxy twice, long sessions, aggregates ────────────────
def test_fw_web_proxy_sessions_are_not_counted_twice():
    t = _talker()
    t.offer(web(src_ip="10.0.0.1", host="dl.example.com", bytes_rx="5000"), "web", T0 + 1)
    # the same connection as the firewall sees it towards the proxy: app http or service HTTPS
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.80", dst_port="9400", app_name="http", bytes_rx="5100"), "fw", T0 + 1)
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.80", nwservice="HTTPS", bytes_rx="700"), "fw", T0 + 1)
    # real non web traffic stays
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.99", app_name="teams", nwservice="UDP", bytes_rx="300"), "fw", T0 + 1)
    res = t.query("src_ip", [], frozenset({"web", "fw"}), True, now=T0 + 2)
    assert res["totals"]["down"] == 5000 + 300
    assert res["fw_skipped"]["down"] == 5100 + 700 and res["fw_skipped"]["logs"] == 2
    assert res["fw_skip"] == ["http", "https"]


def test_fw_skip_can_be_switched_off(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_fw_skip", "")
    t = _talker()
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.80", app_name="http", bytes_rx="5100"), "fw", T0 + 1)
    res = t.query("src_ip", [], frozenset({"fw"}), True, now=T0 + 2)
    assert res["totals"]["down"] == 5100 and res["fw_skipped"] is None


def test_long_fw_session_counts_only_since_start_and_is_spread():
    t = _talker()  # started at T0
    # video call: ran 600 s, ends 60 s after our start, 6000 bytes down
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.5", app_name="teams", ts=str(int((T0 + 60) * 1000)),
               duration_ms="600000", bytes_rx="6000"), "fw", T0 + 61)
    res = t.query("src_ip", [], frozenset({"fw"}), True, now=T0 + 62)
    assert res["totals"]["down"] == 600  # only 60 of the 600 s since start
    assert res["coverage"]["prorated_logs"] == 1
    pts = _series(t, feeds=("fw",), now=T0 + 62)
    # spread evenly over the duration instead of one lump at the end, shown from one
    # minute before the start: 10 s slots from T0-60 to T0+60, ~100 B each
    assert min(pts) == -60 and max(pts) == 60
    assert all(90 <= d <= 110 for d, _ in pts.values())


def test_short_fw_session_is_not_spread():
    t = _talker()
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.5", ts=str(int((T0 + 20) * 1000)), duration_ms="2000",
               bytes_rx="500"), "fw", T0 + 21)
    assert _series(t, feeds=("fw",), now=T0 + 22) == {20: (500, 0)}
    assert t.query("src_ip", [], frozenset({"fw"}), True, now=T0 + 22)["totals"]["down"] == 500


def test_aggregated_fw_packets_count_as_15_minutes():
    t = Talker(compile_source("src_ip", ["0.0.0.0/0"]), now=T0 - 3600)  # been running for ages
    # aggregate logging: duration is the sum of all sessions (absurdly big here), doesnt count
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.5", ts=str(int(T0 * 1000)), num_sessions="40",
               duration_ms="99999999", bytes_rx="9000"), "fw", T0 + 1)
    res = t.query("src_ip", [], frozenset({"fw"}), True, now=T0 + 2)
    assert res["totals"]["down"] == 9000 and res["coverage"]["aggregated_logs"] == 1
    pts = _series(t, feeds=("fw",), now=T0 + 2)
    assert min(pts) == -900 and abs(sum(d for d, _ in pts.values()) - 9000) <= 20


def test_old_spread_deltas_fold_into_the_base(monkeypatch):
    monkeypatch.setattr(settings, "retention_minutes", 5)
    t = Talker(compile_source("src_ip", ["0.0.0.0/0"]), now=T0 - 7200)
    # a session over 2 h that ends in an hour... doesnt exist, but one that started
    # long before the window and still reaches into it does
    t.offer(fw(src_ip="10.0.0.1", dst_ip="192.0.2.5", ts=str(int((T0 + 60) * 1000)), duration_ms="3600000",
               bytes_rx="360000"), "fw", T0 + 61)
    # two bucket changes later _expire cleans up old deltas
    for k in range(1, 4):
        t.offer(web(src_ip="10.0.0.9", host="x.example.com", bytes_rx="1"), "web", T0 + k * 300 + 1)
    pts = _series(t, feeds=("fw",), now=T0 + 61)
    # in the 5 min window up to T0+60 the rate is flat: 360000 B over 361 started
    # 10 s slots. without the folding the start would be gone and everything 0
    per_slot = 360000 / 361
    inside = [d for t_, (d, _) in pts.items() if t_ <= 60]
    assert len(inside) >= 30 and all(abs(d - per_slot) <= 1 for d in inside)


# ── Hub ───────────────────────────────────────────────────────────
def test_hub_feeds_talkers_web_and_fw_only():
    hub = get_hub()
    t = _talker()
    hub.register_talker(t)
    try:
        hub.handle_fields(web(src_ip="10.0.0.1", host="a.example.com", bytes_rx="3"))
        hub.handle_fields(fw(src_ip="10.0.0.1", dst_ip="192.0.2.1", bytes_rx="4"))
        dns = [""] * len(DNS_COLUMNS)
        dns[0], dns[1] = "dns", "10.0.0.1"
        hub.handle_fields(dns)
    finally:
        hub.unregister_talker(t)
    assert t.seen == 2


def test_a_crashing_talker_is_taken_out_not_the_ingest():
    hub = get_hub()

    class Boom:
        failed = False

        def offer(self, *_):
            raise RuntimeError("broken")

    boom, ok = Boom(), _talker()
    hub.register_talker(boom)
    hub.register_talker(ok)
    try:
        hub.handle_fields(web(src_ip="10.0.0.1", host="a.example.com"))
        hub.handle_fields(web(src_ip="10.0.0.1", host="a.example.com"))
    finally:
        hub.unregister_talker(ok)
        hub.unregister_talker(boom)
    assert boom.failed is True
    assert ok.seen == 2


# ── Sessions ──────────────────────────────────────────────────────
def test_session_limit(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_max_sessions", 1)
    src = compile_source("src_ip", ["10.0.0.0/8"])
    a = sessions.attach("tab-aaaaaaaa", "alice")
    b = sessions.attach("tab-bbbbbbbb", "bob")
    a.start(src)
    with pytest.raises(sessions.Busy):
        b.start(src)
    a.start(src)  # restarting doesnt take a second slot
    a.halt("user")
    b.start(src)  # stopped ones dont count
    assert sessions.running_count() == 1


def test_idle_stops_but_keeps_data(monkeypatch):
    monkeypatch.setattr(settings, "toptalk_idle_minutes", 1)
    s = sessions.attach("tab-cccccccc", "alice")
    s.start(compile_source("src_ip", ["10.0.0.0/8"]))
    assert not sessions.check_idle(s, now=s.last_active + 30)
    assert sessions.check_idle(s, now=s.last_active + 61)
    assert not s.running and s.stopped_reason == "idle" and s.talker is not None
    assert s.talker not in get_hub()._talkers


def test_reload_reattaches_within_grace_and_only_for_the_same_user():
    async def scenario() -> tuple:
        s = sessions.attach("tab-dddddddd", "alice")
        s.start(compile_source("src_ip", ["10.0.0.0/8"]))
        sessions.detach(s)
        still_collecting = s.talker in get_hub()._talkers
        other = sessions.attach("tab-dddddddd", "mallory")
        again = sessions.attach("tab-dddddddd", "alice")
        return still_collecting, other is s, again is s

    still_collecting, stolen, reattached = asyncio.run(scenario())
    assert still_collecting  # grace time: it keeps collecting
    assert not stolen
    assert reattached


def test_without_a_running_talker_detach_drops_at_once():
    s = sessions.attach("tab-eeeeeeee", "alice")
    sessions.detach(s)
    assert sessions.attach("tab-eeeeeeee", "alice") is not s


# ── WebSocket ─────────────────────────────────────────────────────
def _client(tmp_path, monkeypatch, perms) -> TestClient:
    monkeypatch.setattr(settings, "admin_store_path", str(tmp_path / "admins.json"))
    monkeypatch.setattr(settings, "audit_enabled", False)
    monkeypatch.setattr(store_module, "_store", AdminStore())
    store = get_admin_store()
    store.create("tester", "password1")
    store.create_group("G", perms, members=[{"type": "local", "ref": "tester"}])
    from backend.main import app

    c = TestClient(app)
    assert c.post("/api/auth/login", json={"username": "tester", "password": "password1"}).status_code == 200
    return c


def _talk(fn, seconds: float = 10.0) -> dict:
    out: dict = {}

    def run() -> None:
        try:
            fn(out)
        except BaseException as exc:  # noqa: BLE001
            out["error"] = f"{type(exc).__name__}: {exc}"

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    out["timed_out"] = worker.is_alive()
    return out


def _until(ws, mtype: str) -> dict:
    while True:
        msg = ws.receive_json()
        if msg["type"] == mtype:
            return msg


def _result(ws, group: str) -> dict:
    """Next result for exactly this grouping that already has rows. Right after the
    start an empty one arrives, and the tick sends some in between too."""
    while True:
        msg = _until(ws, "result")
        if msg["group"] == group and msg["rows"]:
            return msg


def test_ws_needs_the_permission(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, {PERM_LOGS})

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.receive_json()

    res = _talk(talk)
    assert "WebSocketDisconnect" in res.get("error", "")


def test_ws_start_collect_and_drill(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, ALL_PERMISSIONS)

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000001"})
            out["hello"] = _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": []})
            out["no_source"] = _until(ws, "error")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["0.0.0.0/0"]})
            out["started"] = _until(ws, "state")
            hub = get_hub()
            hub.handle_fields(web(src_ip="10.0.0.1", user="a@example.com", host="big.example.com", bytes_rx="9000"))
            hub.handle_fields(web(src_ip="10.0.0.2", user="b@example.com", host="small.example.com", bytes_rx="10"))
            ws.send_json({"type": "query", "group": "src_ip"})
            out["top"] = _result(ws, "src_ip")
            ws.send_json({"type": "query", "group": "dest", "where": [["src_ip", "10.0.0.1"]]})
            out["drill"] = _result(ws, "dest")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    assert res["hello"]["running"] is False and res["hello"]["obfuscated"] is False
    assert res["no_source"]["code"] == "source"
    assert res["started"]["running"] is True
    assert res["started"]["source"] == {"mode": "src_ip", "values": ["0.0.0.0/0"]}
    assert [r["key"] for r in res["top"]["rows"]] == ["10.0.0.1", "10.0.0.2"]
    assert [r["key"] for r in res["drill"]["rows"]] == ["big.example.com"]
    assert res["top"]["coverage"]["slots"] == settings.toptalk_slots
    assert res["top"]["limit"] == settings.toptalk_display_rows
    # the test lines carry no log time, so there is no newest log yet
    assert res["top"]["newest"] == {"web": None, "fw": None}
    assert res["top"]["server_now"] > 0


def test_ws_without_cleartext_hides_users(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, {PERM_TOPTALK, PERM_LOGS_OBF})

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000002"})
            out["hello"] = _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            _until(ws, "state")
            ws.send_json({"type": "query", "group": "user"})
            out["group"] = _until(ws, "error")
            ws.send_json({"type": "query", "group": "dest", "where": [["user", "a@example.com"]]})
            out["where"] = _until(ws, "error")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    assert res["hello"]["obfuscated"] is True
    assert res["group"]["code"] == "denied" and res["where"]["code"] == "denied"


def test_ws_busy_when_all_slots_are_taken(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, ALL_PERMISSIONS)
    monkeypatch.setattr(settings, "toptalk_max_sessions", 1)
    other = sessions.attach("tab-other-0001", "someone")
    other.start(compile_source("src_ip", ["10.0.0.0/8"]))

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000003"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            out["err"] = _until(ws, "error")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    assert res["err"]["code"] == "busy"


def test_ws_domain_detail_shows_top_talkers(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, ALL_PERMISSIONS)

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000004"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["0.0.0.0/0"]})
            _until(ws, "state")
            hub = get_hub()
            for i in range(15):
                hub.handle_fields(web(src_ip=f"10.0.0.{i}", host=f"a{i}.microsoft.com", bytes_rx=str(1000 * (i + 1))))
            hub.handle_fields(web(src_ip="10.0.0.99", host="other.example.com", bytes_rx="5"))
            ws.send_json({"type": "query", "group": "domain"})
            out["domains"] = _result(ws, "domain")
            ws.send_json({"type": "detail", "value": "microsoft.com", "group": "src_ip"})
            out["detail"] = _until(ws, "detail")
            ws.send_json({"type": "detail", "value": "microsoft.com", "group": "dest"})
            while True:
                m = _until(ws, "detail")
                if m["group"] == "dest":
                    out["hosts"] = m
                    break
            # a new query collapses it again, no detail comes along after that
            ws.send_json({"type": "query", "group": "src_ip"})
            out["after"] = _result(ws, "src_ip")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    assert [r["key"] for r in res["domains"]["rows"]] == ["microsoft.com", "example.com"]
    d = res["detail"]
    assert d["value"] == "microsoft.com" and d["group"] == "src_ip" and d["limit"] == 10
    assert [r["key"] for r in d["rows"]][:2] == ["10.0.0.14", "10.0.0.13"] and len(d["rows"]) == 10
    assert d["more"]["logs"] == 5  # the other 5 talkers summed up
    assert d["scope"]["down"] == sum(1000 * (i + 1) for i in range(15))
    hosts = res["hosts"]
    assert [r["key"] for r in hosts["rows"]][:2] == ["a14.microsoft.com", "a13.microsoft.com"]
    assert len(hosts["rows"]) == 10 and hosts["groups"] == 15


def test_ws_any_row_can_be_expanded(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, {PERM_TOPTALK, PERM_LOGS_OBF})

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000005"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            _until(ws, "state")
            hub = get_hub()
            for host, size in [("a.example.com", 900), ("b.example.com", 100), ("c.example.org", 50)]:
                hub.handle_fields(web(src_ip="10.0.0.1", user="x@example.com", host=host, bytes_rx=str(size)))
            ws.send_json({"type": "query", "group": "src_ip"})
            _result(ws, "src_ip")
            # expand a source IP: its destinations, one by one and folded into domains
            ws.send_json({"type": "detail", "value": "10.0.0.1", "group": "dest"})
            out["dest"] = _until(ws, "detail")
            ws.send_json({"type": "detail", "value": "10.0.0.1", "group": "domain"})
            while True:
                m = _until(ws, "detail")
                if m["group"] == "domain":
                    out["domain"] = m
                    break
            # no splitting by user without the clear text permission
            ws.send_json({"type": "detail", "value": "10.0.0.1", "group": "user"})
            out["denied"] = _until(ws, "error")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    assert [(r["key"], r["down"]) for r in res["dest"]["rows"]] == [
        ("a.example.com", 900), ("b.example.com", 100), ("c.example.org", 50)]
    assert [(r["key"], r["down"]) for r in res["domain"]["rows"]] == [("example.com", 1000), ("example.org", 50)]
    assert res["denied"]["code"] == "denied"


def test_ws_query_can_ask_for_its_own_top_n(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, ALL_PERMISSIONS)

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000006"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            _until(ws, "state")
            hub = get_hub()
            for i in range(12):
                hub.handle_fields(web(src_ip=f"10.0.0.{i}", host="a.example.com", bytes_rx=str(100 * (i + 1))))
            ws.send_json({"type": "query", "group": "src_ip", "sort": "down", "limit": 5})
            out["top5"] = _result(ws, "src_ip")
            ws.send_json({"type": "query", "group": "src_ip", "limit": True})  # nonsense, so the setting applies
            while True:
                m = _result(ws, "src_ip")
                if m["limit"] != 5:
                    out["default"] = m
                    break

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    top5 = res["top5"]
    assert top5["limit"] == 5 and len(top5["rows"]) == 5 and top5["sort"] == "down"
    assert top5["more"]["logs"] == 7
    assert res["default"]["limit"] == settings.toptalk_display_rows


def test_query_many_matches_single_queries():
    t = _talker()
    rows = [("10.0.0.1", "a.microsoft.com", "Site-A", 900), ("10.0.0.1", "b.microsoft.com", "Site-A", 300),
            ("10.0.0.2", "a.microsoft.com", "Site-B", 200), ("10.0.0.3", "x.example.org", "Site-B", 50)]
    for src, host, loc, size in rows:
        t.offer(web(src_ip=src, host=host, location=loc, bytes_rx=str(size)), "web", T0 + 1)
    specs = [
        ([("domain", "microsoft.com")], "dest"),
        ([("domain", "microsoft.com")], "location"),
        ([("domain", "microsoft.com"), ("dest", "a.microsoft.com")], "src_ip"),
        ([("location", "Site-B")], "domain"),
        ([("domain", "missing.example")], "dest"),
    ]
    many = t.query_many(specs, frozenset({"web"}), True, "total", limit=7, now=T0 + 2)
    assert [(r["key"], r["down"]) for r in many[0]["rows"]] == [("a.microsoft.com", 1100), ("b.microsoft.com", 300)]
    assert [(r["key"], r["down"]) for r in many[1]["rows"]] == [("Site-A", 1200), ("Site-B", 200)]
    assert [(r["key"], r["down"]) for r in many[2]["rows"]] == [("10.0.0.1", 900), ("10.0.0.2", 200)]
    assert [(r["key"], r["down"]) for r in many[3]["rows"]] == [("microsoft.com", 200), ("example.org", 50)]
    assert many[4]["rows"] == [] and many[4]["groups"] == 0
    # same numbers as the single query from the admin view
    single = t.query("dest", [("domain", "microsoft.com")], frozenset({"web"}), True, now=T0 + 2)
    assert [(r["key"], r["down"]) for r in single["rows"]] == [(r["key"], r["down"]) for r in many[0]["rows"]]
    # top N per node, the rest summed up
    one = t.query_many([([("domain", "microsoft.com")], "dest")], frozenset({"web"}), True, "total", limit=1, now=T0 + 2)
    assert len(one[0]["rows"]) == 1 and one[0]["more"]["down"] == 300
    # a top N per node beats the general one
    two = t.query_many([([("domain", "microsoft.com")], "dest"), ([("domain", "microsoft.com")], "dest")],
                       frozenset({"web"}), True, "total", limit=7, now=T0 + 2, limits=[1, 0])
    assert len(two[0]["rows"]) == 1 and len(two[1]["rows"]) == 2


def test_ws_expand_nodes(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, {PERM_TOPTALK, PERM_LOGS_OBF})

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000007"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            _until(ws, "state")
            hub = get_hub()
            for host, size in [("a.microsoft.com", 900), ("b.microsoft.com", 100)]:
                hub.handle_fields(web(src_ip="10.0.0.1", user="x@example.com", host=host, bytes_rx=str(size)))
            ws.send_json({"type": "query", "group": "domain", "limit": 8})
            _result(ws, "domain")
            ws.send_json({"type": "expand", "limit": 5, "nodes": [
                {"id": "n1", "where": [["domain", "microsoft.com"]], "group": "dest"},
                {"id": "n2", "where": [["domain", "microsoft.com"]], "group": "user"},   # no clear text: out
                {"id": "n3", "where": [["domain", "microsoft.com"]], "group": "domain"},  # already pinned down: out
                {"id": "n4", "where": [], "group": "dest"},                               # no path: out
                {"id": "n5", "where": [["domain", "microsoft.com"]], "group": "dest", "limit": 1},  # own top N
            ]})
            out["expanded"] = _until(ws, "expanded")
            ws.send_json({"type": "expand", "nodes": []})
            out["closed"] = _until(ws, "expanded")

    res = _talk(talk)
    assert not res["timed_out"] and "error" not in res, res
    nodes = res["expanded"]["nodes"]
    assert [n["id"] for n in nodes] == ["n1", "n5"]
    assert [(r["key"], r["down"]) for r in nodes[0]["rows"]] == [("a.microsoft.com", 900), ("b.microsoft.com", 100)]
    assert [r["key"] for r in nodes[1]["rows"]] == ["a.microsoft.com"] and nodes[1]["more"]["down"] == 100
    assert res["closed"]["nodes"] == []


def test_ws_losing_cleartext_closes_everything_with_users(tmp_path, monkeypatch):
    c = _client(tmp_path, monkeypatch, {PERM_TOPTALK, PERM_LOGS})

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-000008"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["10.0.0.0/8"]})
            _until(ws, "state")
            get_hub().handle_fields(web(src_ip="10.0.0.1", user="a@example.com", host="x.example.com", bytes_rx="10"))
            ws.send_json({"type": "query", "group": "src_ip"})
            _result(ws, "src_ip")
            ws.send_json({"type": "expand", "nodes": [
                {"id": "u", "where": [["src_ip", "10.0.0.1"]], "group": "user"},
                {"id": "d", "where": [["src_ip", "10.0.0.1"]], "group": "dest"},
            ]})
            first = _until(ws, "expanded")
            out["before"] = [n["id"] for n in first["nodes"]]
            # take away clear text while the session is running
            store = get_admin_store()
            store.set_group_permissions("G", permissions={PERM_TOPTALK, PERM_LOGS_OBF})
            while True:
                m = ws.receive_json()
                if m["type"] == "state" and m["obfuscated"]:
                    break
            out["after"] = [n["id"] for n in _until(ws, "expanded")["nodes"]]

    res = _talk(talk, seconds=15)
    assert not res["timed_out"] and "error" not in res, res
    assert res["before"] == ["u", "d"]
    assert res["after"] == ["d"]


# ── Worker processes (several cores) ──────────────────────────────
def _line(row: list[str]) -> bytes:
    return "\t".join(row).encode()


_WEB_ROWS = [("10.0.0.1", "a.example.com", "900"), ("10.0.0.1", "b.example.com", "100"),
             ("10.0.0.2", "a.example.com", "50"), ("10.0.0.3", "c.example.org", "7")]
_FW_ROWS = [("10.0.0.2", "198.51.100.9", "4000"), ("10.0.0.3", "198.51.100.7", "3")]


def _web_rows() -> list[list[str]]:
    return [web(src_ip=s, host=h, bytes_rx=b, user="u@example.com") for s, h, b in _WEB_ROWS]


def _fw_rows() -> list[list[str]]:
    return [fw(src_ip=s, server_ip=d, bytes_rx=b, nwservice="SMB") for s, d, b in _FW_ROWS]


def _same(a: dict, b: dict) -> None:
    for k in ("rows", "more", "small", "totals", "scope", "reference", "fw_skipped", "groups"):
        assert a[k] == b[k], k


def test_partials_merge_to_the_same_answer_as_one_talker():
    # web and fw counted apart (like the workers do) has to give the same answer
    from backend.toptalk.aggregator import finish_many, finish_query

    one, w, f = _talker(), _talker(), _talker()
    for row in _web_rows():
        one.offer(row, "web", T0 + 1)
        w.offer(row, "web", T0 + 1)
    for row in _fw_rows():
        one.offer(row, "fw", T0 + 1)
        f.offer(row, "fw", T0 + 1)
    feeds = frozenset({"web", "fw"})
    for group, where in [("src_ip", []), ("dest", [("src_ip", "10.0.0.2")]), ("domain", []),
                         ("src_ip", [("domain", "example.com"), ("dest", "a.example.com")])]:
        want = one.query(group, where, feeds, True, now=T0 + 2, limit=2)
        got = finish_query([w.partial(group, where, feeds, True, T0 + 2), f.partial(group, where, feeds, True, T0 + 2)],
                           group, where, "total", 2)
        _same(got, want)
        assert got["series"] == want["series"]
        assert got["coverage"]["seen"] == want["coverage"]["seen"] == 6
    specs = [([("src_ip", "10.0.0.2")], "dest"), ([("src_ip", "10.0.0.3")], "dest")]
    want_many = one.query_many(specs, feeds, True, now=T0 + 2)
    got_many = finish_many([w.partial_many(specs, feeds, True, T0 + 2), f.partial_many(specs, feeds, True, T0 + 2)], specs)
    assert got_many == want_many


def test_workers_count_the_same_as_in_process():
    from backend.toptalk.workers import WorkerTalker

    feeds = frozenset({"web", "fw"})
    src = compile_source("src_ip", ["0.0.0.0/0"])

    async def scenario():
        wt = await WorkerTalker.spawn(src, ["web", "fw"])
        try:
            await wt.forward("web", b"\n".join(_line(r) for r in _web_rows()))
            await wt.forward("fw", b"\n".join(_line(r) for r in _fw_rows()))
            top = await wt.aquery("src_ip", [], feeds, True)
            drill = await wt.aquery("dest", [("src_ip", "10.0.0.2")], feeds, True)
            many = await wt.aquery_many([([("src_ip", "10.0.0.1")], "dest")], feeds, True)
            with pytest.raises(ValueError):
                await wt.aquery("nonsense", [], feeds, True)
            # the workers survive a bad query
            again = await wt.aquery("src_ip", [], feeds, True)
            return top, drill, many, again, wt.overload(), wt.failed
        finally:
            await wt.aclose()

    top, drill, many, again, overload, failed = asyncio.run(scenario())
    ref = Talker(src)
    for row in _web_rows():
        ref.offer(row, "web", ref.started_at + 1)
    for row in _fw_rows():
        ref.offer(row, "fw", ref.started_at + 1)
    _same(top, ref.query("src_ip", [], feeds, True))
    _same(drill, ref.query("dest", [("src_ip", "10.0.0.2")], feeds, True))
    assert [(r["key"], r["down"]) for r in many[0]["rows"]] == [("a.example.com", 900), ("b.example.com", 100)]
    assert top["coverage"]["seen"] == 6 and again["rows"] == top["rows"]
    assert overload is None and failed is False


def test_a_dead_worker_marks_the_session_failed():
    from backend.toptalk.workers import WorkerError, WorkerTalker, active

    async def scenario():
        wt = await WorkerTalker.spawn(compile_source("src_ip", ["0.0.0.0/0"]), ["web", "fw"])
        active.add(wt)
        wt._procs["fw"].kill()
        for _ in range(200):
            if wt.failed:
                break
            await asyncio.sleep(0.05)
        try:
            await wt.aquery("src_ip", [], frozenset({"web"}), True)
            raised = False
        except WorkerError:
            raised = True
        await wt.aclose()
        return wt.failed, raised, wt in active, wt._procs["web"].returncode is not None

    failed, raised, still_active, web_gone = asyncio.run(scenario())
    assert failed and raised and not still_active
    assert web_gone  # the other worker gets killed too, no orphans


def test_overload_brakes_the_ingest_and_says_so(monkeypatch):
    from backend.toptalk import workers

    # every block is "too much", so each one waits for the worker once. and a tiny
    # bit of waiting already counts as overload, nobody wants to sit through 2 real minutes here
    monkeypatch.setattr(workers, "_HIGH_WATER", 1)
    monkeypatch.setattr(workers, "_OVERLOAD_AFTER", 0.0)

    async def scenario():
        wt = await workers.WorkerTalker.spawn(compile_source("src_ip", ["0.0.0.0/0"]), ["web"])
        try:
            block = b"\n".join(_line(r) for r in _web_rows() * 200)
            for _ in range(5):
                await wt.forward("web", block)
            res = await wt.aquery("src_ip", [], frozenset({"web"}), True)
            return res, wt.overload()
        finally:
            await wt.aclose()

    res, overload = asyncio.run(scenario())
    # braked, but nothing lost
    assert res["totals"]["logs"] == 5 * 200 * len(_WEB_ROWS)
    assert overload is not None and overload["feed"] == "web" and overload["window_seconds"] == 300


def test_sessions_use_workers_when_switched_on(monkeypatch):
    from backend.toptalk import workers

    monkeypatch.setattr(settings, "toptalk_processes", True)
    monkeypatch.setattr(settings, "ingest_enabled", True)
    monkeypatch.setattr(settings, "ingest_web_port", 5140)
    monkeypatch.setattr(settings, "ingest_fw_port", 0)  # no port, no worker

    async def scenario():
        s = sessions.attach("tab-wwwwwwww", "alice")
        src = compile_source("src_ip", ["0.0.0.0/0"])
        s.check_slot()
        s.start(src, await sessions.new_talker(src))
        t = s.talker
        fed = t in workers.active and t not in get_hub()._talkers
        procs = sorted(t._procs)
        await workers.forward("web", b"\n".join(_line(r) for r in _web_rows()))
        res = await t.aquery("src_ip", [], frozenset({"web", "fw"}), True)
        s.halt("user")
        halted = t not in workers.active and not t._closed
        s.discard()
        await t.aclose()
        return fed, procs, res, halted, t._closed

    fed, procs, res, halted, closed = asyncio.run(scenario())
    assert fed and procs == ["web"]
    assert res["totals"]["logs"] == len(_WEB_ROWS)
    assert halted  # stopped: no more lines, the sums stay
    assert closed  # discarded: workers gone


def test_ws_with_workers(tmp_path, monkeypatch):
    from backend.toptalk import workers

    c = _client(tmp_path, monkeypatch, ALL_PERMISSIONS)
    monkeypatch.setattr(settings, "toptalk_processes", True)
    monkeypatch.setattr(settings, "ingest_enabled", True)
    monkeypatch.setattr(settings, "ingest_web_port", 5140)
    monkeypatch.setattr(settings, "ingest_fw_port", 5141)

    def talk(out):
        with c.websocket_connect("/api/toptalk/ws") as ws:
            ws.send_json({"type": "hello", "sid": "tab-ws-worker1"})
            _until(ws, "state")
            ws.send_json({"type": "start", "mode": "src_ip", "values": ["0.0.0.0/0"]})
            out["started"] = _until(ws, "state")
            out["kind"] = type(next(iter(workers.active))).__name__
            # same as the TCP listener: in the session's loop, one block per feed
            ws.portal.call(workers.forward, "web", b"\n".join(_line(r) for r in _web_rows()))
            ws.portal.call(workers.forward, "fw", b"\n".join(_line(r) for r in _fw_rows()))
            ws.send_json({"type": "query", "group": "src_ip"})
            while True:
                res = _result(ws, "src_ip")
                if res["coverage"]["seen"] == 6:
                    break
            out["top"] = res
            ws.send_json({"type": "discard"})
            _until(ws, "state")
            out["after_discard"] = len(workers.active)

    res = _talk(talk, seconds=30)
    assert not res["timed_out"] and "error" not in res, res
    assert res["started"]["running"] is True and res["kind"] == "WorkerTalker"
    assert [r["key"] for r in res["top"]["rows"]] == ["10.0.0.2", "10.0.0.1", "10.0.0.3"]
    assert res["top"]["overload"] is None
    assert res["after_discard"] == 0


def test_short_stalls_are_no_overload():
    from backend.toptalk import workers

    wt = workers.WorkerTalker(compile_source("src_ip", ["0.0.0.0/0"]), started_at=T0)
    wt._procs = {"web": None, "fw": None}  # only the names matter here
    now = 10_000.0
    # NSS catching up: braked for 90 s, not enough
    wt._stalls["web"] = workers.deque([(now - 10, 90.0)])
    assert wt._recent_stall("web", now) == 90.0
    real = workers.time.monotonic
    try:
        workers.time.monotonic = lambda: now
        assert wt.overload() is None
        # two feeds apart, neither gets to 2 minutes
        wt._stalls["fw"] = workers.deque([(now - 5, 100.0)])
        assert wt.overload() is None
        # same feed 40 s more: now it is
        wt._stalls["web"].append((now - 1, 40.0))
        ov = wt.overload()
        assert ov is not None and ov["feed"] == "web" and ov["stall_seconds"] == 130.0
        # what falls out of the 5 minute window doesnt count anymore
        workers.time.monotonic = lambda: now + 400
        assert wt.overload() is None
        # a brake still going counts too, before its over
        wt._stall_since["fw"] = now + 400 - 150
        ov = wt.overload()
        assert ov is not None and ov["feed"] == "fw" and ov["stall_seconds"] == 150.0
    finally:
        workers.time.monotonic = real
