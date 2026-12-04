"""Log API: sign-in, rights per API user, request checks and the stream itself."""
from __future__ import annotations

import asyncio
import json
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from backend import audit
from backend.api import logapi_routes
from backend.auth import store as store_module
from backend.auth.models import ALL_PERMISSIONS, PERM_API_USERS, PERM_LOGS, PERM_LOGS_OBF
from backend.auth.store import AdminStore, get_admin_store
from backend.auth.throttle import LoginThrottle
from backend.auth.tokens import create_session_token, decode_session_token
from backend.config import FW_COLUMNS, settings
from backend.ingest import parser
from backend.ingest.hub import get_hub
from backend.ingest.models import FilterField, FilterGroup, FilterOp, FilterSpec
from backend.ingest.redact import REDACTED_FIELDS
from backend.logapi import streams, tokens, users
from backend.logapi.filters import StreamRequest, build_feeds, build_groups, build_source_scope
from backend.logapi.scope import IPScope, parse_span, too_broad

ADMIN = "/api/admin/api-users"
STREAM = "/api/v1/logs/stream"
ACCESS = "/api/v1/logs/access"
IP = "10.20.30.40"


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "admin_store_path", str(tmp_path / "admins.json"))
    monkeypatch.setattr(settings, "audit_enabled", True)
    monkeypatch.setattr(audit, "_DIR", tmp_path / "audit")
    monkeypatch.setattr(store_module, "_store", AdminStore())
    monkeypatch.setattr(users, "_PATH", tmp_path / "api_users.json")
    monkeypatch.setattr(logapi_routes, "_throttle", LoginThrottle())
    monkeypatch.setattr(streams, "_shutting_down", False)
    store = get_admin_store()
    store.create("admin", "password1")
    store.create_group("Administrators", ALL_PERMISSIONS, members=[{"type": "local", "ref": "admin"}])
    yield
    assert not streams._streams, "a stream was left behind"


def _client(host: str = "127.0.0.1", base_url: str = "http://testserver") -> TestClient:
    from backend.main import app

    return TestClient(app, client=(host, 50000), base_url=base_url)


def _login(username: str = "admin") -> TestClient:
    # Set the session directly. A real login writes admins.json every time, and Windows
    # likes to lock that file for a moment if you do it often enough.
    c = _client()
    c.cookies.set(settings.session_cookie_name, create_session_token(username, username))
    return c


def _create(name: str = "reader", **values) -> tuple[dict, str]:
    r = _login().post(ADMIN, json={"username": name, "all_ips": True, **values})
    assert r.status_code == 200, r.text
    return users.get(name), r.json()["secret"]


def _token(secret: str, name: str = "reader") -> str:
    r = _client().post("/api/auth/token", json={"username": name, "secret": secret})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _code(response) -> tuple[int, str]:
    return response.status_code, response.json()["detail"]["code"]


def _fw_row(**values: str) -> list[str]:
    row = [""] * len(FW_COLUMNS)
    for key, value in {"type": "fw", **values}.items():
        row[FW_COLUMNS.index(key)] = value
    return row


def _stream(entry: dict, **body) -> streams.LogStream:
    request = StreamRequest(actor="test", **body)
    groups, join = build_groups(request, entry)
    return streams.LogStream(
        entry, actor="test", ip="127.0.0.1", scope=build_source_scope(request, entry),
        groups=groups, join=join, feeds=build_feeds(request, entry),
    )


# ── IP ranges ───────────────────────────────────────────────────────
def test_scope_merges_neighbours_and_needs_full_coverage():
    scope = IPScope([parse_span("10.20.30.0/24"), parse_span("10.20.31.0/24")])
    assert scope.covers(parse_span("10.20.30.0/23"))
    assert not scope.covers(parse_span("10.20.31.0-10.20.32.1"))  # only half of it is allowed
    assert scope.matches("10.20.31.255") and not scope.matches("10.20.32.0")
    assert not scope.matches("") and not scope.matches("not-an-ip")
    assert not IPScope([]).matches(IP)


def test_scope_compares_ipv6_as_a_number_and_never_mixes_versions():
    scope = IPScope([parse_span("2001:db8::/64")])
    assert scope.matches("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert not IPScope([parse_span("0.0.0.0/0")]).matches("::1")


@pytest.mark.parametrize(
    "bad", ["", "10.20.30", "10.20.30.0/33", "10.20.30.*", "fe80::1%eth0", "10.20.30.1-::1"]
)
def test_invalid_spans_are_rejected(bad):
    assert parse_span(bad) is None


def test_too_broad_uses_the_same_limit_as_the_live_view():
    assert not too_broad(parse_span("10.20.30.0/23")) and too_broad(parse_span("10.20.28.0/22"))
    assert not too_broad(parse_span("2001:db8::/64")) and too_broad(parse_span("2001:db8::/63"))


# ── Sign-in ─────────────────────────────────────────────────────────
def test_secret_is_shown_once_and_only_stored_as_a_hash():
    _, secret = _create()
    assert secret not in users._PATH.read_text(encoding="utf-8")
    listing = _login().get(ADMIN)
    assert secret not in listing.text
    assert "secret_hash" not in listing.text and '"rev"' not in listing.text


def test_token_opens_the_log_api_and_nothing_else():
    _, secret = _create()
    token = _token(secret)
    c = _client()
    assert c.get(ACCESS, headers=_bearer(token)).json()["username"] == "reader"
    for path in ("/api/stream/samples", "/api/admin/status", "/api/auth/me", "/api/prefs", ADMIN):
        assert c.get(path, headers=_bearer(token)).status_code == 401, path


def test_api_token_and_browser_session_are_not_interchangeable():
    # same name as the local admin account, this is the nasty case
    _, secret = _create("admin")
    token = _token(secret, "admin")
    assert decode_session_token(token) is None
    c = _client()
    c.cookies.set(settings.session_cookie_name, token)
    assert c.get("/api/auth/me").status_code == 401

    session = create_session_token("admin", "admin")
    assert tokens.decode(session) is None
    assert _code(_client().get(ACCESS, headers=_bearer(session))) == (401, "invalid_token")


def test_wrong_locked_and_expired_look_the_same():
    _, secret = _create()
    c = _client()

    def attempt(value: str):
        return c.post("/api/auth/token", json={"username": "reader", "secret": value})

    answers = [attempt("wrong")]
    users.update("reader", {"enabled": False})
    answers.append(attempt(secret))
    users.update("reader", {"enabled": True})
    data = json.loads(users._PATH.read_text(encoding="utf-8"))
    data["users"][0]["expires_on"] = (date.today() - timedelta(days=1)).isoformat()
    users._PATH.write_text(json.dumps(data), encoding="utf-8")
    answers.append(attempt(secret))
    answers.append(c.post("/api/auth/token", json={"username": "nobody", "secret": secret}))
    assert all(_code(a) == (401, "invalid_credentials") for a in answers)
    assert len({a.text for a in answers}) == 1


def test_throttle_is_per_api_user_and_separate_from_the_ui(monkeypatch):
    monkeypatch.setattr(settings, "login_max_failures", 2)
    _, secret = _create()
    _, other = _create("other")
    c = _client()
    for _ in range(2):
        c.post("/api/auth/token", json={"username": "reader", "secret": "wrong"})
    blocked = c.post("/api/auth/token", json={"username": "reader", "secret": secret})
    assert _code(blocked) == (429, "login_throttled")
    assert int(blocked.headers["Retry-After"]) >= 1
    _token(other, "other")
    ui = _client().post("/api/auth/login", json={"username": "reader", "password": "wrong"})
    assert ui.status_code == 401  # and not 429


@pytest.mark.parametrize("change", [
    {"personal_data": True}, {"max_streams": 3}, {"client_ips": ["198.51.100.0/24"]}, {"enabled": False},
    {"expires_on": (date.today() + timedelta(days=5)).isoformat()},
])
def test_changing_rights_invalidates_tokens(change):
    _, secret = _create()
    token = _token(secret)
    assert _login().put(f"{ADMIN}/reader", json=change).status_code == 200
    assert _code(_client().get(ACCESS, headers=_bearer(token))) == (401, "invalid_token")


def test_a_note_keeps_tokens_and_a_second_token_keeps_the_first():
    _, secret = _create()
    first = _token(secret)
    _token(secret)
    _login().put(f"{ADMIN}/reader", json={"note": "new"})
    assert _client().get(ACCESS, headers=_bearer(first)).status_code == 200


def test_rotated_secret_and_recreated_user_refuse_the_old_credentials():
    _, secret = _create()
    token = _token(secret)
    fresh = _login().post(f"{ADMIN}/reader/secret").json()["secret"]
    assert fresh != secret
    assert _client().get(ACCESS, headers=_bearer(token)).status_code == 401
    old = _client().post("/api/auth/token", json={"username": "reader", "secret": secret})
    assert _code(old) == (401, "invalid_credentials")

    token = _token(fresh)
    assert _login().delete(f"{ADMIN}/reader").status_code == 200
    _create()
    assert _client().get(ACCESS, headers=_bearer(token)).status_code == 401


def test_unreadable_store_denies_access_and_is_not_overwritten():
    _, secret = _create()
    token = _token(secret)
    users._PATH.write_text("{broken", encoding="utf-8")
    c = _client()
    assert _code(c.get(ACCESS, headers=_bearer(token))) == (503, "store_unavailable")
    body = {"username": "reader", "secret": secret}
    assert _code(c.post("/api/auth/token", json=body)) == (503, "store_unavailable")
    assert _login().post(ADMIN, json={"username": "fresh", "all_ips": True}).status_code == 503
    assert users._PATH.read_text(encoding="utf-8") == "{broken"


def test_invalid_bodies_follow_the_contract_and_never_echo_the_secret():
    c = _client()
    for raw in (b"", b"[]", b"{", b'{"username":"a"}', b'{"username":"\\ud800","secret":"x"}', b"[" * 5000):
        assert _code(c.post("/api/auth/token", content=raw)) == (422, "invalid_request")
    r = c.post("/api/auth/token", json={"username": "a", "secret": "s3cr3t" * 100})
    assert _code(r) == (422, "invalid_request") and "s3cr3t" not in r.text


# ── Where may a client connect from ─────────────────────────────────
@pytest.mark.parametrize("header", ["X-Forwarded-For", "X-Real-IP", "Forwarded"])
def test_loopback_with_a_proxy_header_is_not_local(header):
    _, secret = _create()
    token = _token(secret)
    c = _client()
    extra = {header: "127.0.0.1"}
    r = c.post("/api/auth/token", json={"username": "reader", "secret": secret}, headers=extra)
    assert _code(r) == (403, "client_not_allowed")
    assert _code(c.get(ACCESS, headers={**_bearer(token), **extra})) == (403, "client_not_allowed")


def test_network_access_needs_a_listed_client_and_https():
    _, secret = _create(client_ips=["198.51.100.0/24"])
    body = {"username": "reader", "secret": secret}

    def attempt(host: str, scheme: str):
        return _client(host, f"{scheme}://testserver").post("/api/auth/token", json=body)

    assert attempt("198.51.100.7", "https").status_code == 200
    assert attempt("::ffff:198.51.100.7", "https").status_code == 200
    assert _code(attempt("198.51.100.7", "http")) == (403, "client_not_allowed")
    assert _code(attempt("203.0.113.7", "https")) == (403, "client_not_allowed")
    # from outside you must not be able to tell which names exist
    unknown = _client("203.0.113.7", "https://testserver").post(
        "/api/auth/token", json={"username": "nobody", "secret": secret}
    )
    assert unknown.text == attempt("203.0.113.7", "https").text
    # a valid token does not help from the wrong address either
    stolen = _client("203.0.113.7", "https://testserver").get(ACCESS, headers=_bearer(_token(secret)))
    assert _code(stolen) == (403, "client_not_allowed")


@pytest.mark.parametrize("entry", ["127.0.0.1", "0.0.0.0/0", "126.0.0.0-128.0.0.0", "::1", "::/0"])
def test_loopback_cannot_be_listed_as_a_client(entry):
    r = _login().post(ADMIN, json={"username": "reader", "all_ips": True, "client_ips": [entry]})
    assert r.status_code == 400


# ── Rights and filters ──────────────────────────────────────────────
def _attempt(body: dict, **rights):
    """A request that has to be refused BEFORE the first byte."""
    _, secret = _create(**rights)
    return _client().post(STREAM, headers=_bearer(_token(secret)), json={"actor": "a", **body})


def _filter(field: str, value: str, **extra) -> dict:
    return {"groups": [{"items": [{"field": field, "value": value}]}], **extra}


def _ip_filter(field: str, value: str, **extra) -> dict:
    return _filter(field, value, src_ips=[IP], **extra)


LIMITED = {"all_ips": False, "src_ips": ["10.20.30.0/24"]}


@pytest.mark.parametrize("body, rights, expected", [
    ({}, {}, (422, "src_ips_required")),
    ({"src_ips": [], "groups": []}, {}, (422, "src_ips_required")),
    # another filter does not replace the source IP, not even src_ip inside groups
    (_filter("dst_port", "443"), {}, (422, "src_ips_required")),
    (_filter("src_ip", IP), {}, (422, "src_ips_required")),
    (_filter("dst_port", "443"), LIMITED, (422, "src_ips_required")),
    ({"src_ips": ["10.20.31.1"]}, LIMITED, (403, "src_ip_not_allowed")),
    ({"src_ips": ["10.20.30.1", "10.20.31.1"]}, LIMITED, (403, "src_ip_not_allowed")),
    ({"src_ips": ["10.20.30.0/23"]}, LIMITED, (403, "src_ip_not_allowed")),
    ({"src_ips": ["10.20.*"]}, {}, (422, "src_ip_invalid")),
    ({"src_ips": ["10.0.0.0/8"]}, {}, (422, "src_ip_too_broad")),
    ({"src_ips": [IP] * 51}, {}, (422, "too_many_src_ips")),
    ({"src_ips": [IP], "feeds": ["xyz"]}, {}, (422, "feed_unknown")),
    ({"src_ips": [IP], "feeds": ["dns"]}, {"feeds": ["web"]}, (403, "feed_not_allowed")),
    ({"src_ips": [IP], "feeds": []}, {}, (422, "invalid_request")),
    (_ip_filter("nonsense", "x"), {}, (422, "field_unknown")),
    (_ip_filter("dst_port", "443"), {"filter_fields": ["host"]}, (403, "field_not_allowed")),
    (_ip_filter("dst_port", " "), {}, (422, "filter_invalid")),
    (_ip_filter("host", "*?*"), {}, (422, "filter_invalid")),
    (_ip_filter("host", "a*b*c*d*e"), {}, (422, "filter_invalid")),
    (_ip_filter("host", "x" * 257), {}, (422, "filter_invalid")),
    (_ip_filter("dst_ip", "10.20.30"), {}, (422, "filter_invalid")),
    (_ip_filter("dst_ip", "10.0.0.0/8"), {}, (422, "filter_too_broad")),
    ({"src_ips": [IP], "groups": [{"items": []}]}, {}, (422, "filter_invalid")),
    ({"src_ips": [IP], "groups": [{"items": [{"field": "host", "value": "a"}] * 21}]}, {},
     (422, "too_many_filters")),
    (_ip_filter("host", "a", join="xor"), {}, (422, "invalid_request")),
    ({"src_ip": [IP]}, {}, (422, "invalid_request")),  # the classic slip must not open anything
    ({"src_ips": [IP], "actor": "  "}, {}, (422, "invalid_request")),
])
def test_requests_are_refused_with_a_fixed_code(body, rights, expected):
    assert _code(_attempt(body, **rights)) == expected


@pytest.mark.parametrize("field", REDACTED_FIELDS)
def test_personal_fields_cannot_be_filtered_without_clear_text(field):
    # not even when somebody ticked the field explicitly
    r = _attempt(_ip_filter(field, "max*"), filter_fields=[field])
    assert _code(r) == (422, "field_denied")


def test_access_only_reports_filter_fields_that_really_apply():
    _, secret = _create(filter_fields=["user", "host"])
    assert _client().get(ACCESS, headers=_bearer(_token(secret))).json()["filter_fields"] == ["host"]


def test_source_ips_cannot_be_bypassed_with_or():
    entry, _ = _create(**LIMITED)
    stream = _stream(entry, src_ips=[IP], join="or", groups=[
        {"items": [{"field": "src_ip", "value": "10.20.99.9"}]},
        {"items": [{"field": "dst_port", "value": "443"}]},
    ])
    assert not stream.wants(_fw_row(src_ip="10.20.99.9", dst_port="443"))
    assert not stream.wants(_fw_row(src_ip="10.20.30.41", dst_port="443"))
    assert not stream.wants(_fw_row(src_ip=IP, dst_port="80"))
    assert stream.wants(_fw_row(src_ip=IP, dst_port="443"))


def test_feed_restriction_applies_without_groups():
    entry, _ = _create(feeds=["web"])
    assert not _stream(entry, src_ips=[IP]).wants(_fw_row(src_ip=IP))


def test_unfiltered_means_everything_but_never_more_than_allowed():
    everything, _ = _create("everything", unfiltered=True)
    stream = _stream(everything)
    assert stream.wants(_fw_row(src_ip=IP)) and stream.wants(_fw_row(src_ip="not-an-ip"))
    assert _stream(everything, src_ips=["10.0.0.0/8"]).wants(_fw_row(src_ip="10.200.0.1"))

    limited, _ = _create("limited", unfiltered=True, all_ips=False, src_ips=["10.0.0.0/8"])
    stream = _stream(limited)
    assert stream.wants(_fw_row(src_ip="10.200.0.1"))
    assert not stream.wants(_fw_row(src_ip="192.0.2.1"))


def test_personal_fields_are_missing_unless_clear_text_is_granted():
    row = _fw_row(src_ip=IP, **{f: "Hidden" for f in REDACTED_FIELDS if f in FW_COLUMNS})
    seen = {}
    for name, clear in (("without", False), ("with", True)):
        entry, _ = _create(name, personal_data=clear)
        stream = _stream(entry, src_ips=[IP])
        hub = get_hub()
        hub.register(stream)
        try:
            hub.handle_fields(row)
        finally:
            hub.unregister(stream)
        seen[name] = stream.take().decode()
    assert "Hidden" not in seen["without"] and "Hidden" in seen["with"]
    record = json.loads(seen["without"])["record"]
    assert not set(REDACTED_FIELDS) & record.keys()
    assert record["src_ip"] == IP
    assert set(REDACTED_FIELDS) <= json.loads(seen["with"])["record"].keys()


def test_slow_client_drops_and_counts_instead_of_growing(monkeypatch):
    monkeypatch.setattr(streams, "BUFFER_MAX", 5)
    entry, _ = _create()
    stream = _stream(entry, src_ips=[IP])
    hub = get_hub()
    hub.register(stream)
    try:
        for _ in range(8):
            hub.handle_fields(_fw_row(src_ip=IP))
    finally:
        hub.unregister(stream)
    assert (stream.buffered, stream.accepted, stream.dropped) == (5, 5, 3)


# ── Life of a stream (plain ASGI, always with a time limit) ─────────
class _Wire:
    """The other end of a stream: collects lines, can hang up or just hang."""

    def __init__(self) -> None:
        self.status = 0
        self.headers: dict[str, str] = {}
        self.raw = b""
        self.finished = False
        self.gone = asyncio.Event()
        self.hang = False

    async def receive(self) -> dict:
        await self.gone.wait()
        return {"type": "http.disconnect"}

    async def send(self, message: dict) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.headers = {k.decode(): v.decode() for k, v in message["headers"]}
            return
        if self.hang:
            await asyncio.Event().wait()
        self.raw += message.get("body", b"")
        self.finished = not message.get("more_body", False)

    @property
    def messages(self) -> list[dict]:
        return [json.loads(line) for line in self.raw.splitlines()]

    async def until(self, kind: str) -> dict:
        while True:
            for message in self.messages:
                if message["type"] == kind:
                    return message
            await asyncio.sleep(0.005)


def _serve(stream: streams.LogStream, wire: _Wire) -> asyncio.Task:
    response = streams.LogStreamResponse(stream, feed_state=lambda: {"ever": True}, description="test")
    return asyncio.create_task(response({"type": "http"}, wire.receive, wire.send))


def _run(coro) -> None:
    async def limited() -> None:
        await asyncio.wait_for(coro, 10)

    asyncio.run(limited())


def test_stream_delivers_records_and_frees_its_slot_on_disconnect():
    entry, _ = _create()

    async def scenario() -> None:
        wire = _Wire()
        stream = _stream(entry, src_ips=[IP])
        task = _serve(stream, wire)
        start = await wire.until("start")
        assert wire.status == 200 and wire.headers["content-type"].startswith("application/x-ndjson")
        assert wire.headers["x-accel-buffering"] == "no" and 0 < start["expires_in"] <= 1800
        get_hub().handle_fields(_fw_row(src_ip="10.20.30.41"))
        get_hub().handle_fields(_fw_row(src_ip=IP))
        assert (await wire.until("record"))["record"]["src_ip"] == IP
        assert streams.count("reader") == 1

        wire.gone.set()  # client hangs up while nothing at all is coming in
        await task
        assert streams.count("reader") == 0 and stream not in get_hub()._views
        assert sum(m["type"] == "record" for m in wire.messages) == 1

    _run(scenario())
    events = [(e["event"], e["user"]) for e in audit.query()]
    assert (audit.API_STREAM_START, "api:reader") in events
    assert (audit.API_STREAM_END, "api:reader") in events


def test_stream_limit_refuses_before_the_first_byte_and_zero_is_unlimited():
    _create("one", max_streams=1)
    _create("many", max_streams=0, max_minutes=0)

    async def scenario() -> None:
        first, second = _Wire(), _Wire()
        running = _serve(_stream(users.get("one"), src_ips=[IP]), first)
        await first.until("start")
        await _serve(_stream(users.get("one"), src_ips=[IP]), second)
        assert second.status == 429 and int(second.headers["retry-after"]) >= 1
        assert json.loads(second.raw)["detail"]["code"] == "too_many_streams"
        first.gone.set()
        await running

        wires = [_Wire() for _ in range(25)]
        tasks = [_serve(_stream(users.get("many"), src_ips=[IP]), w) for w in wires]
        for wire in wires:
            assert (await wire.until("start"))["expires_in"] is None
            wire.gone.set()
        await asyncio.gather(*tasks)

    _run(scenario())


def test_stream_ends_after_max_records():
    entry, _ = _create(max_records=2)

    async def scenario() -> None:
        wire = _Wire()
        task = _serve(_stream(entry, src_ips=[IP]), wire)
        await wire.until("start")
        for _ in range(5):
            get_hub().handle_fields(_fw_row(src_ip=IP))
        await task
        kinds = [m["type"] for m in wire.messages]
        assert kinds == ["start", "record", "record", "end"] and wire.finished
        assert wire.messages[-1] == {"type": "end", "code": "max_records", "dropped": 0}

    _run(scenario())


@pytest.mark.parametrize("how", ["file", "direct"])
def test_revoked_stream_ends_without_sending_what_is_buffered(how, monkeypatch):
    monkeypatch.setattr(streams, "STATS_SECONDS", 0.05)
    entry, _ = _create()

    async def scenario() -> None:
        wire = _Wire()
        task = _serve(_stream(entry, src_ips=[IP]), wire)
        await wire.until("stats")  # the heartbeat comes even without records
        if how == "file":  # changed behind the UI's back
            users.update("reader", {"personal_data": True})
        else:
            get_hub().handle_fields(_fw_row(src_ip=IP))
            streams.end_user("reader")
        await task
        assert wire.messages[-1]["code"] == "revoked" and wire.finished
        assert not any(m["type"] == "record" for m in wire.messages)

    _run(scenario())


def test_stream_ends_at_max_duration_and_on_shutdown(monkeypatch):
    monkeypatch.setattr(streams, "STATS_SECONDS", 0.05)
    entry, _ = _create()

    async def scenario() -> None:
        wire = _Wire()
        stream = _stream(entry, src_ips=[IP])
        stream._hard_end = 0.0
        await _serve(stream, wire)
        assert wire.messages[-1]["code"] == "max_duration"

        wire = _Wire()
        task = _serve(_stream(entry, src_ips=[IP]), wire)
        await wire.until("start")
        streams.end_all()
        await task
        assert wire.messages[-1]["code"] == "shutdown"

    _run(scenario())


def test_hanging_write_is_aborted(monkeypatch):
    monkeypatch.setattr(streams, "WRITE_TIMEOUT_SECONDS", 0.05)
    entry, _ = _create()

    async def scenario() -> None:
        wire = _Wire()
        wire.hang = True
        await _serve(_stream(entry, src_ips=[IP]), wire)
        assert streams.count("reader") == 0

    _run(scenario())
    assert any("client_too_slow" in e["detail"] for e in audit.query())


def test_long_filters_end_up_in_the_audit_log_completely():
    entry, _ = _create()
    stream = _stream(entry, src_ips=[IP])
    text = ",".join(f"10.20.{i}.0-10.20.{i}.255" for i in range(50))
    streams._audit(audit.API_STREAM_START, stream, text)
    entries = [e["detail"] for e in audit.query() if e["event"] == audit.API_STREAM_START]
    assert len(entries) > 1
    assert "".join(e.split("] ", 1)[1] for e in reversed(entries)) == text


# ── Management ──────────────────────────────────────────────────────
def _admin_with(*permissions: str) -> TestClient:
    store = get_admin_store()
    store.create("manager", "password1")
    store.create_group("Managers", frozenset(permissions), members=[{"type": "local", "ref": "manager"}])
    return _login("manager")


def test_management_needs_its_own_permission():
    c = _admin_with(PERM_LOGS)
    assert c.get(ADMIN).status_code == 403
    assert c.post(ADMIN, json={"username": "x1", "all_ips": True}).status_code == 403
    assert _client().get(ADMIN).status_code == 401


def test_nobody_can_grant_or_take_over_more_than_they_see():
    _create("clear", personal_data=True)
    c = _admin_with(PERM_API_USERS, PERM_LOGS_OBF)
    assert c.post(ADMIN, json={"username": "masked", "all_ips": True}).status_code == 200
    assert c.post(ADMIN, json={"username": "x1", "all_ips": True, "personal_data": True}).status_code == 403
    assert c.put(f"{ADMIN}/masked", json={"personal_data": True}).status_code == 403
    # a new secret would be a takeover of the clear text login
    assert c.post(f"{ADMIN}/clear/secret").status_code == 403
    assert c.put(f"{ADMIN}/clear", json={"client_ips": ["198.51.100.1"]}).status_code == 403
    assert c.put(f"{ADMIN}/clear", json={"personal_data": False}).status_code == 403
    # locking always works, unlocking does not
    assert c.put(f"{ADMIN}/clear", json={"enabled": False}).status_code == 200
    assert c.put(f"{ADMIN}/clear", json={"enabled": True}).status_code == 403


def test_without_log_access_you_cannot_create_an_api_user():
    c = _admin_with(PERM_API_USERS)
    assert c.post(ADMIN, json={"username": "x1", "all_ips": True}).status_code == 403


@pytest.mark.parametrize("values", [
    {},  # neither "all" nor a source IP, this must never quietly turn into "all"
    {"src_ips": ["rubbish"]},
    {"all_ips": True, "feeds": []},
    {"all_ips": True, "feeds": ["xyz"]},
    {"all_ips": True, "filter_fields": ["xyz"]},
    {"all_ips": True, "max_records": -1},
    {"all_ips": True, "max_streams": 101},
    {"all_ips": True, "expires_on": "2020-01-01"},
    {"all_ips": True, "expires_on": "tomorrow"},
])
def test_invalid_rights_are_refused(values):
    assert _login().post(ADMIN, json={"username": "reader", **values}).status_code == 400
    assert users.get("reader") is None


def test_defaults_are_restrictive():
    entry, _ = _create()
    assert entry["personal_data"] is False and entry["unfiltered"] is False
    assert entry["client_ips"] == [] and not set(entry["filter_fields"]) & set(REDACTED_FIELDS)


def test_unknown_user_and_duplicate_name():
    _create()
    c = _login()
    assert c.post(ADMIN, json={"username": "READER", "all_ips": True}).status_code == 400
    assert c.put(f"{ADMIN}/nobody", json={"note": "x"}).status_code == 404
    assert c.post(f"{ADMIN}/nobody/secret").status_code == 404
    assert c.delete(f"{ADMIN}/nobody").status_code == 404


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_generated_api_docs_are_not_public(path):
    assert _client().get(path).status_code == 404


def test_api_limit_ignores_the_live_flow_setting(monkeypatch):
    # the setting is for the live flow only. API users get wider access via `unfiltered`
    monkeypatch.setattr(settings, "filter_min_ipv4_prefix", 16)
    monkeypatch.setattr(settings, "filter_min_ipv6_prefix", 48)
    assert too_broad(parse_span("10.20.0.0/16")) and not too_broad(parse_span("10.20.30.0/23"))
    assert too_broad(parse_span("2001:db8::/48")) and not too_broad(parse_span("2001:db8::/64"))
    assert _code(_attempt({"src_ips": ["10.20.0.0/16"]})) == (422, "src_ip_too_broad")


def test_running_api_streams_keep_the_fixed_limit(monkeypatch):
    # a stricter live flow setting must not quietly drop a /23 the API already accepted,
    # that would make an AND group match more than asked for
    monkeypatch.setattr(settings, "filter_min_ipv4_prefix", 24)
    group = FilterGroup(op=FilterOp.OR, items=[FilterSpec(field=FilterField.DST_IP, value="10.20.30.0/23")])
    assert streams.LogStream.prefix_limits == (23, 64)
    assert len(parser.compile_groups([group], streams.LogStream.prefix_limits)) == 1
    assert parser.compile_groups([group]) == []  # the live flow follows the setting
