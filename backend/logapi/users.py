"""API users: which system may do what.

They have their own namespace and are **not** local accounts. An API user cannot sign
in to the UI and holds none of the permissions from ``auth.models``. Everything it may
do is in its own entry:

    personal_data  all fields in clear text, otherwise without those from ``redact.py``
    unfiltered     may stream without a source IP, or with no filter at all.
                   Off means a source IP is mandatory
    all_ips        every source IP, otherwise ONLY the entries in ``src_ips``
    feeds          allowed feeds (web/fw/dns)
    filter_fields  fields it may filter on, on top of the source IP
    max_records    records per stream        (0 = unlimited)
    max_streams    streams at the same time  (0 = unlimited)
    max_minutes    runtime per stream        (0 = unlimited)
    client_ips     client addresses that may connect over https (empty = local only)
    expires_on     last valid day            (empty = never expires)

**Secret:** the server generates it (256 random bits) and shows it exactly once. Only
the SHA-256 hash is stored. A slow password hash like the one for the accounts would
gain nothing, nobody guesses 256 bits, but it would stall the ingest loop on every
sign-in.

**rev** goes up with every change to rights, lock, expiry or secret. Tokens and streams
remember the value they started with and are done as soon as it differs.

If the file is there but cannot be read, access is denied and NOTHING gets written.
Treating it as empty would wipe every API user on the next save.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
from datetime import date, datetime, timezone
from pathlib import Path

from backend.config import FEED_COLUMNS, PROJECT_ROOT
from backend.ingest.models import FilterField
from backend.ingest.redact import REDACTED_FIELDS
from backend.logapi.scope import parse_span
from backend.logging_config import get_logger

log = get_logger("logapi.users")

_PATH: Path = PROJECT_ROOT / "backend" / "data" / "api_users.json"
_lock = threading.RLock()

FILTER_FIELDS: tuple[str, ...] = tuple(f.value for f in FilterField)
DEFAULT_FILTER_FIELDS: tuple[str, ...] = tuple(f for f in FILTER_FIELDS if f not in REDACTED_FIELDS)

MAX_IP_ENTRIES = 200
MAX_NOTE = 200
# limit -> highest value. 0 is always "unlimited", no special cases
LIMITS: dict[str, int] = {
    "max_records": 100_000_000,
    "max_streams": 100,
    "max_minutes": 10_080,  # a week
}

_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{1,63}")

# Changing one of these ends tokens and streams. A new note does not, nobody wants to
# lose a running stream because of a typo fix.
_RIGHTS = (
    "enabled", "personal_data", "unfiltered", "all_ips", "src_ips", "feeds", "filter_fields",
    "max_records", "max_streams", "max_minutes", "client_ips", "expires_on",
)


class ApiUserError(ValueError):
    """Invalid input, the message is meant for the UI."""


class StoreUnavailable(RuntimeError):
    """The file exists but cannot be read, or cannot be written."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


# ── File ───────────────────────────────────────────────────────────
def _read() -> dict[str, dict]:
    try:
        raw = _PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError) as exc:
        log.error("logapi.users.read_failed", error=str(exc))
        raise StoreUnavailable("The API user data cannot be read.") from exc
    try:
        out = {}
        for entry in json.loads(raw)["users"]:
            # without these two there is nothing to check against
            if not isinstance(entry["rev"], int) or not isinstance(entry["secret_hash"], str):
                raise TypeError("rev/secret_hash")
            out[str(entry["username"])] = entry
        return out
    except (ValueError, KeyError, TypeError) as exc:
        log.error("logapi.users.corrupt", error=f"{type(exc).__name__}: {exc}")
        raise StoreUnavailable("The API user data is damaged.") from exc


def _write(users: dict[str, dict]) -> None:
    try:
        _PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = _PATH.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps({"users": list(users.values())}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        os.replace(tmp, _PATH)
    except OSError as exc:
        log.error("logapi.users.write_failed", error=str(exc))
        raise StoreUnavailable("The API user data could not be saved.") from exc


# ── Validation ─────────────────────────────────────────────────────
def _expired(entry: dict) -> bool:
    raw = entry.get("expires_on")
    if not raw:
        return False
    try:
        return date.today() > date.fromisoformat(str(raw))
    except ValueError:
        return True  # a date we cannot read must never mean "valid forever"


def _ip_entries(raw: list[str], label: str) -> list[str]:
    out: list[str] = []
    for item in raw:
        text = item.strip()
        if not text:
            continue
        if parse_span(text) is None:
            raise ApiUserError(f"{label}: '{text}' is not a valid IP, network or range.")
        if text not in out:
            out.append(text)
    if len(out) > MAX_IP_ENTRIES:
        raise ApiUserError(f"{label}: at most {MAX_IP_ENTRIES} entries.")
    return out


def _subset(raw: list[str], known, label: str) -> list[str]:
    """Known values only, in a fixed order. Anything unknown is refused."""
    unknown = sorted(set(raw) - set(known))
    if unknown:
        raise ApiUserError(f"{label}: unknown value {', '.join(unknown)}.")
    return [k for k in known if k in raw]


# Loopback as an allowed client would mean: every request through the proxy that lost
# its real address on the way counts as allowed. And yes, 0.0.0.0/0 contains it too,
# nice try.
_LOOPBACK = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:127.0.0.0/104"),
)


def _contains_loopback(entry: str) -> bool:
    span = parse_span(entry)
    if span is None:
        return True
    version, lo, hi = span
    return any(
        net.version == version and lo <= int(net.broadcast_address) and int(net.network_address) <= hi
        for net in _LOOPBACK
    )


def _clean(values: dict, *, old: dict | None = None) -> dict:
    """Validate the rights. Invalid input is refused, never quietly dropped."""
    out = dict(values)
    out["note"] = str(out.get("note") or "").strip()[:MAX_NOTE]

    out["feeds"] = _subset(out["feeds"], FEED_COLUMNS, "Feeds")
    out["filter_fields"] = _subset(out["filter_fields"], FILTER_FIELDS, "Filter fields")
    if not out["feeds"]:
        raise ApiUserError("Select at least one feed.")

    out["src_ips"] = [] if out["all_ips"] else _ip_entries(out["src_ips"], "Source IPs")
    if not out["all_ips"] and not out["src_ips"]:
        raise ApiUserError("Enter at least one source IP, or explicitly allow all of them.")

    out["client_ips"] = _ip_entries(out["client_ips"], "Client IPs")
    for item in out["client_ips"]:
        if _contains_loopback(item):
            raise ApiUserError(
                f"Client IPs: '{item}' contains loopback addresses. Local access is always allowed."
            )

    for key, top in LIMITS.items():
        if not 0 <= out[key] <= top:
            raise ApiUserError(f"{key}: must be between 0 (unlimited) and {top}.")

    raw = out.get("expires_on") or None
    if raw:
        try:
            day = date.fromisoformat(raw)
        except ValueError:
            raise ApiUserError("The expiry date is invalid.") from None
        raw = day.isoformat()
        # keeping the old date is fine, otherwise an expired entry could not be edited
        if day < date.today() and raw != (old or {}).get("expires_on"):
            raise ApiUserError("The expiry date is in the past.")
    out["expires_on"] = raw
    return out


# ── Reading ────────────────────────────────────────────────────────
def public(entry: dict) -> dict:
    """The entry for the admin backend, without the secret hash."""
    out = {k: v for k, v in entry.items() if k not in ("secret_hash", "rev")}
    out["expired"] = _expired(entry)
    return out


def list_users() -> list[dict]:
    return [public(u) for u in sorted(_read().values(), key=lambda u: u["username"])]


def get(username: str) -> dict | None:
    return _read().get(username.strip().lower())


def is_active(entry: dict) -> bool:
    return entry.get("enabled") is True and not _expired(entry)


def get_active(username: str) -> dict | None:
    """Only API users that exist, are not locked and have not expired."""
    entry = get(username)
    return entry if entry is not None and is_active(entry) else None


def effective_filter_fields(entry: dict) -> list[str]:
    """The filter fields that really apply. Never a personal one without clear text,
    otherwise you just guess names until records show up."""
    fields = entry.get("filter_fields") or []
    if entry.get("personal_data") is True:
        return list(fields)
    return [f for f in fields if f not in REDACTED_FIELDS]


def check_secret(entry: dict | None, secret: str) -> bool:
    """Check secret AND state. Locked, expired and wrong all look the same from outside."""
    stored = entry["secret_hash"] if entry else "0" * 64
    ok = hmac.compare_digest(_hash(secret).encode(), stored.encode())
    return ok and entry is not None and is_active(entry)


# ── Writing ────────────────────────────────────────────────────────
def create(username: str, values: dict, *, by: str) -> tuple[dict, str]:
    """Create one. Returns (entry, secret), and this is the only time you see the secret."""
    name = username.strip().lower()
    if not _NAME.fullmatch(name):
        raise ApiUserError("Name: 2 to 64 characters from a-z, 0-9, dot, dash and underscore.")
    secret = secrets.token_urlsafe(32)
    with _lock:
        users = _read()
        if name in users:
            raise ApiUserError("This API user already exists.")
        entry = {
            "username": name,
            **_clean(values),
            "secret_hash": _hash(secret),
            # Random start instead of 1. Delete a user, create it again with the same
            # name, and the old tokens would fit the new one otherwise.
            "rev": secrets.randbits(48),
            "created_at": _now(),
            "created_by": by,
            "last_login": None,
        }
        users[name] = entry
        _write(users)
    return entry, secret


def _existing(users: dict[str, dict], username: str) -> dict:
    entry = users.get(username.strip().lower())
    if entry is None:
        raise KeyError(username)
    return entry


def update(username: str, changes: dict) -> dict:
    with _lock:
        users = _read()
        entry = _existing(users, username)
        current = {k: entry.get(k) for k in (*_RIGHTS, "note")}
        cleaned = _clean({**current, **changes}, old=entry)
        if any(cleaned[k] != entry.get(k) for k in _RIGHTS):
            entry["rev"] += 1
        entry.update(cleaned)
        _write(users)
        return entry


def rotate_secret(username: str) -> tuple[dict, str]:
    secret = secrets.token_urlsafe(32)
    with _lock:
        users = _read()
        entry = _existing(users, username)
        entry["secret_hash"] = _hash(secret)
        entry["rev"] += 1
        _write(users)
        return entry, secret


def delete(username: str) -> None:
    with _lock:
        users = _read()
        del users[_existing(users, username)["username"]]
        _write(users)


def touch_login(username: str) -> None:
    """Remember the last sign-in. Display only, so it may fail without breaking anything."""
    with _lock:
        try:
            users = _read()
            _existing(users, username)["last_login"] = _now()
            _write(users)
        except (StoreUnavailable, KeyError):
            log.warning("logapi.users.touch_failed", user=username)
