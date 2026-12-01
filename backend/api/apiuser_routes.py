"""Managing API users in the admin backend (permission ``api_users``)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from backend import audit
from backend.auth.deps import require_permission
from backend.auth.models import PERM_API_USERS, PERM_LOGS, Principal
from backend.config import FEED_COLUMNS
from backend.ingest.redact import REDACTED_FIELDS
from backend.logapi import streams, users
from backend.logging_config import get_logger

router = APIRouter(prefix="/api/admin/api-users", tags=["admin"])
log = get_logger("api.apiusers")

_require = require_permission(PERM_API_USERS)


class ApiUserValues(BaseModel):
    """The rights of an API user. The defaults are tight on purpose: no personal fields,
    no source IPs filled in, a source IP required per stream, local access only."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    note: str = ""
    personal_data: bool = False
    unfiltered: bool = False
    all_ips: bool = False
    src_ips: list[str] = Field(default_factory=list)
    feeds: list[str] = Field(default_factory=lambda: list(FEED_COLUMNS))
    filter_fields: list[str] = Field(default_factory=lambda: list(users.DEFAULT_FILTER_FIELDS))
    max_records: int = 10_000
    max_streams: int = 20
    max_minutes: int = 30
    client_ips: list[str] = Field(default_factory=list)
    expires_on: str | None = None


class CreateApiUser(ApiUserValues):
    username: str


def _ensure_may_grant(principal: Principal, *values: dict) -> None:
    """No API user may see more of the logs than the person managing it.

    Otherwise somebody with only ``api_users``, or only the anonymised view, could build
    a clear text login, or take over an existing one by giving it a new secret.
    """
    if not principal.can_read_logs:
        raise HTTPException(status_code=403, detail="You need access to the logs yourself to do this.")
    if any(v.get("personal_data") for v in values) and not principal.has(PERM_LOGS):
        raise HTTPException(
            status_code=403,
            detail="API users with personal data can only be managed by someone who sees the logs in plain text.",
        )


def _run(fn, *args, **kwargs):
    """Call the store and turn its errors into the right HTTP status."""
    try:
        return fn(*args, **kwargs)
    except users.ApiUserError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except KeyError:
        raise HTTPException(status_code=404, detail="API user not found.") from None
    except users.StoreUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None


def _get(username: str) -> dict:
    entry = _run(users.get, username)
    if entry is None:
        raise HTTPException(status_code=404, detail="API user not found.")
    return entry


def _public(entry: dict) -> dict:
    return {**users.public(entry), "active_streams": streams.count(entry["username"])}


def _audit(request: Request, principal: Principal, detail: str) -> None:
    ip = audit.client_ip(request.headers, request.client.host if request.client else "")
    audit.record(audit.API_USER_CHANGE, user=principal.username, ip=ip, detail=detail)
    log.info("api.apiusers.changed", by=principal.username, detail=detail)


def _summary(entry: dict) -> str:
    """The rights that matter for security, as one line for the audit log."""
    source = "all" if entry["all_ips"] else f"{len(entry['src_ips'])} entries"
    return (
        f"enabled={entry['enabled']} personal_data={entry['personal_data']} "
        f"unfiltered={entry['unfiltered']} source_ips={source} feeds={','.join(entry['feeds'])} "
        f"max_records={entry['max_records']} max_streams={entry['max_streams']} "
        f"max_minutes={entry['max_minutes']} client_ips={len(entry['client_ips'])} "
        f"expires_on={entry['expires_on'] or '-'}"
    )


@router.get("")
async def list_api_users(_: Principal = Depends(_require)) -> dict:
    entries = _run(users.list_users)
    return {
        "users": [{**u, "active_streams": streams.count(u["username"])} for u in entries],
        # The form is built from this, so frontend and backend cannot drift apart.
        "catalog": {
            "feeds": list(FEED_COLUMNS),
            "filter_fields": list(users.FILTER_FIELDS),
            "personal_fields": list(REDACTED_FIELDS),
            "limits": users.LIMITS,
            "defaults": ApiUserValues().model_dump(),
        },
    }


@router.post("")
async def create_api_user(
    body: CreateApiUser, request: Request, principal: Principal = Depends(_require)
) -> dict:
    values = body.model_dump(exclude={"username"})
    _ensure_may_grant(principal, values)
    entry, secret = _run(users.create, body.username, values, by=principal.username)
    _audit(request, principal, f"created: {entry['username']} {_summary(entry)}")
    return {"user": _public(entry), "secret": secret}


@router.put("/{username}")
async def update_api_user(
    username: str, body: ApiUserValues, request: Request, principal: Principal = Depends(_require)
) -> dict:
    changes = body.model_dump(exclude_unset=True)
    before = _get(username)
    # Anyone who manages API users may lock one, that only ever takes something away.
    if changes != {"enabled": False}:
        _ensure_may_grant(principal, before, {**before, **changes})
    entry = _run(users.update, username, changes)
    if entry["rev"] != before["rev"]:
        streams.end_user(entry["username"])
    _audit(request, principal, f"changed: {entry['username']} {_summary(entry)}")
    return {"user": _public(entry)}


@router.post("/{username}/secret")
async def rotate_api_user_secret(
    username: str, request: Request, principal: Principal = Depends(_require)
) -> dict:
    _ensure_may_grant(principal, _get(username))
    entry, secret = _run(users.rotate_secret, username)
    streams.end_user(entry["username"])
    _audit(request, principal, f"new secret: {entry['username']}")
    return {"user": _public(entry), "secret": secret}


@router.delete("/{username}")
async def delete_api_user(
    username: str, request: Request, principal: Principal = Depends(_require)
) -> dict:
    entry = _get(username)
    _run(users.delete, username)
    streams.end_user(entry["username"])
    _audit(request, principal, f"deleted: {entry['username']}")
    return {"status": "ok"}
