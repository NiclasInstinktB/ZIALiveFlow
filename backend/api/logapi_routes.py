"""Log API for other systems: sign-in, rights and the log stream.

The contract for clients is docs/API.md. Every error from these endpoints looks like
``{"detail": {"code", "message"}}``. That is why the body is validated here and not by
FastAPI, its own 422 comes in a different shape.

All routes and dependencies are ``async`` on purpose, they run in the hub's event loop.
"""
from __future__ import annotations

from typing import TypeVar

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend import audit
from backend.api.stream_routes import _describe, _feed_state
from backend.auth.throttle import LoginThrottle
from backend.logapi import tokens, users
from backend.logapi.access import client_address, client_allowed
from backend.logapi.errors import api_error
from backend.logapi.filters import StreamRequest, build_feeds, build_groups, build_source_scope
from backend.logapi.streams import LogStream, LogStreamResponse
from backend.logging_config import get_logger

router = APIRouter(prefix="/api", tags=["api"])
log = get_logger("api.logapi")

# Its own brake, so failed sign-ins in the UI and on the API cannot lock each other
# out. Counted per IP AND API user.
_throttle = LoginThrottle()

_Model = TypeVar("_Model", bound=BaseModel)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    username: str = Field(min_length=1, max_length=64)
    secret: str = Field(min_length=1, max_length=256)


async def _parse(request: Request, model: type[_Model]) -> _Model:
    try:
        return model.model_validate_json(await request.body())
    except ValidationError as exc:
        # Field name and reason only. The input itself could be the secret.
        first = exc.errors(include_input=False, include_url=False, include_context=False)[0]
        where = ".".join(str(part) for part in first["loc"])[:80] or "body"
        raise api_error(422, "invalid_request", f"{where}: {first['msg'][:160]}") from None


def _unavailable() -> Exception:
    return api_error(503, "store_unavailable", "The API user data is not available.")


@router.post("/auth/token")
async def issue_token(request: Request, response: Response) -> dict:
    body = await _parse(request, TokenRequest)
    username = body.username.strip().lower()
    ip = client_address(request)
    try:
        entry = users.get(username)
    except users.StoreUnavailable:
        raise _unavailable() from None

    # BEFORE looking at the secret, so nobody else on the network can even start
    # guessing. Unknown names and names not allowed from here look the same.
    if not client_allowed(request, entry):
        log.warning("api.logapi.client_denied", user=username, ip=ip)
        audit.record(audit.API_LOGIN_FAIL, user=f"api:{username}", ip=ip, detail="client_not_allowed")
        raise api_error(403, "client_not_allowed", "Access from this address is not allowed.")

    key = _throttle.key(ip, username)
    wait = _throttle.retry_after(key)
    if wait > 0:
        audit.record(audit.API_LOGIN_FAIL, user=f"api:{username}", ip=ip, detail="throttled")
        raise api_error(429, "login_throttled", "Too many failed attempts.", retry_after=wait)

    if not users.check_secret(entry, body.secret):
        _throttle.record_failure(key)
        audit.record(audit.API_LOGIN_FAIL, user=f"api:{username}", ip=ip)
        raise api_error(401, "invalid_credentials", "Sign-in failed.")

    _throttle.reset(key)
    users.touch_login(username)
    audit.record(audit.API_LOGIN_OK, user=f"api:{username}", ip=ip)
    response.headers["Cache-Control"] = "no-store"
    return {"token": tokens.create(entry), "token_type": "bearer", "expires_in": tokens.TTL_SECONDS}


async def require_api_user(request: Request) -> dict:
    """Dependency: a valid token, used from an allowed address.

    The rights come from the store on EVERY call, never from the token.
    """
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    payload = tokens.decode(token.strip()) if scheme.lower() == "bearer" else None
    try:
        entry = users.get_active(str(payload["sub"])) if payload else None
    except users.StoreUnavailable:
        raise _unavailable() from None
    if payload is None or entry is None or payload["rev"] != entry["rev"]:
        raise api_error(401, "invalid_token", "The token is missing, invalid or expired.")
    if not client_allowed(request, entry):
        log.warning("api.logapi.client_denied", user=entry["username"], ip=client_address(request))
        raise api_error(403, "client_not_allowed", "Access from this address is not allowed.")
    return entry


@router.get("/v1/logs/access")
async def log_access(entry: dict = Depends(require_api_user)) -> dict:
    """What may this API user do? Handy as a connection test for the client."""
    keys = (
        "username", "personal_data", "unfiltered", "all_ips", "src_ips", "feeds",
        "max_records", "max_streams", "max_minutes", "expires_on",
    )
    return {**{k: entry[k] for k in keys}, "filter_fields": users.effective_filter_fields(entry)}


@router.post("/v1/logs/stream", response_class=Response)
async def log_stream(request: Request, entry: dict = Depends(require_api_user)) -> Response:
    body = await _parse(request, StreamRequest)
    actor = body.actor.strip()
    if not actor:
        raise api_error(422, "invalid_request", "actor: must not be empty")
    scope = build_source_scope(body, entry)
    feeds = build_feeds(body, entry)
    groups, join = build_groups(body, entry)

    stream = LogStream(
        entry, actor=actor, ip=client_address(request),
        scope=scope, groups=groups, join=join, feeds=feeds,
    )
    description = " ".join([
        f"src_ips={','.join(body.src_ips) if body.src_ips else '(all allowed)'}",
        f"feeds={','.join(sorted(feeds))}",
        f"filter={_describe(groups, join) if groups else '-'}",
    ])
    return LogStreamResponse(stream, feed_state=_feed_state, description=description)
