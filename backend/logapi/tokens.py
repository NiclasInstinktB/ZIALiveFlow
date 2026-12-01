"""Bearer tokens for the log API.

Signed with the same key as the browser sessions, but kept apart by ``aud``. PyJWT
refuses a token WITH an audience when none is expected (that is what
``auth.tokens.decode_session_token`` does), and one WITHOUT when it is required. So an
API token is never a session cookie, not even if the API user is called "admin" (someone
will do that), and a cookie is never an API token.
"""
from __future__ import annotations

import time

import jwt

from backend.config import settings

AUDIENCE = "live-flow-api"
TTL_SECONDS = 600


def create(entry: dict) -> str:
    now = int(time.time())
    payload = {
        "sub": entry["username"],
        "rev": entry["rev"],
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + TTL_SECONDS,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode(token: str) -> dict | None:
    try:
        return jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            audience=AUDIENCE,
            options={"require": ["sub", "rev", "aud", "exp"]},
        )
    except jwt.PyJWTError:
        return None
