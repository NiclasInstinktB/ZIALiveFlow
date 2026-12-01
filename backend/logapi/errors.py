"""API errors: a fixed code for the client, a sentence for the human reading the log.

The codes are part of the contract (docs/API.md). Clients branch on them, so renaming
one breaks somebody. The message is free to change.
"""
from __future__ import annotations

from fastapi import HTTPException


def api_error(
    status: int, code: str, message: str, *, retry_after: int | None = None
) -> HTTPException:
    headers: dict[str, str] = {}
    if retry_after is not None:
        headers["Retry-After"] = str(max(1, retry_after))
    if status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return HTTPException(
        status_code=status, detail={"code": code, "message": message}, headers=headers or None
    )
