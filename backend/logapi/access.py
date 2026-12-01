"""Where may an API user connect from?

There are two ways in:

* **local:** a direct loopback connection without proxy headers. Always allowed.
* **network:** only over https AND from an address listed in ``client_ips``.

Looking at ``request.client`` alone is not enough, because a reverse proxy on the same
host connects from 127.0.0.1 as well. Start the server without ``--proxy-headers`` and
the whole network suddenly looks local. So only a request without any proxy header
counts as local.

For the network case, address and scheme come from uvicorn. It only takes them from a
proxy it was told to trust (``--forwarded-allow-ips``). This relies on the proxy setting
X-Forwarded-For, see docs/API.md.
"""
from __future__ import annotations

import ipaddress

from starlette.requests import Request

from backend.logapi.scope import build_scope

_PROXY_HEADERS = ("x-forwarded-for", "x-real-ip", "forwarded")


def client_address(request: Request) -> str:
    """The peer, with IPv4-in-IPv6 (dual stack) unwrapped. Empty if unknown."""
    host = request.client.host if request.client else ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def is_local(request: Request) -> bool:
    if any(name in request.headers for name in _PROXY_HEADERS):
        return False
    address = client_address(request)
    return bool(address) and ipaddress.ip_address(address).is_loopback


def client_allowed(request: Request, entry: dict | None) -> bool:
    if is_local(request):
        return True
    address = client_address(request)
    if entry is None or not address or request.url.scheme != "https":
        return False
    if ipaddress.ip_address(address).is_loopback:
        return False
    return build_scope(entry.get("client_ips") or []).matches(address)
