"""IP ranges for the log API.

An :class:`IPScope` is a set of address ranges, merged and sorted. It answers two
questions with the same code:

* Is the requested range **completely** inside the allowed ones? (permission check)
* Does the source IP of this line belong to it? (hot path, per line and stream)

Everything is compared as numbers. So it does not matter how somebody spells an IPv6
address, and 50 entries cost about the same per line as one.
"""
from __future__ import annotations

import ipaddress
from bisect import bisect_right
from functools import lru_cache

from backend.ingest.parser import max_span, min_prefix, parse_ip_range

# (IP version, first address, last address)
Span = tuple[int, int, int]


def parse_span(value: str) -> Span | None:
    """Single IP, CIDR or ``from-to`` range as a :data:`Span`, ``None`` if invalid."""
    text = value.strip()
    if not text or "%" in text:  # zone index like fe80::1%eth0, never what we want here
        return None
    if "-" in text:
        rng = parse_ip_range(text)
        return (rng.version, rng.lo, rng.hi) if rng else None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return net.version, int(net.network_address), int(net.broadcast_address)


def too_broad(span: Span) -> bool:
    """Bigger than the largest filter network (a setting, /23 or /64 by default)?"""
    version, lo, hi = span
    return hi - lo + 1 > max_span(version)


def limit_text() -> str:
    """The limit that applies right now, for error messages."""
    return f"at most /{min_prefix(4)} or /{min_prefix(6)}"


@lru_cache(maxsize=65536)
def _address(value: str) -> tuple[int, int] | None:
    """Text to (version, number). Cached, the same addresses show up all day long."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return ip.version, int(ip)


class IPScope:
    def __init__(self, spans: list[Span]) -> None:
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._ends: dict[int, list[int]] = {4: [], 6: []}
        for version, lo, hi in sorted(spans):
            starts, ends = self._starts[version], self._ends[version]
            # merge neighbours too, not just overlaps. otherwise a /23 made of exactly
            # two allowed /24s gets refused and everybody is confused
            if ends and lo <= ends[-1] + 1:
                ends[-1] = max(ends[-1], hi)
            else:
                starts.append(lo)
                ends.append(hi)

    def covers(self, span: Span) -> bool:
        """Is the whole range inside this set? Half inside counts as outside."""
        version, lo, hi = span
        i = bisect_right(self._starts[version], lo) - 1
        return i >= 0 and hi <= self._ends[version][i]

    def matches(self, value: str) -> bool:
        """Does this address belong to the set? Anything that is not an IP does not."""
        addr = _address(value)
        return addr is not None and self.covers((addr[0], addr[1], addr[1]))


def build_scope(entries: list[str]) -> IPScope:
    """Stored entries to a set. A broken entry allows nothing."""
    spans = [parse_span(str(item)) for item in entries]
    return IPScope([s for s in spans if s is not None])
