"""The source of a top talker session: which lines get counted at all.

Two kinds, one of them is mandatory (nothing starts without a source):
  * ``src_ip``    single IPs, CIDR (down to /0) or ranges ``from-to``
  * ``location``  location names, ``*`` and ``?`` allowed, case insensitive

Deliberately NOT the /23 limit from the live flow. Over there it protects the buffer
from millions of records, here we only add things up. What it costs per line is the
comparison below, so that one has to stay cheap.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

from backend.config import COL_LOCATION, COL_SRC_IP
from backend.ingest.parser import IPRange, parse_ip_range

MODES = ("src_ip", "location")
MAX_VALUES = 20
_MAX_VALUE_LEN = 200
# same ReDoS brake as the live flow, this runs in the same ingest loop
_MAX_WILDCARDS = 3
_SPLIT = re.compile(r"[,;\s]+")


class SourceError(ValueError):
    """The input is no good as a source. The text goes to the UI as is."""


@dataclass(frozen=True)
class Source:
    mode: str
    values: tuple[str, ...]
    matches: Callable[[list[str]], bool]

    def describe(self) -> str:
        return f"{self.mode}={', '.join(self.values)}"


def _ip_matcher(values: list[str]) -> Callable[[list[str]], bool]:
    nets: list = []
    ranges: list[IPRange] = []
    exact: set[str] = set()
    all_v4 = all_v6 = False
    for v in values:
        if "/" in v:
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise SourceError(f"'{v}' is not a valid network.") from None
            if net.prefixlen == 0:
                # /0 is the normal case for "show me everything", skip the parsing for it
                if net.version == 4:
                    all_v4 = True
                else:
                    all_v6 = True
            else:
                nets.append(net)
        elif "-" in v:
            rng = parse_ip_range(v)
            if rng is None:
                raise SourceError(f"'{v}' is not a valid range.")
            ranges.append(rng)
        else:
            try:
                exact.add(str(ipaddress.ip_address(v)))
            except ValueError:
                raise SourceError(f"'{v}' is not an IP address.") from None

    if all_v4 and all_v6:
        return lambda fields: len(fields) > COL_SRC_IP and bool(fields[COL_SRC_IP])

    def match(fields: list[str]) -> bool:
        if len(fields) <= COL_SRC_IP:
            return False
        val = fields[COL_SRC_IP]
        if not val:
            return False
        if val in exact:
            return True
        if all_v4 and "." in val and ":" not in val:
            return True
        if all_v6 and ":" in val:
            return True
        if not nets and not ranges:
            return False
        try:
            ip = ipaddress.ip_address(val)
        except ValueError:
            return False
        for net in nets:
            if ip in net:
                return True
        for rng in ranges:
            if ip in rng:
                return True
        return False

    return match


def _location_matcher(values: list[str]) -> Callable[[list[str]], bool]:
    exact: set[str] = set()
    patterns: list[re.Pattern] = []
    for v in values:
        low = v.lower()
        if "*" in low or "?" in low:
            if low.count("*") > _MAX_WILDCARDS:
                raise SourceError(f"'{v}': at most {_MAX_WILDCARDS} '*' per value.")
            patterns.append(re.compile(fnmatch.translate(low)))
        else:
            exact.add(low)

    def match(fields: list[str]) -> bool:
        if len(fields) <= COL_LOCATION:
            return False
        loc = fields[COL_LOCATION].lower()
        if not loc:
            return False
        if loc in exact:
            return True
        for p in patterns:
            if p.match(loc):
                return True
        return False

    return match


def compile_source(mode: object, raw: object) -> Source:
    """Raw input from the UI to a :class:`Source`. Raises :class:`SourceError`."""
    mode = str(mode or "").strip().lower()
    if mode not in MODES:
        raise SourceError("The source must be a source IP or a location.")
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = [str(x) for x in raw]
    else:
        items = []
    values: list[str] = []
    for item in items:
        # locations may contain spaces ("Site HQ->Warehouse"), IPs cant
        parts = _SPLIT.split(item) if mode == "src_ip" else re.split(r"[,;]+", item)
        for p in parts:
            p = p.strip()[:_MAX_VALUE_LEN]
            if p and p not in values:
                values.append(p)
    if not values:
        raise SourceError("A source is required: enter a source IP, network or location.")
    if len(values) > MAX_VALUES:
        raise SourceError(f"At most {MAX_VALUES} values.")
    matcher = _ip_matcher(values) if mode == "src_ip" else _location_matcher(values)
    return Source(mode=mode, values=tuple(values), matches=matcher)
