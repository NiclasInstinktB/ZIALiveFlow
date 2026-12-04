"""Strict request checks for the log API.

The live view throws away filter parts it cannot use and carries on with the rest. Fine
for a human who sees what happens, bad for a script that never notices it got something
else than it asked for. So here a request is either taken as a whole or refused.
"""
from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.config import FEED_COLUMNS
from backend.ingest.models import FilterField, FilterGroup, FilterOp, FilterSpec
from backend.ingest.parser import _IP_FIELDS, FIXED_PREFIXES, compile_specs
from backend.ingest.redact import REDACTED_FIELDS
from backend.logapi.errors import api_error
from backend.logapi.scope import IPScope, build_scope, parse_span, too_broad
from backend.logapi.users import effective_filter_fields

MAX_SRC_IPS = 50
MAX_GROUPS = 10
MAX_FILTERS = 20
MAX_VALUE_LEN = 256


class _Strict(BaseModel):
    # Refuse unknown keys. "src_ip" instead of "src_ips" is an easy slip, and it would
    # quietly remove the one restriction that matters.
    model_config = ConfigDict(extra="forbid", strict=True)


class FilterItem(_Strict):
    field: str
    value: str


class FilterGroupIn(_Strict):
    op: Literal["and", "or"] = "or"
    items: list[FilterItem]


class StreamRequest(_Strict):
    actor: str = Field(min_length=1, max_length=120)
    src_ips: list[str] | None = None
    feeds: list[str] | None = Field(default=None, min_length=1)
    join: Literal["and", "or"] = "and"
    groups: list[FilterGroupIn] | None = None


def build_source_scope(body: StreamRequest, entry: dict) -> IPScope | None:
    """The source IPs of this stream. ``None`` means no restriction."""
    allowed = None if entry.get("all_ips") is True else build_scope(entry.get("src_ips") or [])
    unfiltered = entry.get("unfiltered") is True
    requested = body.src_ips or []

    if not requested:
        # another filter is no replacement for a source IP, "port 443" is pretty much
        # everybody
        if not unfiltered:
            raise api_error(422, "src_ips_required", "src_ips is mandatory for this API user.")
        return allowed  # everything it may see

    if len(requested) > MAX_SRC_IPS:
        raise api_error(422, "too_many_src_ips", f"At most {MAX_SRC_IPS} entries in src_ips.")
    spans = []
    for value in requested:
        span = parse_span(value)
        if span is None:
            raise api_error(422, "src_ip_invalid", f"Invalid source IP: {value[:80]}")
        if too_broad(span) and not unfiltered:
            raise api_error(422, "src_ip_too_broad", f"Range too large (at most /23 or /64): {value[:80]}")
        if allowed is not None and not allowed.covers(span):
            raise api_error(403, "src_ip_not_allowed", f"Source IP not allowed: {value[:80]}")
        spans.append(span)
    return IPScope(spans)


def build_feeds(body: StreamRequest, entry: dict) -> frozenset[str]:
    allowed = frozenset(entry.get("feeds") or []) & FEED_COLUMNS.keys()
    wanted = frozenset(body.feeds) if body.feeds is not None else allowed
    unknown = wanted - FEED_COLUMNS.keys()
    if unknown:
        raise api_error(422, "feed_unknown", f"Unknown feed: {', '.join(sorted(unknown))[:80]}")
    if not wanted or wanted - allowed:
        raise api_error(403, "feed_not_allowed", "This API user may not read that feed.")
    return wanted


def _build_spec(item: FilterItem, entry: dict, allowed_fields: frozenset[str]) -> FilterSpec:
    try:
        field = FilterField(item.field)
    except ValueError:
        raise api_error(422, "field_unknown", f"Unknown filter field: {item.field[:80]}") from None
    if field.value in REDACTED_FIELDS and entry.get("personal_data") is not True:
        # otherwise "do any records show up?" already tells you who it is
        raise api_error(422, "field_denied", f"Cannot be filtered without clear text: {field.value}")
    if field.value not in allowed_fields:
        raise api_error(403, "field_not_allowed", f"Filter field not allowed: {field.value}")

    value = item.value.strip()
    if not value.strip("*?") or len(value) > MAX_VALUE_LEN:
        raise api_error(422, "filter_invalid", f"Empty, too long or nothing but wildcards: {field.value}")
    if field.value in _IP_FIELDS and "*" not in value and "?" not in value:
        span = parse_span(value)
        if span is None:
            raise api_error(422, "filter_invalid", f"Invalid IP: {field.value}")
        if too_broad(span):
            raise api_error(422, "filter_too_broad", f"Range too large (at most /23 or /64): {field.value}")
        version, lo, hi = span
        if lo == hi:
            # One spelling for everybody. IPv6 goes in as a /128 so it gets compared as
            # a number and not as text.
            value = str(ipaddress.IPv4Address(lo)) if version == 4 else f"{ipaddress.IPv6Address(lo)}/128"
    spec = FilterSpec(field=field, value=value)
    if len(compile_specs([spec], FIXED_PREFIXES)) != 1:  # too many wildcards, for example
        raise api_error(422, "filter_invalid", f"Unusable filter value: {field.value}")
    return spec


def build_groups(body: StreamRequest, entry: dict) -> tuple[list[FilterGroup], FilterOp]:
    groups_in = body.groups or []
    if len(groups_in) > MAX_GROUPS or sum(len(g.items) for g in groups_in) > MAX_FILTERS:
        raise api_error(
            422, "too_many_filters", f"At most {MAX_GROUPS} groups with {MAX_FILTERS} filters in total."
        )
    allowed_fields = frozenset(effective_filter_fields(entry))
    groups: list[FilterGroup] = []
    for group in groups_in:
        if not group.items:
            raise api_error(422, "filter_invalid", "Empty filter group.")
        items = [_build_spec(item, entry, allowed_fields) for item in group.items]
        groups.append(FilterGroup(op=FilterOp(group.op), items=items))
    return groups, FilterOp(body.join)
