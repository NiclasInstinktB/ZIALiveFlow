"""One Top Talker worker: a process of its own per session and feed.

Why bother: a /0 session costs roughly 10 us per line, measured, and that used to run in
the same loop as ingest and the live flow. Three of those and the one core is done.
Here every session and every feed counts on its own core, the main process only passes
the lines on.

Started by ``workers.py`` as ``python -m backend.toptalk.worker``. Talks over
stdin/stdout in frames: 1 byte kind, 4 byte length (big endian), then the data.

  in   I  pickle {mode, values, started_at, settings}   exactly once, first
       L  raw lines separated by \\n (whole lines, never half ones)
       Q  pickle {kind: "query"|"many", args, now, settings}
  out  R  pickle partial result (Talker.partial / partial_many)
       V  query invalid (ValueError), text for the UI, the worker keeps running
       E  error text, the process is gone after that

stdin closed (main process gone or session discarded) means: done. That way no orphan
is ever left behind eating RAM.
"""
from __future__ import annotations

import os
import pickle
import struct
import sys
import time
import traceback

HEADER = struct.Struct(">cI")
# what the main process sends along with every query. the worker only reads the .env,
# values changed in the admin backend (settings_store) it would never see otherwise
SETTINGS_KEYS = ("toptalk_slots", "toptalk_fw_skip", "retention_minutes", "feed_timezone")


def _read_exact(stream, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def _apply(settings, values: dict) -> None:
    for k, v in values.items():
        if k in SETTINGS_KEYS and getattr(settings, k) != v:
            setattr(settings, k, v)


def main() -> int:
    # stdout belongs to the protocol. anything else printing to fd 1 (the logger, some
    # forgotten print) would wreck the frames, so point fd 1 at stderr and keep the real
    # stdout for us only. found that one the hard way, the logger writes to stdout
    out = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    inp = sys.stdin.buffer

    def send(kind: bytes, payload: bytes) -> None:
        out.write(HEADER.pack(kind, len(payload)) + payload)

    try:
        from backend.config import settings
        from backend.toptalk.aggregator import Talker
        from backend.toptalk.source import compile_source

        hdr = _read_exact(inp, HEADER.size)
        if hdr is None:
            return 0
        kind, n = HEADER.unpack(hdr)
        init = pickle.loads(_read_exact(inp, n) or b"")
        if kind != b"I":
            raise RuntimeError(f"expected I first, got {kind!r}")
        _apply(settings, init["settings"])
        talker = Talker(compile_source(init["mode"], init["values"]), now=init["started_at"])
        offer = talker.offer

        while True:
            hdr = _read_exact(inp, HEADER.size)
            if hdr is None:
                return 0
            kind, n = HEADER.unpack(hdr)
            payload = _read_exact(inp, n)
            if payload is None:
                return 0
            if kind == b"L":
                # one timestamp per block is plenty, a block is a few ms of feed
                now = time.time()
                for raw in payload.split(b"\n"):
                    if not raw:
                        continue
                    fields = raw.decode("utf-8", errors="replace").rstrip("\r").split("\t")
                    typ = fields[0].strip().lower()
                    if typ == "web" or typ == "fw":
                        offer(fields, typ, now)
            elif kind == b"Q":
                req = pickle.loads(payload)
                _apply(settings, req["settings"])
                try:
                    if req["kind"] == "many":
                        res = talker.partial_many(*req["args"], now=req["now"])
                    else:
                        res = talker.partial(*req["args"], now=req["now"])
                except ValueError as exc:
                    # bad grouping or so, same as query() in process. no reason to die over it
                    send(b"V", str(exc).encode("utf-8", "replace"))
                    continue
                send(b"R", pickle.dumps(res, protocol=pickle.HIGHEST_PROTOCOL))
            else:
                raise RuntimeError(f"unknown frame kind {kind!r}")
    except BaseException:  # noqa: BLE001
        text = traceback.format_exc()
        sys.stderr.write(text)
        try:
            send(b"E", text.encode("utf-8", "replace"))
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
