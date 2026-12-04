"""Does what the modules log actually end up in the error buffer (Settings > Logs)?

For a long time nothing ever showed up there: the module loggers were created at import,
so before the configuration, and went right past the buffer. And uvicorn doesnt even
pass its errors on to the root logger.
"""
from __future__ import annotations

import logging
import logging.config

import backend.main  # noqa: F401  same as in production: everything imported
from backend import log_buffer
from backend.ingest import hub as hub_mod


def test_module_level_loggers_reach_the_buffer():
    log_buffer.clear()
    hub_mod.log.warning("probe.module_logger", detail="x")
    events = [e["event"] for e in log_buffer.recent(50)]
    assert "probe.module_logger" in events


def test_uvicorn_errors_reach_the_buffer_even_with_its_own_logging_config():
    from uvicorn.config import LOGGING_CONFIG

    uv = logging.getLogger("uvicorn")
    before = uv.propagate
    try:
        # this is how uvicorn sets up its logging: "uvicorn" passes nothing on to the root
        logging.config.dictConfig(LOGGING_CONFIG)
        log_buffer.attach_uvicorn()  # the app startup (lifespan) does this
        log_buffer.attach_uvicorn()  # twice must not count twice
        log_buffer.clear()
        logging.getLogger("uvicorn.error").error("probe.asgi_exception")
        events = [e["event"] for e in log_buffer.recent(50)]
        assert events.count("probe.asgi_exception") == 1
        # access logs (INFO) stay out
        logging.getLogger("uvicorn.access").info("GET / 200")
        assert "GET / 200" not in [e["event"] for e in log_buffer.recent(50)]
    finally:
        uv.propagate = before


def test_uvicorn_errors_are_not_counted_twice_when_started_via_serve_py():
    # serve.py passes log_config=None, so "uvicorn" keeps propagating to the root,
    # where our handler already sits. the extra one on "uvicorn" must stay quiet then
    uv = logging.getLogger("uvicorn")
    before = uv.propagate
    try:
        uv.propagate = True
        log_buffer.attach_uvicorn()
        log_buffer.clear()
        logging.getLogger("uvicorn.error").error("probe.serve_py_exception")
        events = [e["event"] for e in log_buffer.recent(50)]
        assert events.count("probe.serve_py_exception") == 1
    finally:
        uv.propagate = before
