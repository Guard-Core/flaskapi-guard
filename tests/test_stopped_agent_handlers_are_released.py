"""A handler the user stopped is released: the stop removes its exit-registry
entry and unregisters its atexit hook, so 40 build-and-stop cycles leave no
handler alive and none registered. atexit holds each registered hook's handler, so
a handler that is gone proves its hook is unregistered (atexit._ncallbacks keeps
the slot of an unregistered hook on Python 3.10 and cannot count that)."""

import gc
import http.server
import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from unittest.mock import Mock

import pytest
from flask import Flask
from guard_agent import SyncGuardAgentHandler
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

import flaskapi_guard._agent_exit as exit_module
from flaskapi_guard import FlaskAPIGuard, SecurityConfig

_CYCLES = 40


class _Recorder(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, _format: str, *args: object) -> None:
        return None


@contextmanager
def _stub_agent_endpoint() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _handlers_alive() -> int:
    return sum(1 for obj in gc.get_objects() if isinstance(obj, SyncGuardAgentHandler))


def test_forty_build_and_stop_cycles_leave_no_handler_held_for_exit() -> None:
    with _stub_agent_endpoint() as endpoint:
        baseline_handlers = _handlers_alive()
        baseline_registered = set(exit_module._agent_exit_registered)
        for cycle in range(_CYCLES):
            config = SecurityConfig[SyncGuardRequest](
                enable_redis=False,
                rate_limit=1000,
                trusted_proxies=(),
                enable_agent=True,
                agent_api_key="k" * 32,
                agent_project_id="p",
                agent_endpoint=endpoint,
                agent_flush_interval=3600,
                agent_retry_attempts=3,
                enable_penetration_detection=False,
            )
            guard = FlaskAPIGuard(Flask(f"cycle{cycle}"), config=config)
            handler = guard.agent_handler
            assert isinstance(handler, SyncGuardAgentHandler)
            handler.stop()
            del guard, handler, config
        gc.collect()
        gc.collect()

    assert _handlers_alive() == baseline_handlers
    assert set(exit_module._agent_exit_registered) == baseline_registered


def test_stopping_one_handler_unregisters_only_its_own_exit_hook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registered: list[object] = []
    unregistered: list[object] = []
    monkeypatch.setattr(
        exit_module.atexit, "register", lambda fn, *a: registered.append(fn)
    )
    monkeypatch.setattr(exit_module.atexit, "unregister", unregistered.append)
    first, second = Mock(), Mock()
    logger = logging.getLogger("t")
    exit_module._stop_agent_at_exit(first, logger)
    exit_module._stop_agent_at_exit(second, logger)

    first.stop()

    assert unregistered == [registered[0]]
    assert id(first) not in exit_module._agent_exit_registered
    assert id(second) in exit_module._agent_exit_registered
    second.stop()
    assert unregistered == registered
    assert id(first) not in exit_module._agent_exit_hooks
    assert id(second) not in exit_module._agent_exit_hooks


def test_a_stop_that_raises_keeps_the_exit_registration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unregistered: list[object] = []
    monkeypatch.setattr(exit_module.atexit, "register", lambda fn, *a: None)
    monkeypatch.setattr(exit_module.atexit, "unregister", unregistered.append)
    handler = Mock()
    handler.stop.side_effect = RuntimeError("endpoint down")
    exit_module._stop_agent_at_exit(handler, logging.getLogger("t"))

    with pytest.raises(RuntimeError, match="endpoint down"):
        handler.stop()

    assert unregistered == []
    assert id(handler) in exit_module._agent_exit_registered
    exit_module._agent_exit_registered.pop(id(handler))
    exit_module._agent_exit_hooks.pop(id(handler))


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
def test_a_failed_exit_registration_leaves_nothing_held(
    failure: type[BaseException], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*arguments: object) -> None:
        raise failure("no more exit hooks")

    monkeypatch.setattr(exit_module.atexit, "register", refuse)
    handler = Mock()

    with pytest.raises(failure, match="no more exit hooks"):
        exit_module._stop_agent_at_exit(handler, logging.getLogger("t"))

    assert id(handler) not in exit_module._agent_exit_registered
    assert id(handler) not in exit_module._agent_exit_hooks
