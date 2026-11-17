import http.server
import logging
import os
import socket
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import Mock

import pytest
from flask import Flask
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard import FlaskAPIGuard, SecurityConfig
from tests.agent_loop import close_the_agent_event_loop

_CHILD = textwrap.dedent(
    """
    import logging, sys
    logging.disable(logging.CRITICAL)
    from flask import Flask
    from guard_core import SecurityConfig
    from guard_core.sync.protocols.request_protocol import SyncGuardRequest
    try:
        import flaskapi_guard._agent_exit as exit_module
        exit_module._AGENT_EXIT_WAIT_SECONDS = float(sys.argv[2])
    except ImportError:
        pass
    from flaskapi_guard import FlaskAPIGuard
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False, rate_limit=1000, trusted_proxies=[], enable_agent=True,
        agent_api_key="k" * 32, agent_project_id="p", agent_endpoint=sys.argv[1],
        agent_flush_interval=3600, agent_retry_attempts=3,
    )
    app = Flask(__name__)

    @app.route("/ok")
    def ok():
        return "ok"

    FlaskAPIGuard(app, config=config)
    client = app.test_client()
    for query in ("", "?q=<script>alert(1)</script>", ""):
        client.get("/ok" + query, environ_overrides={"REMOTE_ADDR": "203.0.113.5"})
    """
)


class _Recorder(http.server.BaseHTTPRequestHandler):
    received: list[tuple[str, bytes]]

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        self.received.append((self.path, self.rfile.read(length)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, _format: str, *args: object) -> None:
        return None


@contextmanager
def _stub_agent_endpoint() -> Iterator[tuple[str, list[tuple[str, bytes]]]]:
    received: list[tuple[str, bytes]] = []
    handler = type("Recorder", (_Recorder,), {"received": received})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", received
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def _black_hole_endpoint() -> Iterator[str]:
    """Accepts connections and never answers."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    held: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                held.append(listener.accept()[0])
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        listener.close()
        for connection in held:
            connection.close()


_EXIT_BOUND = 1.0
# Process start and three requests take a couple of seconds; an unbounded stop()
# against a refused endpoint takes 14 s and against a black hole over a minute.
_EXIT_LIMIT = 8.0


def _run_child(endpoint: str, tmp_path: object) -> float:
    started = time.perf_counter()
    subprocess.run(
        [sys.executable, "-c", _CHILD, endpoint, str(_EXIT_BOUND)],
        check=True,
        timeout=120,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        cwd=str(tmp_path),
    )
    return time.perf_counter() - started


def test_buffered_events_reach_the_agent_endpoint_at_process_exit(
    tmp_path: object,
) -> None:
    with _stub_agent_endpoint() as (endpoint, received):
        _run_child(endpoint, tmp_path)

    paths = {path for path, _ in received}
    assert {"/api/v1/events", "/api/v1/metrics"} <= paths


def test_exit_waits_no_longer_than_the_bound_for_a_refused_endpoint(
    tmp_path: object,
) -> None:
    unused = socket.socket()
    unused.bind(("127.0.0.1", 0))
    endpoint = f"http://127.0.0.1:{unused.getsockname()[1]}"
    unused.close()

    assert _run_child(endpoint, tmp_path) < _EXIT_LIMIT


def test_exit_waits_no_longer_than_the_bound_for_a_black_holed_endpoint(
    tmp_path: object,
) -> None:
    with _black_hole_endpoint() as endpoint:
        elapsed = _run_child(endpoint, tmp_path)

    assert elapsed < _EXIT_LIMIT


def test_init_app_registers_the_agent_for_exit_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registered: list[tuple[object, ...]] = []
    monkeypatch.setattr("atexit.register", lambda *args: registered.append(args))
    handler = Mock()
    monkeypatch.setattr("guard_agent.SyncGuardAgentHandler", lambda config: handler)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="k" * 32,
        agent_project_id="p",
        enable_penetration_detection=False,
        fail_on_misconfiguration=False,
    )

    FlaskAPIGuard(Flask(__name__), config=config)

    assert (
        len([args for args in registered if len(args) > 1 and args[1] is handler]) == 1
    )


def _running_handler() -> Mock:
    handler = Mock()
    handler._thread.is_alive.return_value = True
    handler._loop.is_closed.return_value = False
    return handler


def _exit_module() -> object:
    import flaskapi_guard._agent_exit as exit_module

    return exit_module


def test_a_handler_is_registered_for_exit_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exit_module: Any = _exit_module()
    calls: list[object] = []
    monkeypatch.setattr(exit_module.atexit, "register", lambda *a: calls.append(a))
    handler = Mock()
    logger = logging.getLogger("t")

    for _ in range(2):
        exit_module._stop_agent_at_exit(handler, logger)

    assert len(calls) == 1


def test_the_exit_hook_stops_the_agent_and_stays_quiet_when_it_finishes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exit_module: Any = _exit_module()
    handler = _running_handler()

    with caplog.at_level(logging.WARNING, logger="t"):
        exit_module._stop_agent_within(handler, 5.0, logging.getLogger("t"))

    handler.stop.assert_called_once_with()
    assert caplog.records == []


def test_the_exit_hook_logs_a_stop_that_raises(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exit_module: Any = _exit_module()
    handler = _running_handler()
    handler.stop.side_effect = RuntimeError("endpoint gone")

    with caplog.at_level(logging.ERROR, logger="t"):
        exit_module._stop_agent_within(handler, 5.0, logging.getLogger("t"))

    assert "did not stop cleanly at exit: endpoint gone" in caplog.text


def test_the_exit_hook_gives_up_on_a_stop_that_outlasts_the_bound(
    caplog: pytest.LogCaptureFixture,
) -> None:
    exit_module: Any = _exit_module()
    release = threading.Event()
    handler = _running_handler()
    handler.stop.side_effect = lambda: release.wait(10)

    try:
        with caplog.at_level(logging.WARNING, logger="t"):
            exit_module._stop_agent_within(handler, 0.05, logging.getLogger("t"))
    finally:
        release.set()

    assert "did not finish flushing within 0.1 s at exit" in caplog.text


def test_the_exit_hook_skips_a_handler_whose_loop_thread_has_ended(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exit_module: Any = _exit_module()
    handler = Mock()
    handler._thread.is_alive.return_value = False
    handler._loop.is_closed.return_value = False

    threading_spy = Mock()
    monkeypatch.setattr(exit_module, "threading", threading_spy)
    exit_module._stop_agent_within(handler, 30.0, logging.getLogger("t"))

    handler.stop.assert_not_called()
    threading_spy.Thread.assert_not_called()


def test_the_exit_hook_skips_a_handler_whose_loop_is_closed() -> None:
    exit_module: Any = _exit_module()
    handler = Mock()
    handler._thread.is_alive.return_value = True
    handler._loop.is_closed.return_value = True

    exit_module._stop_agent_within(handler, 30.0, logging.getLogger("t"))

    handler.stop.assert_not_called()


def test_a_handler_the_user_already_stopped_costs_the_exit_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from guard_agent import SyncGuardAgentHandler
    from guard_agent.models import AgentConfig

    exit_module: Any = _exit_module()
    close_the_agent_event_loop()
    with _stub_agent_endpoint() as (endpoint, _):
        handler = SyncGuardAgentHandler(
            AgentConfig(api_key="k" * 32, project_id="p", endpoint=endpoint)
        )
        handler.start()
        handler.stop()

        threading_spy = Mock()
        monkeypatch.setattr(exit_module, "threading", threading_spy)
        exit_module._stop_agent_within(handler, 30.0, logging.getLogger("t"))
    close_the_agent_event_loop()

    threading_spy.Thread.assert_not_called()


def test_a_new_handler_after_a_dropped_one_is_registered_for_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exit_module: Any = _exit_module()
    calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(exit_module.atexit, "register", lambda *a: calls.append(a))
    logger = logging.getLogger("t")
    dropped = Mock()
    dropped_id = id(dropped)
    exit_module._stop_agent_at_exit(dropped, logger)
    del dropped
    successor = Mock()
    exit_module._stop_agent_at_exit(successor, logger)

    assert len(calls) == 2
    assert id(successor) != dropped_id
    assert dropped_id in exit_module._agent_exit_registered


def test_a_handler_built_after_a_running_one_was_closed_stops_cleanly() -> None:
    from guard_agent import SyncGuardAgentHandler
    from guard_agent.models import AgentConfig

    close_the_agent_event_loop()
    with _stub_agent_endpoint() as (endpoint, _):
        config = AgentConfig(api_key="k" * 32, project_id="p", endpoint=endpoint)
        SyncGuardAgentHandler(config).start()
        close_the_agent_event_loop()

        successor = SyncGuardAgentHandler(config)
        successor.start()
        successor.stop()
    close_the_agent_event_loop()


class _SlottedHandler:
    __slots__ = ("stopped",)

    def __init__(self) -> None:
        self.stopped = 0

    def stop(self) -> None:
        self.stopped += 1


class _UnhashableHandler:
    def __init__(self) -> None:
        self.stopped = 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _UnhashableHandler)

    def stop(self) -> None:
        self.stopped += 1


class _EqualHandler:
    def __init__(self) -> None:
        self.stopped = 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _EqualHandler)

    def __hash__(self) -> int:
        return 1

    def stop(self) -> None:
        self.stopped += 1


def _registered_and_stopped_at_exit(
    monkeypatch: pytest.MonkeyPatch, *handlers: Any
) -> int:
    exit_module: Any = _exit_module()
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(exit_module.atexit, "register", lambda *a: calls.append(a))
    for handler in handlers:
        exit_module._stop_agent_at_exit(handler, logging.getLogger("t"))
    for function, *arguments in calls:
        function(*arguments)
    return len(calls)


def test_a_slotted_handler_is_registered_and_stopped_at_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = _SlottedHandler()

    assert _registered_and_stopped_at_exit(monkeypatch, handler) == 1
    assert handler.stopped == 1


def test_an_unhashable_handler_is_registered_and_stopped_at_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = _UnhashableHandler()

    assert _registered_and_stopped_at_exit(monkeypatch, handler) == 1
    assert handler.stopped == 1


def test_two_equal_handlers_are_both_stopped_at_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first, second = _EqualHandler(), _EqualHandler()

    assert _registered_and_stopped_at_exit(monkeypatch, first, second) == 2
    assert (first.stopped, second.stopped) == (1, 1)


def test_an_agent_whose_exit_registration_fails_is_stopped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = Mock()
    monkeypatch.setattr("guard_agent.SyncGuardAgentHandler", lambda config: handler)

    def refuse(*arguments: object) -> None:
        raise RuntimeError("no more exit hooks")

    monkeypatch.setattr("atexit.register", refuse)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="k" * 32,
        agent_project_id="p",
        enable_penetration_detection=False,
        fail_on_misconfiguration=False,
    )

    with pytest.raises(RuntimeError, match="no more exit hooks"):
        FlaskAPIGuard(Flask(__name__), config=config)

    handler.stop.assert_called_once_with()
