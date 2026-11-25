"""Every User-Agent field line reaches the engine, combined (LEDGER 6.1247).

Flask reads ``request.headers``, which is the WSGI environ, so what the engine sees
is what the WSGI server hands over. The two ways in join differently, so both are
pinned. werkzeug's test client joins repeated lines with ", " (two octets). The two
servers the docs name, werkzeug's ``run_simple`` and gunicorn, each started on
loopback and driven by a raw-socket client that sends two User-Agent lines, join
them with "," (one octet). The 512-octet boundary counts that separator.
"""

import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import NamedTuple
from unittest import mock

import pytest
from flask import Flask
from guard_core.models import SecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.core.checks.implementations.user_agent import UserAgentCheck
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard import FlaskAPIGuard

SINK_ENV = "GUARD_UA_LINES_SINK"
BLOCKED = "evilbot"
OVER_LENGTH_OCTETS = 512
TEST_CLIENT_SEPARATOR = ", "
SERVER_SEPARATOR = ","
SERVERS = ("werkzeug", "gunicorn")
ROOT = Path(__file__).resolve().parent.parent


def _recording_check(
    append: Callable[[str], None],
) -> Callable[[UserAgentCheck, SyncGuardRequest], GuardResponse | None]:
    check = UserAgentCheck.check

    def recording(
        self: UserAgentCheck, request: SyncGuardRequest
    ) -> GuardResponse | None:
        append(request.headers.get("User-Agent", ""))
        return check(self, request)

    return recording


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def index() -> str:
        return "ok"

    FlaskAPIGuard(
        app,
        config=SecurityConfig[SyncGuardRequest](
            enable_redis=False,
            enable_rate_limiting=False,
            enable_ip_banning=False,
            blocked_user_agents=[BLOCKED],
        ),
    )
    sink = os.environ.get(SINK_ENV)
    if sink:

        def append(value: str) -> None:
            with open(sink, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(value) + "\n")

        mock.patch.object(UserAgentCheck, "check", _recording_check(append)).start()
    return app


def _serve_with_werkzeug(port: int) -> None:
    from werkzeug.serving import run_simple

    run_simple("127.0.0.1", port, create_app(), threaded=True)


if __name__ == "__main__":
    _serve_with_werkzeug(int(sys.argv[1]))


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


def _command(server: str, port: int) -> list[str]:
    if server == "werkzeug":
        return [sys.executable, "-m", "tests.test_user_agent_header_lines", str(port)]
    return [
        sys.executable,
        "-m",
        "gunicorn",
        "--bind",
        f"127.0.0.1:{port}",
        "--workers",
        "1",
        "tests.test_user_agent_header_lines:create_app()",
    ]


class _Reply(NamedTuple):
    status: int
    engine_received: list[str]


class _Server:
    def __init__(self, server: str, directory: Path) -> None:
        self.sink = directory / f"{server}-engine-user-agents.jsonl"
        self.sink.touch()
        self.port = _free_port()
        self._log = (directory / f"{server}.log").open("wb")
        self._process = subprocess.Popen(
            _command(server, self.port),
            cwd=ROOT,
            env={**os.environ, SINK_ENV: str(self.sink)},
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )
        self._read = 0

    def wait_until_listening(self) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            assert self._process.poll() is None, "the server exited at start"
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("the server never listened")

    def stop(self) -> None:
        self._process.terminate()
        self._process.wait(timeout=20)
        self._log.close()

    def _engine_received_since_the_last_call(self) -> list[str]:
        lines = self.sink.read_text().splitlines()
        new = [json.loads(line) for line in lines[self._read :]]
        self._read = len(lines)
        return new

    def send_lines(self, *lines: str) -> _Reply:
        head = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        head += "".join(f"User-Agent: {line}\r\n" for line in lines)
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as client:
            client.sendall((head + "Connection: close\r\n\r\n").encode("ascii"))
            reply = b""
            while chunk := client.recv(65536):
                reply += chunk
        return _Reply(
            int(reply.split(b" ", 2)[1]), self._engine_received_since_the_last_call()
        )


@pytest.fixture(scope="module", params=SERVERS)
def server(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[_Server]:
    running = _Server(request.param, tmp_path_factory.mktemp("ua-lines"))
    try:
        running.wait_until_listening()
        yield running
    finally:
        running.stop()


def test_a_second_line_naming_a_blocked_agent_is_blocked(server: _Server) -> None:
    reply = server.send_lines("Mozilla/5.0", BLOCKED)

    assert reply.engine_received == [f"Mozilla/5.0{SERVER_SEPARATOR}{BLOCKED}"]
    assert reply.status == 403


def test_two_300_octet_lines_are_blocked_as_over_length(server: _Server) -> None:
    first, second = "a" * 300, "b" * 300

    reply = server.send_lines(first, second)

    assert reply.engine_received == [first + SERVER_SEPARATOR + second]
    assert len(reply.engine_received[0]) == 601 > OVER_LENGTH_OCTETS
    assert reply.status == 403


def test_one_300_octet_line_passes(server: _Server) -> None:
    line = "a" * 300

    reply = server.send_lines(line)

    assert reply.engine_received == [line]
    assert reply.status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
def test_the_block_starts_above_512_combined_octets(
    server: _Server, combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(SERVER_SEPARATOR))

    reply = server.send_lines(first, second)

    assert [len(value) for value in reply.engine_received] == [combined]
    assert reply.status == expected_status


@pytest.fixture
def engine_received(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    received: list[str] = []
    monkeypatch.setattr(UserAgentCheck, "check", _recording_check(received.append))
    return received


def _test_client_status(*lines: str) -> int:
    response = (
        create_app()
        .test_client()
        .get("/", headers=[("User-Agent", line) for line in lines])
    )
    return response.status_code


def test_client_a_second_line_naming_a_blocked_agent_is_blocked(
    engine_received: list[str],
) -> None:
    status = _test_client_status("Mozilla/5.0", BLOCKED)

    assert engine_received == [f"Mozilla/5.0{TEST_CLIENT_SEPARATOR}{BLOCKED}"]
    assert status == 403


def test_client_two_300_octet_lines_are_blocked_as_over_length(
    engine_received: list[str],
) -> None:
    first, second = "a" * 300, "b" * 300

    status = _test_client_status(first, second)

    assert engine_received == [first + TEST_CLIENT_SEPARATOR + second]
    assert len(engine_received[0]) == 602 > OVER_LENGTH_OCTETS
    assert status == 403


def test_client_one_300_octet_line_passes(engine_received: list[str]) -> None:
    line = "a" * 300

    status = _test_client_status(line)

    assert engine_received == [line]
    assert status == 200


@pytest.mark.parametrize(
    ("combined", "expected_status"), [(511, 200), (512, 200), (513, 403)]
)
def test_client_the_block_starts_above_512_combined_octets(
    engine_received: list[str], combined: int, expected_status: int
) -> None:
    first = "a" * 300
    second = "b" * (combined - 300 - len(TEST_CLIENT_SEPARATOR))

    status = _test_client_status(first, second)

    assert [len(value) for value in engine_received] == [combined]
    assert status == expected_status
