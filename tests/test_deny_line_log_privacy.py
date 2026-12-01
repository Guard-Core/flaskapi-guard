"""The line that logs a refused request follows ``log_client_ip``, with and without
the fallbacks of guard-core's log helpers: the engine passes the config to the
helper, so the line does not depend on a scope or on the other configs alive."""

import logging

import pytest
from flask import Flask
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard import FlaskAPIGuard, SecurityConfig

CLIENT = "203.0.113.77"
SECRET = "deny-line-secret-for-the-hash-mode"


@pytest.mark.usefixtures("both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_the_deny_line_of_a_refused_request_shows_no_full_address(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    app = Flask(__name__)

    @app.get("/")
    def index() -> str:
        return "ok"

    fields = {
        "enable_redis": False,
        "enable_agent": False,
        "enable_penetration_detection": False,
        "enable_rate_limiting": False,
        "enable_ip_banning": False,
        "blocked_user_agents": ["badbot"],
        "log_client_ip": mode,
        "log_ip_hash_secret": SECRET if mode == "hash" else None,
    }
    FlaskAPIGuard(app, config=SecurityConfig[SyncGuardRequest].model_validate(fields))
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        response = app.test_client().get(
            "/",
            headers={"User-Agent": "badbot"},
            environ_base={"REMOTE_ADDR": CLIENT},
        )
    deny = [
        r.getMessage() for r in caplog.records if "Suspicious activity" in r.message
    ]

    assert response.status_code == 403
    assert deny, "the deny line was not logged"
    assert [line for line in deny if CLIENT in line] == []
