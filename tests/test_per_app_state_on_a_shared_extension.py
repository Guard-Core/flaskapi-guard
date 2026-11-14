from typing import Any
from unittest.mock import MagicMock

import pytest
from flask import Flask
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard import FlaskAPIGuard, SecurityConfig


def _config(**overrides: Any) -> SecurityConfig[SyncGuardRequest]:
    fields: dict[str, Any] = {
        "enable_redis": False,
        "enable_agent": False,
        "enable_penetration_detection": False,
        "fail_on_misconfiguration": False,
    }
    fields.update(overrides)
    return SecurityConfig[SyncGuardRequest](**fields)


def _two_apps_on_one_extension() -> tuple[FlaskAPIGuard, Flask, Flask]:
    guard = FlaskAPIGuard()
    first, second = Flask("first"), Flask("second")
    guard.init_app(first, config=_config(rate_limit=2))
    guard.init_app(second, config=_config(rate_limit=1000))
    return guard, first, second


def test_config_of_answers_each_app_its_own_config() -> None:
    guard, first, second = _two_apps_on_one_extension()

    assert guard.config_of(first).rate_limit == 2
    assert guard.config_of(second).rate_limit == 1000


def test_agent_stats_of_answers_each_app_its_own_agent() -> None:
    guard, first, second = _two_apps_on_one_extension()
    fake_handler = MagicMock()
    fake_handler.get_stats.return_value = {"label": "first"}
    guard.guard_of(first).agent_handler = fake_handler
    guard.guard_of(second).agent_handler = None

    assert guard.agent_stats_of(first)["label"] == "first"
    assert guard.agent_stats_of(second) == {"enabled": False, "degraded": False}


def test_an_app_this_extension_never_served_is_refused() -> None:
    guard, _, _ = _two_apps_on_one_extension()
    stranger = Flask("stranger")
    FlaskAPIGuard(stranger, config=_config())

    with pytest.raises(LookupError):
        guard.config_of(stranger)
    with pytest.raises(LookupError):
        guard.agent_stats_of(Flask("never_initialized"))
