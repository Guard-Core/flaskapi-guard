import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from unittest.mock import patch

import pytest
from flask import Flask
from guard_core.exceptions import AgentPackageNotInstalledError
from guard_core.models import SecurityConfig
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard import FlaskAPIGuard

ErrorHook = Callable[[str, BaseException, dict[str, object]], None]


def _config(
    agent_strict: bool = False, on_error: ErrorHook | None = None
) -> SecurityConfig[SyncGuardRequest]:
    return SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="0123456789abcdef",
        agent_strict=agent_strict,
        on_error=on_error,
    )


def _missing_package() -> AbstractContextManager[object]:
    return patch.object(
        SecurityConfig,
        "to_agent_config",
        side_effect=AgentPackageNotInstalledError("nope"),
    )


def test_missing_agent_package_fails_soft_with_the_adapters_install_hint(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with _missing_package(), caplog.at_level(logging.ERROR):
        guard = FlaskAPIGuard(Flask(__name__), config=_config())

    assert guard.agent_handler is None
    assert guard.agent_stats.get("degraded") is True
    assert any("flaskapi-guard[agent]" in r.message for r in caplog.records)


def test_missing_agent_package_with_agent_strict_raises() -> None:
    stages: list[str] = []
    config = _config(
        agent_strict=True, on_error=lambda stage, exc, ctx: stages.append(stage)
    )

    with _missing_package(), pytest.raises(AgentPackageNotInstalledError):
        FlaskAPIGuard(Flask(__name__), config=config)

    assert stages == ["agent_init"]


def test_an_agent_init_failure_fires_the_on_error_hook() -> None:
    captured: list[tuple[str, BaseException]] = []
    error = AgentPackageNotInstalledError("nope")
    config = _config(on_error=lambda stage, exc, ctx: captured.append((stage, exc)))

    with patch.object(SecurityConfig, "to_agent_config", side_effect=error):
        FlaskAPIGuard(Flask(__name__), config=config)

    assert captured == [("agent_init", error)]


def test_agent_stats_reports_degraded_after_an_init_failure() -> None:
    with _missing_package():
        guard = FlaskAPIGuard(Flask(__name__), config=_config())

    assert guard.agent_stats == {"enabled": False, "degraded": True}


def test_a_generic_agent_init_failure_fails_soft(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with (
        patch.object(
            SecurityConfig, "to_agent_config", side_effect=RuntimeError("boom")
        ),
        caplog.at_level(logging.ERROR),
    ):
        guard = FlaskAPIGuard(Flask(__name__), config=_config())

    assert guard.agent_handler is None
    assert guard.agent_stats.get("degraded") is True
    assert any(
        "Failed to initialize Guard Agent: boom" in r.message for r in caplog.records
    )


def test_a_generic_agent_init_failure_with_agent_strict_raises() -> None:
    stages: list[str] = []
    config = _config(
        agent_strict=True, on_error=lambda stage, exc, ctx: stages.append(stage)
    )

    with (
        patch.object(
            SecurityConfig, "to_agent_config", side_effect=RuntimeError("boom")
        ),
        pytest.raises(RuntimeError, match="boom"),
    ):
        FlaskAPIGuard(Flask(__name__), config=config)

    assert stages == ["agent_init"]


def test_an_unusable_agent_configuration_degrades_instead_of_passing_silently() -> None:
    with patch.object(SecurityConfig, "to_agent_config", return_value=None):
        guard = FlaskAPIGuard(Flask(__name__), config=_config())

    assert guard.agent_handler is None
    assert guard.agent_stats.get("degraded") is True
