"""The telemetry page names only a shutdown path that the package defines: a
method the page calls or a function it names must exist (LEDGER 6.1376)."""

import importlib
import re
from pathlib import Path

import pytest

from flaskapi_guard import FlaskAPIGuard

PAGE = Path(__file__).resolve().parents[1] / "docs/tutorial/configuration/telemetry.md"
SHUTDOWN_WORDS = ("shutdown", "lifespan", "stop", "exit", "close", "teardown")
NAMED = re.compile(r"`(?:await )?((?:\w+\.)*\w+)(\(\))?`")
RECEIVERS = {"extension": FlaskAPIGuard, "guard": FlaskAPIGuard}
MODULES = ("flaskapi_guard",)


def _defined(dotted: str) -> bool:
    *receivers, name = dotted.split(".")
    if receivers:
        owner = RECEIVERS.get(receivers[-1])
        return owner is not None and hasattr(owner, name)
    return any(hasattr(importlib.import_module(m), name) for m in MODULES)


def shutdown_names(text: str) -> list[str]:
    names = []
    for found in NAMED.finditer(text):
        dotted, is_call = found.group(1), found.group(2)
        last = dotted.split(".")[-1]
        if any(word in last.lower() for word in SHUTDOWN_WORDS) and (
            is_call or "." not in dotted
        ):
            names.append(dotted)
    return names


def undefined_shutdown_names(text: str) -> list[str]:
    return [name for name in shutdown_names(text) if not _defined(name)]


def test_every_shutdown_name_on_the_telemetry_page_is_defined() -> None:
    assert undefined_shutdown_names(PAGE.read_text()) == []


def test_the_page_names_the_shutdown_path_that_exists() -> None:
    text = PAGE.read_text()
    assert "no shutdown method" in text
    assert "exit hook" in text
    assert shutdown_names(text) == []


@pytest.mark.parametrize(
    "claim", ["extension.shutdown()", "await extension.close()", "stop_everything()"]
)
def test_a_page_naming_a_missing_method_is_refused(claim: str) -> None:
    assert undefined_shutdown_names(f"The host calls `{claim}` at the end.") == [
        claim.removeprefix("await ").removesuffix("()")
    ]
