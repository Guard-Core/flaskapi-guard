import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _commands(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if "uv run vulture" in line and not line.strip().startswith("#")
    ]


def test_the_pre_commit_hook_runs_vulture_on_the_configured_paths() -> None:
    config = (ROOT / ".pre-commit-config.yaml").read_text()

    assert _commands(config) == ["entry: uv run vulture"]


def test_the_make_target_runs_vulture_on_the_configured_paths() -> None:
    makefile = (ROOT / "Makefile").read_text()

    assert _commands(makefile) == ["@uv run vulture"]


def test_vulture_finds_nothing_in_the_configured_paths() -> None:
    found = subprocess.run(
        [sys.executable, "-m", "vulture"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert found.stdout == ""
    assert found.returncode == 0
