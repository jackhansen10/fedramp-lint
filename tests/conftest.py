from __future__ import annotations

import json
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from fedramp_lint.checks import Profile
from fedramp_lint.linter import Options, lint
from fedramp_lint.model import Finding
from fedramp_lint.ruleset import bundled

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
SAMPLES = Path(__file__).parent / "fixtures" / "fedramp-samples"
TODAY = date(2026, 12, 11)
# The bundled FedRAMP release, which the weekly refresh moves forward.
RELEASE = bundled().release

Linter = Callable[..., list[Finding]]


def load_example(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((EXAMPLES / "valid" / f"{name}.json").read_text())
    return data


@pytest.fixture
def sdr() -> dict[str, Any]:
    """A valid Class A Security Decision Record to break in small ways."""
    return load_example("security-decision-record")


@pytest.fixture
def cpo() -> dict[str, Any]:
    """A valid Class A Certification Package Overview to break in small ways."""
    return load_example("certification-package-overview")


@pytest.fixture
def run(tmp_path: Path) -> Linter:
    """Write ``data`` to a file, lint it, and return the findings."""

    def run(
        data: object, *, cls: str | None = "A", type: str | None = "20x", **options: Any
    ) -> list[Finding]:
        path = tmp_path / "document.json"
        path.write_text(json.dumps(data, indent=2))
        options.setdefault("today", TODAY)
        return lint([path], Options(profile=Profile(type=type, cls=cls), **options))

    return run


def rules(findings: list[Finding]) -> list[str]:
    return [finding.rule for finding in findings]
