"""End-to-end runs over the bundled examples and FedRAMP's own published samples."""

from pathlib import Path

import pytest

from fedramp_lint.linter import Options, lint
from fedramp_lint.model import format_path

from .conftest import EXAMPLES, SAMPLES, TODAY


def test_valid_examples_are_clean() -> None:
    assert lint([EXAMPLES / "valid"], Options(today=TODAY)) == []


def test_broken_examples_show_every_kind_of_problem() -> None:
    findings = lint([EXAMPLES / "broken"], Options(today=TODAY))
    found = {(Path(f.file).stem, format_path(f.path), f.rule) for f in findings}
    sdr = "security-decision-record"
    assert {
        (sdr, "metadata.lastUpdated", "future-date"),
        (sdr, "fedRampRequirements[1].frrImplementation[0]", "placeholder-text"),
        (sdr, "keySecurityIndicators", "ksi-coverage"),
        (sdr, "keySecurityIndicators[0].ksiValidation", "missing-statement"),
        (sdr, "keySecurityIndicators[1].ksiEvidence[0]", "empty-evidence"),
        (sdr, "keySecurityIndicators[2].ksiId", "unknown-id"),
        (sdr, "keySecurityIndicators[3].ksiId", "duplicate-entry"),
        (sdr, "keySecurityIndicators[3].ksiTests", "duplicate-key"),
    } <= found
    assert len(findings) == 19


@pytest.mark.parametrize("sample", sorted(SAMPLES.glob("*.json")), ids=lambda p: p.stem)
def test_fedramp_samples_lint_without_crashing(sample: Path) -> None:
    findings = lint([sample], Options(today=TODAY))
    assert all(f.line is not None for f in findings)
    assert "document-type" not in {f.rule for f in findings}
