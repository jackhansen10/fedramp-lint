from __future__ import annotations

import json
from pathlib import Path

import pytest

from fedramp_lint import catalog

from .conftest import SAMPLES

# FedRAMP's advisor and assessor samples predate version 2.0.0 of those schemas and
# have the same keys, so nothing can tell them apart.
AMBIGUOUS_SAMPLES = {"advisor-information", "assessor-information"}


@pytest.mark.parametrize("sample", sorted(SAMPLES.glob("*.json")), ids=lambda path: path.stem)
def test_fedramp_samples_are_recognized(sample: Path) -> None:
    detected = catalog.detect(json.loads(sample.read_text()))
    if sample.stem in AMBIGUOUS_SAMPLES:
        assert detected is None
    else:
        assert detected is not None
        assert detected.key == sample.stem


def test_schema_pointer_wins_over_keys() -> None:
    data = {
        "$schema": "https://www.fedramp.gov/schemas/fedramp-incident-report-schema-2026-06-24.json",
        "serviceIdentification": {},
    }
    detected = catalog.detect(data)
    assert detected is not None
    assert detected.key == "incident-report"


def test_schema_pointer_matches_whatever_its_date() -> None:
    data = {"$schema": "fedramp-incident-report-schema-2020-01-01.json"}
    detected = catalog.detect(data)
    assert detected is not None
    assert detected.key == "incident-report"


def test_unknown_schema_pointer_falls_back_to_keys() -> None:
    data = {"$schema": "https://example.com/other.json", "fedRampRequirements": []}
    detected = catalog.detect(data)
    assert detected is not None
    assert detected.key == catalog.SECURITY_DECISION_RECORD


def test_document_missing_a_required_key_is_still_recognized() -> None:
    data = {"certificationPackageOverviewUri": "https://x.example", "keySecurityIndicators": []}
    detected = catalog.detect(data)
    assert detected is not None
    assert detected.key == catalog.SECURITY_DECISION_RECORD


@pytest.mark.parametrize(
    "data",
    [
        {"name": "fedramp-lint", "version": "1.0.0"},
        {"name": "build-info", "version": "1", "metadata": {}},
        [],
        "text",
    ],
)
def test_unrecognizable_documents(data: object) -> None:
    assert catalog.detect(data) is None


def test_every_bundled_schema_except_common_definitions_is_a_document_type() -> None:
    assert len(catalog.document_types()) == len(catalog.schemas()) - 1
