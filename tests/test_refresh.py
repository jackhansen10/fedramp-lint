from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from refresh_fedramp_data import DATA, RULES_FILE, RULES_URL, SCHEMAS_URL, read_sources, refresh

OLD_SCHEMA = "fedramp-incident-report-schema-2026-06-24.json"
NEW_SCHEMA = "fedramp-incident-report-schema-2027-01-15.json"
RULES_COMMIT = ("a" * 40, "2027-01-20")
SCHEMAS_COMMIT = ("b" * 40, "2027-01-15")


def rules(version: int) -> str:
    return json.dumps({"info": {"meta": {"baseline": "CR26"}, "version": version}})


@pytest.fixture
def data(tmp_path: Path) -> Path:
    """A package data folder holding CR26.v33 and one schema."""
    folder = tmp_path / "data"
    shutil.copytree(DATA, folder, ignore=shutil.ignore_patterns("*.json"))
    (folder / RULES_FILE).write_text(rules(33))
    (folder / "schemas" / OLD_SCHEMA).write_text("{}")
    return folder


@pytest.fixture
def upstream(tmp_path: Path) -> tuple[Path, Path]:
    """Checkouts of FedRAMP's repositories that match ``data``."""
    rules_checkout, schemas_checkout = tmp_path / "rules", tmp_path / "schemas"
    rules_checkout.mkdir()
    schemas_checkout.mkdir()
    (rules_checkout / RULES_FILE).write_text(rules(33))
    (schemas_checkout / OLD_SCHEMA).write_text("{}")
    (schemas_checkout / "README.md").write_text("not a schema")
    return rules_checkout, schemas_checkout


def run(data: Path, upstream: tuple[Path, Path]) -> list[str]:
    return refresh(data, upstream[0], RULES_COMMIT, upstream[1], SCHEMAS_COMMIT)


def test_bundled_provenance_is_readable() -> None:
    sources = read_sources(DATA / "PROVENANCE.md")
    assert sources.keys() == {RULES_URL, SCHEMAS_URL}


def test_nothing_changes_when_current(data: Path, upstream: tuple[Path, Path]) -> None:
    before = (data / "PROVENANCE.md").read_text()
    assert run(data, upstream) == []
    assert (data / "PROVENANCE.md").read_text() == before


def test_new_rules_release(data: Path, upstream: tuple[Path, Path]) -> None:
    schemas_row = read_sources(data / "PROVENANCE.md")[SCHEMAS_URL]
    (upstream[0] / RULES_FILE).write_text(rules(34))

    assert run(data, upstream) == [
        "Rules: CR26.v33 to CR26.v34, from FedRAMP/rules@aaaaaaa (2027-01-20)."
    ]
    assert (data / RULES_FILE).read_text() == rules(34)
    sources = read_sources(data / "PROVENANCE.md")
    assert sources[RULES_URL].files == f"`{RULES_FILE}` (release CR26.v34)"
    assert (sources[RULES_URL].commit, sources[RULES_URL].date) == ("aaaaaaa", "2027-01-20")
    assert sources[SCHEMAS_URL] == schemas_row


def test_renamed_schema_replaces_the_old_one(data: Path, upstream: tuple[Path, Path]) -> None:
    (upstream[1] / OLD_SCHEMA).rename(upstream[1] / NEW_SCHEMA)

    assert run(data, upstream) == ["Schemas: FedRAMP/schemas@bbbbbbb (2027-01-15)."]
    assert [path.name for path in (data / "schemas").iterdir()] == [NEW_SCHEMA]
    assert read_sources(data / "PROVENANCE.md")[SCHEMAS_URL].commit == "bbbbbbb"


def test_broken_upstream_file_changes_nothing(data: Path, upstream: tuple[Path, Path]) -> None:
    (upstream[0] / RULES_FILE).write_text(rules(34))
    (upstream[1] / OLD_SCHEMA).write_text("{not json")

    with pytest.raises(json.JSONDecodeError):
        run(data, upstream)
    assert (data / RULES_FILE).read_text() == rules(33)
