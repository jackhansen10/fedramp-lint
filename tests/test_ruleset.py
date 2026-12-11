import pytest

from fedramp_lint.ruleset import bundled, canonical_control_id, from_data


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("AC-2", "AC-02"),
        ("ac-02", "AC-02"),
        ("AC-2(1)", "AC-02-01"),
        ("AC-2 (1)", "AC-02-01"),
        ("AC-2.1", "AC-02-01"),
        ("AC-02-01", "AC-02-01"),
        ("SC-7(12)", "SC-07-12"),
    ],
)
def test_control_ids_are_normalized(raw: str, expected: str) -> None:
    assert canonical_control_id(raw) == expected


@pytest.mark.parametrize("raw", ["", "AC", "AC2", "ACC-2", "AC-2(1", "AC-2(1)(2)"])
def test_malformed_control_ids(raw: str) -> None:
    assert canonical_control_id(raw) is None


def test_bundled_release() -> None:
    rules = bundled()
    assert rules.release == "CR26.v33"
    assert len(rules.indicators) == 46
    assert "SDR-CSX-KSI" in rules.requirements
    assert "AC-02-01" in rules.controls


@pytest.mark.parametrize(("cls", "count"), [("A", 3), ("B", 40), ("C", 46)])
def test_required_ksis_per_class(cls: str, count: int) -> None:
    assert len(bundled().indicators_with_force(cls, "MUST")) == count


def test_class_entry_overrides_and_inherits_force() -> None:
    rules = from_data(
        {
            "info": {"version": "1", "meta": {"baseline": "CR"}},
            "FRR": {},
            "KSI": {
                "THM": {
                    "indicators": {
                        "KSI-THM-ONE": {
                            "name": "One",
                            "force": "MUST",
                            "varies_by_class": {"a": {"force": "MAY"}},
                        }
                    }
                }
            },
        }
    )
    indicator = rules.indicators["KSI-THM-ONE"]
    assert (indicator.force("A"), indicator.force("b")) == ("MAY", "MUST")
    assert rules.controls == frozenset()
