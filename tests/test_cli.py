import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from fedramp_lint.cli import main

from .conftest import EXAMPLES, ROOT

VALID = EXAMPLES / "valid"
BROKEN = EXAMPLES / "broken"


def lint(capsys: pytest.CaptureFixture[str], *args: str | Path) -> tuple[int, str]:
    code = main([str(arg) for arg in args])
    return code, capsys.readouterr().out


def test_clean_package_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert lint(capsys, VALID) == (0, "No problems found.\n")


def test_findings_exit_one(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = lint(capsys, BROKEN)
    assert code == 1
    assert out.endswith("17 errors, 2 warnings in 2 files.\n")
    assert (
        f"{(BROKEN / 'security-decision-record.json').as_posix()}:60:16: error: "
        'keySecurityIndicators[2].ksiId: "KSI-IAM-APN" is not a KSI in FedRAMP CR26.v33. '
        'Did you mean "KSI-IAM-APM"? [unknown-id]'
    ) in out.splitlines()


def test_fail_on_sets_the_threshold(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    sdr = json.loads((VALID / "security-decision-record.json").read_text())
    sdr["metadata"]["updateSource"] = "TODO"
    path = tmp_path / "sdr.json"
    path.write_text(json.dumps(sdr))
    shutil.copy(VALID / "certification-package-overview.json", tmp_path)

    assert lint(capsys, tmp_path)[0] == 0
    assert lint(capsys, tmp_path, "--fail-on", "warning")[0] == 1
    assert lint(capsys, tmp_path, "--fail-on", "warning", "--disable", "placeholder-text") == (
        0,
        "No problems found.\n",
    )


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = lint(capsys, BROKEN, "--format", "json")
    report = json.loads(out)
    assert code == 1
    assert report["tool"]["rulesRelease"] == "CR26.v33"
    assert len(report["findings"]) == 19
    first: dict[str, Any] = report["findings"][0]
    assert first == {
        "rule": "schema",
        "severity": "error",
        "message": 'Missing required field "logo".',
        "file": (BROKEN / "certification-package-overview.json").as_posix(),
        "path": "serviceIdentification",
        "line": 2,
        "column": 28,
        "reference": first["reference"],
    }


def test_sarif_output(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = lint(capsys, BROKEN, "--format", "sarif")
    log = json.loads(out)
    assert log["version"] == "2.1.0"
    [run] = log["runs"]
    rules = run["tool"]["driver"]["rules"]
    assert len(run["results"]) == 19
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_sarif_paths_are_relative_and_encoded(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    shutil.copy(BROKEN / "security-decision-record.json", tmp_path / "my sdr.json")
    monkeypatch.chdir(tmp_path)
    _, out = lint(capsys, tmp_path / "my sdr.json", "--format", "sarif", "--class", "A")
    [run] = json.loads(out)["runs"]
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": "my%20sdr.json",
        "uriBaseId": "%SRCROOT%",
    }


def test_syntax_error_is_reported_with_its_position(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "broken.json"
    path.write_text('{\n  "a": 1,\n}\n')
    code, out = lint(capsys, path)
    assert code == 1
    assert out == (
        f"{path.as_posix()}:2:9: error: Invalid JSON: Illegal trailing comma before end of "
        "object. [json-syntax]\n1 error in 1 file.\n"
    )


def test_unrecognized_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    path = tmp_path / "package.json"
    path.write_text('{"name": "not-fedramp"}')
    code, out = lint(capsys, path)
    assert code == 1
    assert "[document-type]" in out
    # Scanning a directory skips JSON that isn't a FedRAMP document.
    assert lint(capsys, tmp_path) == (0, "No problems found.\n")


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = lint(capsys, "--list-rules")
    assert code == 0
    assert "ksi-coverage" in out
    assert out.endswith("FedRAMP rules: CR26.v33 (bundled)\n")


def test_list_rules_names_the_rules_file_in_use(capsys: pytest.CaptureFixture[str]) -> None:
    rules_file = ROOT / "src" / "fedramp_lint" / "data" / "fedramp-consolidated-rules.json"
    _, out = lint(capsys, "--list-rules", "--rules", rules_file)
    assert out.endswith("FedRAMP rules: CR26.v33\n")


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ([], "give at least one file or directory"),
        (["missing.json"], "no such file or directory: missing.json"),
        ([VALID, "--disable", "schema,nope"], "unknown rule(s) for --disable: nope"),
        ([VALID, "--max-evidence-age", "0"], "must be a whole number of days"),
        ([VALID, "--rules", VALID / "certification-package-overview.json"], "cannot read"),
    ],
)
def test_usage_errors_exit_two(
    capsys: pytest.CaptureFixture[str], args: list[str | Path], error: str
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([str(arg) for arg in args])
    assert exit_info.value.code == 2
    assert error in capsys.readouterr().err
