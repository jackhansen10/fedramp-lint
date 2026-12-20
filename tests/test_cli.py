import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from fedramp_lint.cli import main

from .conftest import EXAMPLES, RELEASE, ROOT, load_example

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
    assert out.endswith(" errors, 2 warnings in 2 files.\n")
    assert (
        f"{(BROKEN / 'security-decision-record.json').as_posix()}:60:16: error: "
        f'keySecurityIndicators[2].ksiId: "KSI-IAM-APN" is not a KSI in FedRAMP {RELEASE}. '
        'Did you mean "KSI-IAM-APM"? [unknown-id]'
    ) in out.splitlines()


def test_fail_on_sets_the_threshold(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    sdr = load_example("security-decision-record")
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
    assert report["tool"]["rulesRelease"] == RELEASE
    first: dict[str, Any] = report["findings"][0]
    assert first == {
        "rule": "schema",
        "severity": "error",
        "message": 'Missing required field "logo".',
        "file": (BROKEN / "certification-package-overview.json").as_posix(),
        "path": "serviceIdentification",
        "line": 2,
        "column": 28,
        "reference": "github.com/FedRAMP/schemas",
    }


def test_sarif_output(capsys: pytest.CaptureFixture[str]) -> None:
    _, out = lint(capsys, BROKEN, "--format", "sarif")
    log = json.loads(out)
    assert log["version"] == "2.1.0"
    [run] = log["runs"]
    rules = run["tool"]["driver"]["rules"]
    assert run["results"]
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


def test_github_output(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    code, out = lint(capsys, BROKEN, "--format", "github")
    lines = out.splitlines()
    assert code == 1
    assert (
        "::error file=examples/broken/security-decision-record.json,line=60,col=16,"
        "title=fedramp-lint%3A unknown-id::keySecurityIndicators[2].ksiId: "
        f'"KSI-IAM-APN" is not a KSI in FedRAMP {RELEASE}. Did you mean "KSI-IAM-APM"?'
    ) in lines
    assert any(line.startswith("::warning file=") for line in lines)
    assert lines[-1].endswith(" errors, 2 warnings in 2 files.")


def test_github_output_escapes_values_from_the_package(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A value read from the package must not be able to start a workflow command of its own.
    sdr = load_example("security-decision-record")
    sdr["keySecurityIndicators"][0]["ksiId"] = "KSI-100%\n::add-mask::secret"
    (tmp_path / "a,b.json").write_text(json.dumps(sdr))
    monkeypatch.chdir(tmp_path)
    _, out = lint(capsys, tmp_path / "a,b.json", "--format", "github", "--class", "A")
    [annotation] = [line for line in out.splitlines() if "unknown-id" in line]
    assert annotation.startswith("::error file=a%2Cb.json,line=")
    assert "KSI-100%25%0A::add-mask::secret" in annotation
    assert not any(line.startswith("::add-mask") for line in out.splitlines())


def test_syntax_error_is_reported_with_its_position(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    path = tmp_path / "broken.json"
    path.write_text('{\n  "a": 1\n  "b": 2\n}\n')
    code, out = lint(capsys, path)
    assert code == 1
    assert out == (
        f"{path.as_posix()}:3:3: error: Invalid JSON: Expecting ',' delimiter. [json-syntax]\n"
        "1 error in 1 file.\n"
    )


def test_unrecognized_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    path = tmp_path / "package.json"
    path.write_text('{"name": "not-fedramp"}')
    code, out = lint(capsys, path)
    assert code == 1
    assert "[document-type]" in out
    # Scanning a directory skips JSON that isn't a FedRAMP document.
    shutil.copy(VALID / "security-decision-record.json", tmp_path)
    assert lint(capsys, tmp_path, "--class", "A") == (0, "No problems found.\n")


def test_directory_with_no_fedramp_documents_exits_two(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "package.json").write_text('{"name": "not-fedramp"}')
    with pytest.raises(SystemExit) as exit_info:
        main([str(tmp_path)])
    assert exit_info.value.code == 2
    assert f"no FedRAMP documents found in {tmp_path}" in capsys.readouterr().err


def test_directory_of_invalid_json_still_reports_it(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "sdr.json").write_text("{")
    code, out = lint(capsys, tmp_path)
    assert code == 1
    assert "[json-syntax]" in out


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = lint(capsys, "--list-rules")
    assert code == 0
    assert "ksi-coverage" in out
    assert out.endswith(f"FedRAMP rules: {RELEASE} (bundled)\n")


def test_list_rules_names_the_rules_file_in_use(capsys: pytest.CaptureFixture[str]) -> None:
    rules_file = ROOT / "src" / "fedramp_lint" / "data" / "fedramp-consolidated-rules.json"
    _, out = lint(capsys, "--list-rules", "--rules", rules_file)
    assert out.endswith(f"FedRAMP rules: {RELEASE}\n")


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ([], "give at least one file or directory"),
        (["missing.json"], "no such file or directory: missing.json"),
        ([VALID, "--disable", "schema,nope"], "unknown rule(s) for --disable: nope"),
        ([VALID, "--max-evidence-age", "0"], "must be a whole number of days"),
        ([VALID, "--rules", VALID / "certification-package-overview.json"], "cannot read"),
        ([VALID, "--type", "Rev5", "--class", "A"], "no Rev5 Class A; Rev5 classes are B, C, D"),
        ([VALID, "--type", "20x", "--class", "D"], "no 20x Class D; 20x classes are A, B, C"),
    ],
)
def test_usage_errors_exit_two(
    capsys: pytest.CaptureFixture[str], args: list[str | Path], error: str
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([str(arg) for arg in args])
    assert exit_info.value.code == 2
    assert error in capsys.readouterr().err
