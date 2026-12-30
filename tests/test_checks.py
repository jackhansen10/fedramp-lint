from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from fedramp_lint import catalog
from fedramp_lint.checks import _PAST_DATES, _VULNERABILITIES, CHECKS, Profile
from fedramp_lint.linter import Options, lint
from fedramp_lint.model import JsonPath, Severity, format_path

from .conftest import RELEASE, SAMPLES, TODAY, Linter, rules


def sample(name: str) -> dict[str, Any]:
    """One of FedRAMP's published sample documents."""
    data: dict[str, Any] = json.loads((SAMPLES / f"{name}.json").read_text())
    return data


def _schema_at(schema: Mapping[str, Any], pattern: JsonPath) -> Mapping[str, Any]:
    """The subschema that describes the field at ``pattern``, following $refs."""
    bundled = catalog.schemas()
    root = schema
    for key in pattern:
        while "$ref" in schema:
            location, _, pointer = schema["$ref"].partition("#")
            if location:
                root = bundled[location.rsplit("/", 1)[-1]]
            schema = root
            for part in pointer.strip("/").split("/"):
                schema = schema[part]
        schema = schema["items"] if key == "*" else schema["properties"][key]
    return schema


def test_valid_record_has_no_findings(run: Linter, sdr: dict[str, Any]) -> None:
    assert run(sdr) == []


def test_unknown_ksi_suggests_the_closest_id(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["keySecurityIndicators"][4]["ksiId"] = "KSI-IAM-APN"
    findings = run(sdr)
    # The typo also leaves the record one optional KSI short of what Class A needs.
    assert rules(findings) == ["ksi-coverage", "unknown-id"]
    assert format_path(findings[1].path) == "keySecurityIndicators[4].ksiId"
    assert findings[1].message == (
        f'"KSI-IAM-APN" is not a KSI in FedRAMP {RELEASE}. Did you mean "KSI-IAM-APM"?'
    )


def test_unknown_rule_id(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["fedRampRequirements"][0]["frrID"] = "SDR-CSO-XYZ"
    [finding] = run(sdr)
    assert finding.rule == "unknown-id"
    assert finding.message.startswith('"SDR-CSO-XYZ" is not a FedRAMP Rule')


@pytest.mark.parametrize(
    ("port", "message"),
    [
        ("443", None),
        ("8000-8100", None),
        (" 22 ", None),
        ("443/tcp", '"443/tcp" is not a port number or a range such as 8000-8100.'),
        ("HTTPS", '"HTTPS" is not a port number or a range such as 8000-8100.'),
        ("", '"" is not a port number or a range such as 8000-8100.'),
        ("443, 8443", '"443, 8443" lists more than one port. Give each port its own entry,'),
        ("0", "0 is not a port number; ports run from 1 to 65535."),
        ("49152-70000", "70000 is not a port number; ports run from 1 to 65535."),
        ("8100-8000", '"8100-8000" is a range that ends before it starts.'),
    ],
)
def test_port_numbers(run: Linter, sdr: dict[str, Any], port: str, message: str | None) -> None:
    sdr["portsAndProtocols"] = [{"serviceName": "Web", "portNumber": port}]
    findings = run(sdr)
    if message is None:
        assert findings == []
    else:
        [finding] = findings
        assert finding.rule == "port-number"
        assert format_path(finding.path) == "portsAndProtocols[0].portNumber"
        assert finding.message.startswith(message)


def test_fedramp_sample_ports_are_valid(run: Linter) -> None:
    findings = run(sample("security-decision-record"))
    assert "port-number" not in rules(findings)


@pytest.mark.parametrize(
    ("control_id", "message"),
    [
        ("AC-2", None),
        ("ac-02 (01)", None),
        ("AC-99", f'"AC-99" is not in the FedRAMP Rev5 control list ({RELEASE}).'),
        ("Access Control", '"Access Control" is not a NIST SP 800-53 control ID'),
    ],
)
def test_control_ids(
    run: Linter, sdr: dict[str, Any], control_id: str, message: str | None
) -> None:
    sdr["securityControls"] = [{"controlId": control_id}]
    findings = run(sdr)
    if message is None:
        assert findings == []
    else:
        [finding] = findings
        assert (finding.rule, finding.severity) == ("unknown-control", Severity.WARNING)
        assert finding.message.startswith(message)


class TestImpactedControls:
    """A change notification's impactedControls mixes KSI IDs and Rev5 control IDs."""

    def findings(self, run: Linter, impacted: list[object]) -> list[tuple[str, str, str]]:
        data = sample("significant-change-notifications")
        data["impactedControls"] = impacted
        return [(f.rule, format_path(f.path), f.message) for f in run(data)]

    def test_sample_is_clean(self, run: Linter) -> None:
        assert run(sample("significant-change-notifications")) == []

    def test_each_entry_is_checked_against_its_own_list(self, run: Linter) -> None:
        assert self.findings(run, ["ia-2(1)", "KSI-IAM-APN", "AC-99", " KSI-IAM-ELP "]) == [
            (
                "unknown-id",
                "impactedControls[1]",
                f'"KSI-IAM-APN" is not a KSI in FedRAMP {RELEASE}. Did you mean "KSI-IAM-APM"?',
            ),
            (
                "unknown-control",
                "impactedControls[2]",
                f'"AC-99" is not in the FedRAMP Rev5 control list ({RELEASE}).',
            ),
        ]

    def test_an_entry_that_is_neither(self, run: Linter) -> None:
        assert self.findings(run, ["Identity federation"]) == [
            (
                "unknown-control",
                "impactedControls[0]",
                '"Identity federation" is not a KSI or NIST SP 800-53 control ID such as '
                "KSI-IAM-ELP or AC-2.",
            )
        ]

    def test_blank_and_non_string_entries_are_skipped(self, run: Linter) -> None:
        # A non-string is the schema check's to report.
        assert [rule for rule, _, _ in self.findings(run, ["", "  ", 7])] == ["schema"]


def test_duplicate_entries_are_matched_after_normalizing(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["securityControls"] = [{"controlId": "AC-2(1)"}, {"controlId": "AC-02-01"}]
    sdr["keySecurityIndicators"].append(dict(sdr["keySecurityIndicators"][0]))
    findings = run(sdr)
    assert [(f.rule, format_path(f.path)) for f in findings] == [
        ("duplicate-entry", "keySecurityIndicators[8].ksiId"),
        ("duplicate-entry", "securityControls[1].controlId"),
    ]
    assert findings[1].message == '"AC-02-01" is already described in securityControls[0].'


class TestKsiCoverage:
    def test_missing_required_ksi(self, run: Linter, sdr: dict[str, Any]) -> None:
        del sdr["keySecurityIndicators"][1]  # KSI-CNA-RNT
        [finding] = run(sdr)
        assert finding.message == "Missing 1 of the 3 KSIs required for Class A: KSI-CNA-RNT."

    def test_class_a_needs_five_optional_ksis(self, run: Linter, sdr: dict[str, Any]) -> None:
        del sdr["keySecurityIndicators"][-1]
        [finding] = run(sdr)
        assert "at least 5 optional KSIs" in finding.message
        assert finding.message.endswith("this one addresses 4.")

    def test_higher_classes_need_more(self, run: Linter, sdr: dict[str, Any]) -> None:
        coverage = [f for f in run(sdr, cls="C") if f.rule == "ksi-coverage"]
        assert [f.message.split(":")[0] for f in coverage] == [
            "Missing 38 of the 46 KSIs required for Class C"
        ]

    def test_unknown_class_is_a_note(self, run: Linter, sdr: dict[str, Any]) -> None:
        [finding] = run(sdr, cls=None)
        assert (finding.rule, finding.severity) == ("ksi-coverage", Severity.NOTE)

    def test_rev5_records_are_skipped(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["keySecurityIndicators"] = []
        assert "ksi-coverage" not in rules(run(sdr, type="Rev5", cls="B"))

    def test_class_d_only_exists_for_rev5(self, run: Linter, sdr: dict[str, Any]) -> None:
        assert "ksi-coverage" not in rules(run(sdr, type=None, cls="D"))
        [finding] = [f for f in run(sdr, cls="D") if f.rule == "ksi-coverage"]
        assert finding.severity == Severity.NOTE
        assert finding.message.endswith("has no 20x Class D.")

    def test_class_shared_by_both_types_needs_the_type(
        self, run: Linter, sdr: dict[str, Any]
    ) -> None:
        sdr["keySecurityIndicators"] = []  # as a Rev5 record would have it
        [finding] = [f for f in run(sdr, type=None, cls="B") if f.rule == "ksi-coverage"]
        assert finding.severity == Severity.NOTE
        assert finding.message == (
            "KSI coverage was not checked because the certification type is unknown. "
            "Pass --type, or lint the Certification Package Overview alongside this file."
        )

    def test_overviews_that_disagree_on_the_type(
        self, tmp_path: Path, sdr: dict[str, Any], cpo: dict[str, Any]
    ) -> None:
        (tmp_path / "sdr.json").write_text(json.dumps(sdr))
        cpo["serviceIdentification"]["certificationClass"] = "C"
        (tmp_path / "cpo-20x.json").write_text(json.dumps(cpo))
        cpo["serviceIdentification"]["certificationType"] = "Rev5"
        (tmp_path / "cpo-rev5.json").write_text(json.dumps(cpo))
        findings = lint([tmp_path], Options(today=TODAY))
        [coverage] = [f for f in findings if f.rule == "ksi-coverage"]
        assert coverage.message == (
            "KSI coverage was not checked because the package's overviews disagree on the "
            "certification type. Pass --type, or lint one overview at a time."
        )

    def test_stray_whitespace_in_an_id_still_counts(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["keySecurityIndicators"][0]["ksiId"] = "KSI-CMT-LMC "
        assert not {"ksi-coverage", "unknown-id"} & set(rules(run(sdr)))


@pytest.mark.parametrize(
    ("overview_class", "expected"),
    [("b", "Missing 32 of the 40 KSIs required for Class B"), (["A"], "class is unknown")],
)
def test_class_is_read_from_the_overview(
    tmp_path: Path,
    sdr: dict[str, Any],
    cpo: dict[str, Any],
    overview_class: object,
    expected: str,
) -> None:
    cpo["serviceIdentification"]["certificationClass"] = overview_class
    (tmp_path / "sdr.json").write_text(json.dumps(sdr))
    (tmp_path / "cpo.json").write_text(json.dumps(cpo))
    findings = lint([tmp_path], Options(today=TODAY))
    [coverage] = [f for f in findings if f.rule == "ksi-coverage"]
    assert expected in coverage.message


class TestProfileMismatch:
    def test_class_flag_that_disagrees_with_the_overview(
        self, run: Linter, cpo: dict[str, Any]
    ) -> None:
        [finding] = run(cpo, cls="C")
        assert (finding.rule, finding.severity) == ("profile-mismatch", Severity.WARNING)
        assert format_path(finding.path) == "serviceIdentification.certificationClass"
        assert finding.message == (
            'This overview says Class "A", but --class C was given, so the package was '
            "checked against Class C. Make them agree."
        )

    def test_type_flag_that_disagrees_with_the_overview(
        self, run: Linter, cpo: dict[str, Any]
    ) -> None:
        [finding] = run(cpo, type="Rev5")
        assert format_path(finding.path) == "serviceIdentification.certificationType"

    @pytest.mark.parametrize(("stated", "flag"), [(" a ", "A"), ("Class C", "C")])
    def test_case_and_invalid_values_are_not_a_mismatch(
        self, run: Linter, cpo: dict[str, Any], stated: str, flag: str
    ) -> None:
        cpo["serviceIdentification"]["certificationClass"] = stated
        # An invalid value is the schema check's to report, not a disagreement.
        assert "profile-mismatch" not in rules(run(cpo, cls=flag))

    def test_silent_without_flags(self, run: Linter, cpo: dict[str, Any]) -> None:
        assert run(cpo, cls=None, type=None) == []

    def test_overviews_that_disagree(
        self, tmp_path: Path, sdr: dict[str, Any], cpo: dict[str, Any]
    ) -> None:
        (tmp_path / "sdr.json").write_text(json.dumps(sdr))
        (tmp_path / "cpo-a.json").write_text(json.dumps(cpo))
        cpo["serviceIdentification"]["certificationClass"] = "C"
        (tmp_path / "cpo-c.json").write_text(json.dumps(cpo))
        findings = lint([tmp_path], Options(today=TODAY))

        mismatches = [f for f in findings if f.rule == "profile-mismatch"]
        assert {f.severity for f in mismatches} == {Severity.ERROR}
        assert [(Path(f.file).name, f.message) for f in mismatches] == [
            (
                "cpo-a.json",
                'This overview says Class "A", but another overview in the package says "C", '
                "so none of them was used. Lint one overview at a time, or pass --class.",
            ),
            (
                "cpo-c.json",
                'This overview says Class "C", but another overview in the package says "A", '
                "so none of them was used. Lint one overview at a time, or pass --class.",
            ),
        ]
        [coverage] = [f for f in findings if f.rule == "ksi-coverage"]
        assert coverage.message == (
            "KSI coverage was not checked because the package's overviews disagree on the "
            "certification class. Pass --class, or lint one overview at a time."
        )

    @pytest.mark.parametrize(
        ("classes", "flags"),
        [
            # Class D is Rev5 only and Class A 20x only, so neither may settle the type.
            (("D", "D"), {}),
            (("A", "A"), {}),
            (("B", "B"), {"cls": "D"}),
        ],
    )
    def test_overviews_that_disagree_on_type(
        self,
        tmp_path: Path,
        cpo: dict[str, Any],
        classes: tuple[str, str],
        flags: dict[str, str],
    ) -> None:
        for cert_type, cls in zip(("20x", "Rev5"), classes, strict=True):
            cpo["serviceIdentification"]["certificationType"] = cert_type
            cpo["serviceIdentification"]["certificationClass"] = cls
            (tmp_path / f"cpo-{cert_type}.json").write_text(json.dumps(cpo))
        findings = lint([tmp_path], Options(profile=Profile(**flags), today=TODAY))
        on_type = [f for f in findings if f.path == ("serviceIdentification", "certificationType")]
        assert len(on_type) == 2
        assert all("another overview" in f.message for f in on_type)

    def test_three_overviews(self, tmp_path: Path, cpo: dict[str, Any]) -> None:
        for cls in "ABC":
            cpo["serviceIdentification"]["certificationClass"] = cls
            (tmp_path / f"cpo-{cls}.json").write_text(json.dumps(cpo))
        first = lint([tmp_path], Options(today=TODAY))[0]
        assert 'says "B" or "C", so none of them was used.' in first.message

    def test_an_invalid_class_does_not_block_a_valid_one(
        self, tmp_path: Path, sdr: dict[str, Any], cpo: dict[str, Any]
    ) -> None:
        (tmp_path / "sdr.json").write_text(json.dumps(sdr))
        (tmp_path / "cpo-a.json").write_text(json.dumps(cpo))
        cpo["serviceIdentification"]["certificationClass"] = "E"
        (tmp_path / "cpo-e.json").write_text(json.dumps(cpo))
        # The schema check reports "E", and the record is checked as Class A.
        assert rules(lint([tmp_path], Options(today=TODAY))) == ["schema"]

    def test_a_flag_settles_overviews_that_disagree(
        self, tmp_path: Path, cpo: dict[str, Any]
    ) -> None:
        (tmp_path / "cpo-a.json").write_text(json.dumps(cpo))
        cpo["serviceIdentification"]["certificationClass"] = "C"
        (tmp_path / "cpo-c.json").write_text(json.dumps(cpo))
        profile = Profile(type="20x", cls="C")
        [finding] = lint([tmp_path], Options(profile=profile, today=TODAY))
        assert Path(finding.file).name == "cpo-a.json"
        assert "--class C was given" in finding.message


class TestMissingStatement:
    def test_empty_ksi_validation(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["keySecurityIndicators"][2]["ksiValidation"] = ["  "]
        [finding] = run(sdr)
        assert finding.rule == "missing-statement"
        assert finding.message == "KSI-SVC-SIN has no ksiValidation statement."

    def test_higher_classes_need_validation_and_assessment(
        self, run: Linter, sdr: dict[str, Any]
    ) -> None:
        findings = [f for f in run(sdr, cls="B") if f.rule == "missing-statement"]
        assert {f.path[-1] for f in findings} == {
            "frrValidation",
            "frrAssessment",
        }
        assert len(findings) == 2 * len(sdr["fedRampRequirements"])

    def test_missing_required_field_is_left_to_the_schema(
        self, run: Linter, sdr: dict[str, Any]
    ) -> None:
        del sdr["keySecurityIndicators"][0]["ksiValidation"]
        assert rules(run(sdr)) == ["schema"]


def test_placeholder_text(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["fedRampRequirements"][1]["frrImplementation"] = ["Published at [insert URL]."]
    sdr["metadata"]["updateSource"] = "TBD"
    findings = run(sdr)
    assert [(f.rule, f.message) for f in findings] == [
        ("placeholder-text", 'Text still contains the placeholder "TBD".'),
        ("placeholder-text", 'Text still contains the placeholder "[insert".'),
    ]


@pytest.mark.parametrize(
    "text",
    ["Todos tracked in Jira", "Mastodon", "TBDs tracked in Jira", "https://git.example/todo-svc"],
)
def test_placeholder_needs_a_whole_word(run: Linter, sdr: dict[str, Any], text: str) -> None:
    sdr["metadata"]["updateSource"] = text
    assert run(sdr) == []


@pytest.mark.parametrize(
    ("url", "where"),
    [
        ("file:///Users/ops/evidence/mfa.json", "a local file"),
        ("http://localhost:3000/d/mfa", "localhost, the machine the link is opened on"),
        ("http://127.0.0.1/mfa", "127.0.0.1, the machine the link is opened on"),
        ("https://10.20.0.5/mfa", "10.20.0.5, a private network address"),
        ("https://[fd00::5]/mfa", "fd00::5, a private network address"),
        ("http://169.254.169.254/latest", "169.254.169.254, a private network address"),
        (
            "https://grafana.ops.internal/d/mfa",
            "grafana.ops.internal, a name that only resolves inside your own network",
        ),
    ],
)
def test_unreachable_evidence_location(
    run: Linter, sdr: dict[str, Any], url: str, where: str
) -> None:
    sdr["keySecurityIndicators"][1]["ksiEvidence"][0]["evidenceLocation"] = url
    [finding] = run(sdr)
    assert finding.rule == "unreachable-url"
    assert format_path(finding.path) == "keySecurityIndicators[1].ksiEvidence[0].evidenceLocation"
    assert finding.message.startswith(f'"{url}" points at {where}. ')


def test_unreachable_url_inside_text(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["fedRampRequirements"][0]["frrImplementation"] = [
        "Dashboards at http://Grafana.LOCAL:3000/d/x, and the runbook at https://10.0.0.8."
    ]
    findings = run(sdr)
    assert [f.message.split(" points")[0] for f in findings] == [
        '"http://Grafana.LOCAL:3000/d/x"',
        '"https://10.0.0.8"',
    ]


@pytest.mark.parametrize(
    "url",
    [
        "https://trust.example.com/ksi/mfa",
        "https://8.8.8.8/status",
        "https://local.example.com/mfa",
        "https://internal.example.com/mfa",
        "https://172.32.0.1/mfa",
        "http://[not-an-address/mfa",
    ],
)
def test_reachable_url(run: Linter, sdr: dict[str, Any], url: str) -> None:
    sdr["metadata"]["updateSource"] = url
    assert "unreachable-url" not in rules(run(sdr))


def test_evidence_without_location_or_text(run: Linter, sdr: dict[str, Any]) -> None:
    evidence = sdr["keySecurityIndicators"][1]["ksiEvidence"][0]
    evidence["evidenceText"] = ""
    [finding] = run(sdr)
    assert finding.rule == "empty-evidence"
    assert format_path(finding.path) == "keySecurityIndicators[1].ksiEvidence[0]"


def test_dates_are_compared_in_local_time(run: Linter, sdr: dict[str, Any]) -> None:
    # 11:00 UTC on the 11th, written in a time zone where it's already the 12th.
    sdr["metadata"]["lastUpdated"] = "2026-12-12T01:00:00+14:00"
    assert run(sdr) == []


class TestFutureDate:
    def future(self, run: Linter, data: dict[str, Any]) -> list[tuple[str, str]]:
        return [(format_path(f.path), f.message) for f in run(data) if f.rule == "future-date"]

    def test_record_and_evidence(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["metadata"]["lastUpdated"] = "2026-12-12T00:00:00Z"
        sdr["keySecurityIndicators"][0]["ksiEvidence"][0]["lastUpdated"] = "2027-01-01"
        assert self.future(run, sdr) == [
            ("metadata.lastUpdated", "2026-12-12T00:00:00Z is in the future."),
            ("keySecurityIndicators[0].ksiEvidence[0].lastUpdated", "2027-01-01 is in the future."),
        ]

    def test_today_is_not_the_future(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["metadata"]["lastUpdated"] = "2026-12-11T23:00:00"
        assert self.future(run, sdr) == []

    @pytest.mark.parametrize("name", sorted(CHECKS["future-date"].applies_to or ()))
    def test_samples_are_in_the_past(self, run: Linter, name: str) -> None:
        assert self.future(run, sample(name)) == []

    def test_incident_milestone_next_year(self, run: Linter) -> None:
        data = sample("incident-report")
        data["timeline"]["milestones"][2]["occurredAt"] = "2027-05-22T03:45:00Z"
        assert self.future(run, data) == [
            ("timeline.milestones[2].occurredAt", "2027-05-22T03:45:00Z is in the future.")
        ]

    def test_vulnerability_history(self, run: Linter) -> None:
        data = sample("historical-ver-activity")
        data["acceptedVulnerabilities"][0]["vulnerabilityDetail"]["detection"]["detectedAt"] = (
            "2062-06-03T14:22:00Z"
        )
        assert self.future(run, data) == [
            (
                "acceptedVulnerabilities[0].vulnerabilityDetail.detection.detectedAt",
                "2062-06-03T14:22:00Z is in the future.",
            )
        ]

    def test_assessor_founded_next_year(self, run: Linter) -> None:
        data = sample("assessor-information")
        data["foundedDate"] = "2027-03-01"
        assert self.future(run, data) == [("foundedDate", "2027-03-01 is in the future.")]

    def test_pain_reduction(self, run: Linter) -> None:
        data = sample("vulnerability-detail-report")
        data["vulnerabilities"][0]["painReductionEvents"] = [
            {"reducedAt": "2027-06-12T00:00:00Z", "rating": 3}
        ]
        assert self.future(run, data) == [
            (
                "vulnerabilities[0].painReductionEvents[0].reducedAt",
                "2027-06-12T00:00:00Z is in the future.",
            )
        ]

    def test_planned_dates_are_not_checked(self, run: Linter) -> None:
        data = sample("vulnerability-detail-report")
        data["vulnerabilities"][0]["projectedNextReduction"]["estimatedAt"] = "2027-06-17T00:00:00Z"
        assert self.future(run, data) == []

    @pytest.mark.parametrize(
        ("name", "pattern"), [(name, p) for name, ps in _PAST_DATES.items() for p in ps]
    )
    def test_every_field_is_a_date_in_its_schema(self, name: str, pattern: JsonPath) -> None:
        # Also catches a document type or field renamed by the weekly refresh.
        schema = _schema_at(catalog.document_types()[name].schema, pattern)
        assert schema.get("format") in ("date", "date-time")


class TestStaleEvidence:
    def test_off_by_default(self, run: Linter, sdr: dict[str, Any]) -> None:
        sdr["keySecurityIndicators"][0]["ksiEvidence"][0]["lastUpdated"] = "2020-01-01"
        assert run(sdr) == []

    def test_reports_age_when_enabled(self, run: Linter, sdr: dict[str, Any]) -> None:
        findings = run(sdr, max_evidence_age=20)
        assert [f.message for f in findings] == [
            "Evidence is 23 days old; the limit is 20 days."  # KSI-RPL-ABO, 2026-11-18
        ]


def test_duplicate_key(tmp_path: Path) -> None:
    path = tmp_path / "document.json"
    path.write_text(
        '{"certificationPackageOverviewUri": "https://a.example",\n'
        ' "fedRampRequirements": [],\n "fedRampRequirements": []}'
    )
    [finding] = [f for f in lint([path], Options()) if f.rule == "duplicate-key"]
    assert (finding.line, format_path(finding.path)) == (3, "fedRampRequirements")


def test_checks_tolerate_malformed_documents(run: Linter) -> None:
    data = {
        "certificationPackageOverviewUri": 7,
        "fedRampRequirements": [None, "x", {"frrID": 5, "frrImplementation": "text"}],
        "keySecurityIndicators": {"ksiId": "KSI-CMT-LMC"},
        "securityControls": [{"controlId": ["AC-2"]}],
        "metadata": "today",
    }
    assert set(rules(run(data))) == {"schema", "ksi-coverage"}


def test_disabled_rules_do_not_run(run: Linter, sdr: dict[str, Any]) -> None:
    sdr["metadata"]["updateSource"] = "TODO"
    assert run(sdr, disabled=frozenset({"placeholder-text"})) == []


class TestDateOrder:
    def order(self, run: Linter, data: dict[str, Any]) -> list[tuple[str, str]]:
        return [(format_path(f.path), f.message) for f in run(data) if f.rule == "date-order"]

    @pytest.mark.parametrize(
        "name",
        [
            "accepted-vulnerability-info",
            "incident-report",
            "ongoing-certification-report",
            "significant-change-notifications",
            "vulnerability-detail-report",
        ],
    )
    def test_samples_are_in_order(self, run: Linter, name: str) -> None:
        assert self.order(run, sample(name)) == []

    def test_report_period_that_ends_before_it_starts(self, run: Linter) -> None:
        data = sample("ongoing-certification-report")
        data["reportPeriod"]["to"] = "2026-03-31"
        assert self.order(run, data) == [
            ("reportPeriod.to", "2026-03-31 is before reportPeriod.from 2026-04-01.")
        ]

    def test_incident_timeline(self, run: Linter) -> None:
        data = sample("incident-report")
        data["timeline"]["startedAt"] = "2026-05-22T05:00:00Z"
        assert self.order(run, data) == [
            (
                "timeline.detectedAt",
                "2026-05-22T03:14:00Z is before timeline.startedAt 2026-05-22T05:00:00Z.",
            ),
            (
                "resolvedAt",
                "2026-05-22T04:02:00Z is before timeline.startedAt 2026-05-22T05:00:00Z.",
            ),
        ]

    def test_resolved_before_detected_is_allowed(self, run: Linter) -> None:
        data = sample("incident-report")
        data["timeline"]["detectedAt"] = data["timeline"]["evaluationCompletedAt"] = (
            "2026-05-23T09:00:00Z"
        )
        assert self.order(run, data) == []

    def test_offsets_are_honored(self, run: Linter) -> None:
        data = sample("vulnerability-detail-report")
        # 23:00 UTC on May 31, half an hour before the period ends.
        data["reportPeriod"]["from"] = "2026-06-01T01:00:00+02:00"
        data["reportPeriod"]["to"] = "2026-06-01T00:30:00Z"
        assert self.order(run, data) == []

    def test_each_incident_is_compared_with_itself(self, run: Linter) -> None:
        data = sample("ongoing-certification-report")
        incidents = data["reportableIncidents"]["incidents"]
        incidents.append({**incidents[0], "occurredAt": "2026-06-01T00:00:00Z"})
        incidents.append({**incidents[0], "resolvedAt": "2026-05-01T00:00:00Z"})
        assert self.order(run, data) == [
            (
                "reportableIncidents.incidents[1].resolvedAt",
                "2026-05-22T04:02:00Z is before reportableIncidents.incidents[1].occurredAt "
                "2026-06-01T00:00:00Z.",
            ),
            (
                "reportableIncidents.incidents[2].resolvedAt",
                "2026-05-01T00:00:00Z is before reportableIncidents.incidents[2].occurredAt "
                "2026-05-22T03:14:00Z.",
            ),
        ]

    def test_change_plan(self, run: Linter) -> None:
        data = sample("significant-change-notifications")
        data["planAndTimeline"]["plannedCompletion"] = "2026-07-31"
        assert self.order(run, data) == [
            (
                "planAndTimeline.plannedCompletion",
                "2026-07-31 is before planAndTimeline.plannedStart 2026-08-01.",
            )
        ]

    def test_unparseable_dates_are_left_to_the_schema(self, run: Linter) -> None:
        data = sample("significant-change-notifications")
        data["planAndTimeline"]["plannedStart"] = "next quarter"
        assert self.order(run, data) == []

    def test_covers_only_known_document_types(self) -> None:
        # A schema renamed by the weekly refresh would otherwise drop out silently.
        applies_to = CHECKS["date-order"].applies_to
        assert applies_to is not None
        assert applies_to <= catalog.document_types().keys()


class TestPlanningHorizon:
    def horizon(self, run: Linter, data: dict[str, Any]) -> list[tuple[str, str]]:
        return [(format_path(f.path), f.message) for f in run(data) if f.rule == "planning-horizon"]

    def test_sample_plans_far_enough_ahead(self, run: Linter) -> None:
        assert self.horizon(run, sample("ongoing-certification-report")) == []

    def test_horizon_short_of_three_months(self, run: Linter) -> None:
        data = sample("ongoing-certification-report")  # period ends 2026-06-30
        data["plannedCertificationDataChanges"]["planningHorizonThrough"] = "2026-09-29"
        assert self.horizon(run, data) == [
            (
                "plannedCertificationDataChanges.planningHorizonThrough",
                "Planned changes are covered only through 2026-09-29. CCM-OCR-AVL asks for at "
                "least the 3 months after the report period ends on 2026-06-30, through "
                "2026-09-30.",
            )
        ]

    def test_exactly_three_months_is_enough(self, run: Linter) -> None:
        data = sample("ongoing-certification-report")
        data["plannedCertificationDataChanges"]["planningHorizonThrough"] = "2026-09-30"
        assert self.horizon(run, data) == []

    def test_short_month_is_not_overshot(self, run: Linter) -> None:
        # Three months after November 30 is the last day of February.
        data = sample("ongoing-certification-report")
        data["reportPeriod"] = {"from": "2026-09-01", "to": "2026-11-30"}
        data["plannedCertificationDataChanges"]["planningHorizonThrough"] = "2027-02-28"
        assert self.horizon(run, data) == []

    @pytest.mark.parametrize("horizon", ["next quarter", None, 20261231])
    def test_unreadable_dates_are_left_to_the_schema(self, run: Linter, horizon: object) -> None:
        data = sample("ongoing-certification-report")
        data["plannedCertificationDataChanges"]["planningHorizonThrough"] = horizon
        assert self.horizon(run, data) == []

    def test_fields_are_dates_in_the_schema(self) -> None:
        # Also catches a field renamed by the weekly refresh.
        schema = catalog.document_types()["ongoing-certification-report"].schema
        for pattern in (
            ("plannedCertificationDataChanges", "planningHorizonThrough"),
            ("reportPeriod", "to"),
        ):
            assert _schema_at(schema, pattern).get("format") == "date"


class TestPainReduction:
    def reductions(self, run: Linter, data: dict[str, Any]) -> list[tuple[str, str]]:
        return [(format_path(f.path), f.message) for f in run(data) if f.rule == "pain-reduction"]

    @pytest.mark.parametrize("name", sorted(CHECKS["pain-reduction"].applies_to or ()))
    def test_samples_reduce(self, run: Linter, name: str) -> None:
        assert self.reductions(run, sample(name)) == []

    @pytest.mark.parametrize("target", [2, 3])
    def test_reduction_that_does_not_lower(self, run: Linter, target: int) -> None:
        data = sample("vulnerability-detail-report")  # currentRating 2
        data["vulnerabilities"][0]["projectedNextReduction"]["targetRating"] = target
        assert self.reductions(run, data) == [
            (
                "vulnerabilities[0].projectedNextReduction.targetRating",
                f"The next reduction targets N{target}, which is no lower than the current "
                "rating of N2.",
            )
        ]

    def test_accepted_vulnerability_history(self, run: Linter) -> None:
        data = sample("historical-ver-activity")
        detail = data["acceptedVulnerabilities"][0]["vulnerabilityDetail"]  # currentRating 1
        detail["projectedNextReduction"] = {
            "estimatedAt": "2026-07-01T00:00:00Z",
            "targetRating": 1,
        }
        assert self.reductions(run, data) == [
            (
                "acceptedVulnerabilities[0].vulnerabilityDetail.projectedNextReduction.targetRating",
                "The next reduction targets N1, which is no lower than the current rating of N1.",
            )
        ]

    @pytest.mark.parametrize("target", [7, -1, True, "N3", None])
    def test_invalid_ratings_are_left_to_the_schema(self, run: Linter, target: object) -> None:
        data = sample("vulnerability-detail-report")
        data["vulnerabilities"][0]["projectedNextReduction"]["targetRating"] = target
        assert self.reductions(run, data) == []

    def test_fields_are_ratings_in_the_schema(self) -> None:
        # Also catches a document type or field renamed by the weekly refresh.
        for name, patterns in _VULNERABILITIES.items():
            schema = catalog.document_types()[name].schema
            for pattern in patterns:
                for field in (("currentRating",), ("projectedNextReduction", "targetRating")):
                    subschema = _schema_at(schema, (*pattern, *field))
                    assert subschema["$ref"].endswith("/$defs/nRating")


class TestDuplicateVulnerability:
    def duplicates(self, run: Linter, data: dict[str, Any]) -> list[tuple[str, str]]:
        return [
            (format_path(f.path), f.message)
            for f in run(data)
            if f.rule == "duplicate-vulnerability"
        ]

    @pytest.mark.parametrize("name", sorted(CHECKS["duplicate-vulnerability"].applies_to or ()))
    def test_samples_have_unique_ids(self, run: Linter, name: str) -> None:
        assert self.duplicates(run, sample(name)) == []

    def test_repeated_id_after_stripping(self, run: Linter) -> None:
        data = sample("vulnerability-detail-report")
        data["vulnerabilities"][1]["providerTrackingId"] = " MOCP-VULN-2026-0128 "
        assert self.duplicates(run, data) == [
            (
                "vulnerabilities[1].providerTrackingId",
                'Tracking ID " MOCP-VULN-2026-0128 " is already used by vulnerabilities[0].',
            )
        ]

    def test_id_both_active_and_accepted(self, run: Linter) -> None:
        data = sample("historical-ver-activity")
        data["activeVulnerabilities"][0]["providerTrackingId"] = "MOCP-VULN-2026-0132"
        assert self.duplicates(run, data) == [
            (
                "acceptedVulnerabilities[0].vulnerabilityDetail.providerTrackingId",
                'Tracking ID "MOCP-VULN-2026-0132" is already used by activeVulnerabilities[0].',
            )
        ]

    @pytest.mark.parametrize("value", ["", "  ", 128, None])
    def test_blank_and_non_string_ids_are_skipped(self, run: Linter, value: object) -> None:
        data = sample("vulnerability-detail-report")
        for vulnerability in data["vulnerabilities"]:
            vulnerability["providerTrackingId"] = value
        assert self.duplicates(run, data) == []

    def test_field_is_the_tracking_id_in_the_schema(self) -> None:
        # Also catches a field renamed by the weekly refresh.
        for name, patterns in _VULNERABILITIES.items():
            schema = catalog.document_types()[name].schema
            for pattern in patterns:
                assert _schema_at(schema, (*pattern, "providerTrackingId"))["type"] == "string"
