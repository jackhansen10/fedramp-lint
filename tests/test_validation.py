"""The schema check's job is to turn JSON Schema errors into sentences people can act on."""

from __future__ import annotations

from typing import Any

import pytest

from fedramp_lint import catalog
from fedramp_lint.model import format_path
from fedramp_lint.validation import validate

CPO = catalog.document_types()[catalog.CERTIFICATION_PACKAGE_OVERVIEW]
SDR = catalog.document_types()[catalog.SECURITY_DECISION_RECORD]


def messages(data: object, doc_type: catalog.DocumentType = CPO) -> dict[str, str]:
    return {format_path(path): message for path, message in validate(data, doc_type)}


def test_valid_examples_pass(cpo: dict[str, Any], sdr: dict[str, Any]) -> None:
    assert messages(cpo) == {}
    assert messages(sdr, SDR) == {}


def test_missing_field_is_named_with_its_title(cpo: dict[str, Any]) -> None:
    del cpo["serviceIdentification"]["fedRampPackageId"]
    assert messages(cpo) == {
        "serviceIdentification": 'Missing required field "fedRampPackageId" (FedRAMP ID).'
    }


def test_each_missing_field_is_reported_once(cpo: dict[str, Any]) -> None:
    del cpo["serviceIdentification"]["logo"], cpo["serviceIdentification"]["website"]
    assert list(validate(cpo, CPO)) == [
        (("serviceIdentification",), 'Missing required field "website".'),
        (("serviceIdentification",), 'Missing required field "logo".'),
    ]


def test_wrong_type(cpo: dict[str, Any]) -> None:
    cpo["serviceProperties"]["serviceType"] = "SaaS"
    assert messages(cpo)["serviceProperties.serviceType"] == (
        "Service Model must be a list, not text."
    )


@pytest.mark.parametrize(
    ("value", "hint"),
    [("saas", 'Did you mean "SaaS"?'), ("Software", 'Use one of: "SaaS", "PaaS", "IaaS".')],
)
def test_enum_suggests_the_closest_value(cpo: dict[str, Any], value: str, hint: str) -> None:
    cpo["serviceProperties"]["serviceType"] = [value]
    message = messages(cpo)["serviceProperties.serviceType[0]"]
    assert message == f'Value "{value}" is not an allowed value. {hint}'


def test_long_enums_are_not_listed(cpo: dict[str, Any]) -> None:
    cpo["serviceProperties"]["businessCategory"] = ["Basket Weaving"]
    message = messages(cpo)["serviceProperties.businessCategory[0]"]
    assert message.endswith("See the schema for the 36 allowed values.")


def test_conditional_rule_explains_why(cpo: dict[str, Any]) -> None:
    cpo["serviceIdentification"]["certificationPath"] = "Agency"
    assert messages(cpo)["serviceIdentification.certificationType"] == (
        'Certification Type must be "Rev5". The Agency Certification Path is only '
        "available for the Rev5 Certification Type (FRD-CPH)."
    )


@pytest.mark.parametrize(
    "value", ["https://ledger.example.com", "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66"]
)
def test_valid_uri(cpo: dict[str, Any], value: str) -> None:
    cpo["serviceIdentification"]["website"] = value
    assert messages(cpo) == {}


@pytest.mark.parametrize(
    "value", ["ledger.example.com", "https://", "https://ledger.example.com/a b"]
)
def test_invalid_uri(cpo: dict[str, Any], value: str) -> None:
    cpo["serviceIdentification"]["website"] = value
    assert "is not a full URI with a scheme" in messages(cpo)["serviceIdentification.website"]


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("2026-12-01T09:30:00Z", True),
        ("2026-12-01T09:30:00.125-05:00", True),
        ("2026-12-01", False),
        ("2026-12-01T09:30:00", False),  # no time zone
        ("2026-02-30T09:30:00Z", False),
    ],
)
def test_date_time_format(sdr: dict[str, Any], value: str, valid: bool) -> None:
    sdr["metadata"]["lastUpdated"] = value
    assert ("metadata.lastUpdated" not in messages(sdr, SDR)) == valid


@pytest.mark.parametrize(
    ("value", "valid"), [("2026-11-30", True), ("20261130", False), ("2026-13-01", False)]
)
def test_date_format(sdr: dict[str, Any], value: str, valid: bool) -> None:
    sdr["keySecurityIndicators"][0]["ksiEvidence"][0]["lastUpdated"] = value
    path = "keySecurityIndicators[0].ksiEvidence[0].lastUpdated"
    assert (path not in messages(sdr, SDR)) == valid


def test_pattern_uses_the_schema_description_when_it_explains_the_format(
    cpo: dict[str, Any],
) -> None:
    cpo["serviceIdentification"]["logo"] = "https://ledger.example.com/logo"
    assert "Must point to a PNG, JPEG" in messages(cpo)["serviceIdentification.logo"]


def test_pattern_falls_back_to_the_regex(cpo: dict[str, Any]) -> None:
    cpo["assessor"] = {"name": "Example Assessors", "assessorID": "12345"}
    assert messages(cpo)["assessor.assessorID"] == (
        'Assessor\'s FedRAMP ID "12345" is not in the expected format. '
        "It must match the pattern ^\\d{6}$."
    )


def test_contains_names_the_missing_entry(cpo: dict[str, Any]) -> None:
    cpo["contactInformation"] = [
        c for c in cpo["contactInformation"] if c["contactType"] != "Sales"
    ]
    assert messages(cpo)["contactInformation"] == (
        'Must include at least one entry whose contactType is "Sales".'
    )


def test_empty_list_with_min_items(cpo: dict[str, Any]) -> None:
    cpo["serviceProperties"]["serviceType"] = []
    assert messages(cpo)["serviceProperties.serviceType"] == "Service Model must not be empty."


def test_long_values_are_shortened(cpo: dict[str, Any]) -> None:
    cpo["serviceIdentification"]["website"] = "not a url " * 20
    message = messages(cpo)["serviceIdentification.website"]
    assert '..."' in message
    assert len(message) < 160
