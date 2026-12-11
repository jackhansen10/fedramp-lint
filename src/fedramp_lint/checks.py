"""The checks themselves.

A check is a function that takes a document and the lint context and yields
``Issue`` objects. Register it with ``@check`` and it runs on every document of
the types it lists. Checks must not assume the document matches its schema; the
``schema`` check reports that, and the others should skip what they can't read.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from . import catalog
from .catalog import SECURITY_DECISION_RECORD as SDR
from .model import JsonPath, Severity
from .ruleset import Ruleset, canonical_control_id
from .source import SourceFile
from .validation import validate

# FRC-CLA-KSI: Class A addresses the required KSIs "along with any 5 optional Key
# Security Indicators of their choice". The number only exists in that sentence.
CLASS_A_OPTIONAL_KSIS = 5
CLASS_A_RULE = "FRC-CLA-KSI"

_REQUIRED_BY_SCHEMA = frozenset({"frrImplementation", "ksiImplementation", "ksiValidation"})
# TODO and friends only in capitals: lower-case "todo" turns up in real names and URLs.
_PLACEHOLDER = re.compile(r"\b(?:TODO|TBD|FIXME)\b|(?i:lorem ipsum|[<\[]\s*insert\b)")


@dataclass(frozen=True)
class Profile:
    """The FedRAMP Certification Type and Class the package is going for, if known."""

    type: str | None = None
    cls: str | None = None


@dataclass(frozen=True)
class Context:
    ruleset: Ruleset
    profile: Profile
    today: date
    max_evidence_age: int | None = None


@dataclass(frozen=True)
class Document:
    source: SourceFile
    type: catalog.DocumentType

    @property
    def data(self) -> object:
        return self.source.data


@dataclass(frozen=True)
class Issue:
    path: JsonPath
    message: str
    severity: Severity | None = None  # None means the check's default


CheckFunction = Callable[[Document, Context], Iterable[Issue]]


@dataclass(frozen=True)
class Check:
    id: str
    severity: Severity
    summary: str
    reference: str
    applies_to: frozenset[str] | None
    run: CheckFunction


CHECKS: dict[str, Check] = {}


def check(
    id: str,
    *,
    severity: Severity,
    summary: str,
    reference: str,
    applies_to: Iterable[str] | None = None,
) -> Callable[[CheckFunction], CheckFunction]:
    def register(function: CheckFunction) -> CheckFunction:
        types = frozenset(applies_to) if applies_to is not None else None
        CHECKS[id] = Check(id, severity, summary, reference, types, function)
        return function

    return register


# -- every document ----------------------------------------------------------


@check(
    "schema",
    severity=Severity.ERROR,
    summary="The document matches FedRAMP's published JSON Schema for its type.",
    reference="github.com/FedRAMP/schemas",
)
def schema(doc: Document, ctx: Context) -> Iterator[Issue]:
    for path, message in validate(doc.data, doc.type):
        yield Issue(path, message)


@check(
    "duplicate-key",
    severity=Severity.ERROR,
    summary="No object repeats a key, which would make parsers silently drop a value.",
    reference="RFC 8259, section 4",
)
def duplicate_key(doc: Document, ctx: Context) -> Iterator[Issue]:
    for path in doc.source.duplicate_keys:
        yield Issue(
            path,
            f'Key "{path[-1]}" appears more than once in this object. JSON parsers keep only '
            "one of the values, so the others are silently lost.",
        )


@check(
    "placeholder-text",
    severity=Severity.WARNING,
    summary="No text is left as a placeholder such as TODO, TBD or lorem ipsum.",
    reference="SDR-CSO-FRR, SDR-CSX-KSI",
)
def placeholder_text(doc: Document, ctx: Context) -> Iterator[Issue]:
    for path, text in _strings(doc.data, ()):
        match = _PLACEHOLDER.search(text)
        if match:
            yield Issue(path, f'Text still contains the placeholder "{match[0]}".')


# -- Security Decision Record ----------------------------------------------------


@check(
    "unknown-id",
    severity=Severity.ERROR,
    summary="Every FedRAMP Rule and KSI ID in the record exists in the FedRAMP rules.",
    reference="SDR-CSO-FRR, SDR-CSX-KSI",
    applies_to=[SDR],
)
def unknown_id(doc: Document, ctx: Context) -> Iterator[Issue]:
    lists = (
        ("fedRampRequirements", "frrID", "FedRAMP Rule", ctx.ruleset.requirements),
        ("keySecurityIndicators", "ksiId", "KSI", ctx.ruleset.indicators.keys()),
    )
    for list_key, id_key, kind, known in lists:
        for index, entry in _entries(doc.data, list_key):
            value = entry.get(id_key)
            if isinstance(value, str) and value.strip() not in known:
                message = f'"{value}" is not a {kind} in FedRAMP {ctx.ruleset.release}.'
                close = difflib.get_close_matches(value.strip().upper(), known, n=1, cutoff=0.75)
                if close:
                    message += f' Did you mean "{close[0]}"?'
                yield Issue((list_key, index, id_key), message)


@check(
    "unknown-control",
    severity=Severity.WARNING,
    summary="Every security control ID is a control in FedRAMP's Rev5 control list.",
    reference="SDR-CSF-CTF",
    applies_to=[SDR],
)
def unknown_control(doc: Document, ctx: Context) -> Iterator[Issue]:
    for index, entry in _entries(doc.data, "securityControls"):
        value = entry.get("controlId")
        if not isinstance(value, str):
            continue
        canonical = canonical_control_id(value)
        if canonical is None:
            message = f'"{value}" is not a NIST SP 800-53 control ID such as AC-2 or AC-2(1).'
        elif canonical not in ctx.ruleset.controls:
            message = f'"{value}" is not in the FedRAMP Rev5 control list ({ctx.ruleset.release}).'
        else:
            continue
        yield Issue(("securityControls", index, "controlId"), message)


@check(
    "duplicate-entry",
    severity=Severity.ERROR,
    summary="Each FedRAMP Rule, KSI and control appears only once in the record.",
    reference="SDR-CSO-FRR",
    applies_to=[SDR],
)
def duplicate_entry(doc: Document, ctx: Context) -> Iterator[Issue]:
    lists: tuple[tuple[str, str, Callable[[str], str | None]], ...] = (
        ("fedRampRequirements", "frrID", str.strip),
        ("keySecurityIndicators", "ksiId", str.strip),
        ("securityControls", "controlId", canonical_control_id),
    )
    for list_key, id_key, normalize in lists:
        first_seen: dict[str, int] = {}
        for index, entry in _entries(doc.data, list_key):
            value = entry.get(id_key)
            key = normalize(value) if isinstance(value, str) else None
            if key is None:
                continue
            if key in first_seen:
                yield Issue(
                    (list_key, index, id_key),
                    f'"{value}" is already described in {list_key}[{first_seen[key]}].',
                )
            else:
                first_seen[key] = index


@check(
    "ksi-coverage",
    severity=Severity.ERROR,
    summary="A 20x record addresses every KSI its certification class requires.",
    reference="SDR-CSX-KSI, FRC-CLA-KSI",
    applies_to=[SDR],
)
def ksi_coverage(doc: Document, ctx: Context) -> Iterator[Issue]:
    profile = ctx.profile
    classes_20x = ctx.ruleset.classes_by_type["20x"]
    if profile.type == "Rev5":
        return
    path: JsonPath = ("keySecurityIndicators",)
    if profile.cls is None:
        yield Issue(
            path,
            "KSI coverage was not checked because the certification class is unknown. "
            "Pass --class, or lint the Certification Package Overview alongside this file.",
            Severity.NOTE,
        )
        return
    if profile.cls not in classes_20x:
        if profile.type is None:
            return  # a class such as D that only exists for Rev5
        yield Issue(
            path,
            f"KSI coverage was not checked because FedRAMP {ctx.ruleset.release} has no "
            f"20x Class {profile.cls}.",
            Severity.NOTE,
        )
        return

    present = Counter(
        ksi_id.strip()
        for _, entry in _entries(doc.data, "keySecurityIndicators")
        if isinstance(ksi_id := entry.get("ksiId"), str)
    )
    required = ctx.ruleset.indicators_with_force(profile.cls, "MUST")
    missing = [indicator.id for indicator in required if indicator.id not in present]
    if missing:
        yield Issue(
            path,
            f"Missing {len(missing)} of the {len(required)} KSIs required for Class "
            f"{profile.cls}: {', '.join(missing)}.",
        )

    if profile.cls == "A" and CLASS_A_RULE in ctx.ruleset.requirements:
        optional = {i.id for i in ctx.ruleset.indicators.values() if i.force("A") != "MUST"}
        chosen = len(optional & present.keys())
        if chosen < CLASS_A_OPTIONAL_KSIS:
            yield Issue(
                path,
                f"Class A records must also address at least {CLASS_A_OPTIONAL_KSIS} optional "
                f"KSIs of the provider's choice ({CLASS_A_RULE}); this one addresses {chosen}.",
            )


@check(
    "missing-statement",
    severity=Severity.ERROR,
    summary="Each rule and KSI has every statement its certification class calls for.",
    reference="SDR-CSO-FRR, SDR-CSX-KSI",
    applies_to=[SDR],
)
def missing_statement(doc: Document, ctx: Context) -> Iterator[Issue]:
    # SDR-CSX-KSI asks every class for an explanation and for verification and
    # validation of each KSI. SDR-CSO-FRR asks Class A for an explanation of each
    # rule, and Classes B to D also for validation and independent assessment.
    rule_fields = ["frrImplementation"]
    if ctx.profile.cls in ("B", "C", "D"):
        rule_fields += ["frrValidation", "frrAssessment"]
    expectations = (
        ("fedRampRequirements", "frrID", rule_fields),
        ("keySecurityIndicators", "ksiId", ["ksiImplementation", "ksiValidation"]),
    )
    for list_key, id_key, fields in expectations:
        for index, entry in _entries(doc.data, list_key):
            name = entry.get(id_key, f"{list_key}[{index}]")
            for field in fields:
                statements = entry.get(field, [])
                if field not in entry and field in _REQUIRED_BY_SCHEMA:
                    continue  # the schema check already reports it
                if not isinstance(statements, list):
                    continue
                if not any(_has_text(statement) for statement in statements):
                    yield Issue((list_key, index, field), f"{name} has no {field} statement.")


@check(
    "empty-evidence",
    severity=Severity.WARNING,
    summary="Every piece of KSI evidence has a location or inline text a reviewer can read.",
    reference="SDR-CSO-FRR",
    applies_to=[SDR],
)
def empty_evidence(doc: Document, ctx: Context) -> Iterator[Issue]:
    for path, evidence in _evidence(doc.data):
        if not any(_has_text(evidence.get(key)) for key in ("evidenceLocation", "evidenceText")):
            yield Issue(path, "Evidence has neither an evidenceLocation nor evidenceText.")


@check(
    "future-date",
    severity=Severity.ERROR,
    summary="No last-updated date is in the future.",
    reference="SDR-CSO-MTD",
    applies_to=[SDR],
)
def future_date(doc: Document, ctx: Context) -> Iterator[Issue]:
    dated: list[tuple[JsonPath, object]] = [
        ((*path, "lastUpdated"), evidence.get("lastUpdated"))
        for path, evidence in _evidence(doc.data)
    ]
    if isinstance(doc.data, dict) and isinstance(doc.data.get("metadata"), dict):
        dated.append((("metadata", "lastUpdated"), doc.data["metadata"].get("lastUpdated")))
    for path, value in dated:
        day = _parse_day(value)
        if day is not None and day > ctx.today:
            yield Issue(path, f"Last updated {value} is in the future.")


@check(
    "stale-evidence",
    severity=Severity.WARNING,
    summary="Evidence was updated within --max-evidence-age days. Off unless that option is set.",
    reference="SDR-CSX-KSI",
    applies_to=[SDR],
)
def stale_evidence(doc: Document, ctx: Context) -> Iterator[Issue]:
    if ctx.max_evidence_age is None:
        return
    oldest = ctx.today - timedelta(days=ctx.max_evidence_age)
    for path, evidence in _evidence(doc.data):
        day = _parse_day(evidence.get("lastUpdated"))
        if day is not None and day < oldest:
            age = (ctx.today - day).days
            yield Issue(
                (*path, "lastUpdated"),
                f"Evidence is {age} days old; the limit is {ctx.max_evidence_age} days.",
            )


# -- helpers -------------------------------------------------------------------


def _entries(data: object, key: str) -> Iterator[tuple[int, dict[str, object]]]:
    """The dict items of the top-level list ``key``, skipping anything malformed."""
    items = data.get(key) if isinstance(data, dict) else None
    if isinstance(items, list):
        for index, item in enumerate(items):
            if isinstance(item, dict):
                yield index, item


def _evidence(data: object) -> Iterator[tuple[JsonPath, dict[str, object]]]:
    for index, ksi in _entries(data, "keySecurityIndicators"):
        evidence = ksi.get("ksiEvidence")
        if isinstance(evidence, list):
            for position, item in enumerate(evidence):
                if isinstance(item, dict):
                    yield ("keySecurityIndicators", index, "ksiEvidence", position), item


def _has_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _strings(value: object, path: JsonPath) -> Iterator[tuple[JsonPath, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, (*path, index))


def _parse_day(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.upper())
    except ValueError:
        return None
    # Compare in local time, like ``today``: 01:00+14:00 can still be yesterday here.
    return (moment.astimezone() if moment.tzinfo else moment).date()


def checks_for(doc_type: str) -> list[Check]:
    return [c for c in CHECKS.values() if c.applies_to is None or doc_type in c.applies_to]
