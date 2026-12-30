"""The checks. CONTRIBUTING.md explains how to write one."""

from __future__ import annotations

import calendar
import difflib
import ipaddress
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from urllib.parse import urlsplit

from . import catalog
from .catalog import CERTIFICATION_PACKAGE_OVERVIEW as CPO
from .catalog import SECURITY_DECISION_RECORD as SDR
from .catalog import SIGNIFICANT_CHANGE_NOTIFICATIONS as SCN
from .model import JsonPath, Severity, format_path
from .ruleset import CLASSES, TYPES, Ruleset, canonical_control_id, choice
from .source import SourceFile
from .validation import validate

# FRC-CLA-KSI: Class A addresses the required KSIs "along with any 5 optional Key
# Security Indicators of their choice". The number only exists in that sentence.
CLASS_A_OPTIONAL_KSIS = 5
CLASS_A_RULE = "FRC-CLA-KSI"

# The lists of rules and KSIs in a record, and the field holding each entry's ID.
_RULES = ("fedRampRequirements", "frrID")
_KSIS = ("keySecurityIndicators", "ksiId")
# A change notification lists the KSIs and Rev5 controls it affects in one list.
_IMPACTED = "impactedControls"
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
    # Each valid certificationType and certificationClass the package's overviews give.
    stated: Mapping[str, frozenset[str]]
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


# A link anywhere in a string, up to whitespace or the punctuation that usually ends one.
_URL = re.compile(r"\b(?:https?|file)://[^\s\"'<>()]+", re.IGNORECASE)
# Special-use domains that only resolve inside the provider's own network: .local
# (RFC 6762), home.arpa (RFC 8375) and .internal, which ICANN reserved for private use.
_LOCAL_SUFFIXES = (".local", ".home.arpa", ".internal")
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


@check(
    "unreachable-url",
    severity=Severity.WARNING,
    summary="No link points at a local file, localhost, a private address or an internal host.",
    reference="CDS-TRC-PAC, SDR-CSO-FRR",
)
def unreachable_url(doc: Document, ctx: Context) -> Iterator[Issue]:
    for path, text in _strings(doc.data, ()):
        for match in _URL.finditer(text):
            url = match[0].rstrip(".,;:")
            where = _unreachable(url)
            if where:
                yield Issue(
                    path,
                    f'"{url}" points at {where}. FedRAMP and agency reviewers can\'t open it, '
                    "so link to a copy they can reach, such as one in your trust center.",
                )


def _unreachable(url: str) -> str | None:
    """What makes ``url`` reachable only from the provider's side, if anything."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return None  # malformed, which the schema check reports where a URI is required
    if parts.scheme == "file":  # urlsplit lowercases the scheme
        return "a local file"
    if host == "localhost" or host.endswith(".localhost"):
        return f"{host}, the machine the link is opened on"
    if host.endswith(_LOCAL_SUFFIXES):
        return f"{host}, a name that only resolves inside your own network"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return f"{host}, the machine the link is opened on"
    if address.is_link_local or any(address in network for network in _PRIVATE_NETWORKS):
        return f"{host}, a private network address"
    return None


# -- Security Decision Record and change notifications -------------------------


@check(
    "unknown-id",
    severity=Severity.ERROR,
    summary="Every FedRAMP Rule and KSI ID exists in the FedRAMP rules.",
    reference="SDR-CSO-FRR, SDR-CSX-KSI, SCN-CSO-INF",
    applies_to=[SDR, SCN],
)
def unknown_id(doc: Document, ctx: Context) -> Iterator[Issue]:
    lists = (
        (_RULES, "FedRAMP Rule", ctx.ruleset.requirements),
        (_KSIS, "KSI", ctx.ruleset.indicators.keys()),
    )
    for (list_key, id_key), kind, known in lists:
        for index, raw, value in _ids(doc.data, list_key, id_key):
            message = _unknown_id(raw, value, kind, known, ctx)
            if message:
                yield Issue((list_key, index, id_key), message)
    for index, raw in _impacted(doc.data):
        if _is_ksi(raw):
            message = _unknown_id(raw, raw.strip(), "KSI", ctx.ruleset.indicators.keys(), ctx)
            if message:
                yield Issue((_IMPACTED, index), message)


def _unknown_id(
    raw: str, value: str, kind: str, known: Collection[str], ctx: Context
) -> str | None:
    if value in known:
        return None
    message = f'"{raw}" is not a {kind} in FedRAMP {ctx.ruleset.release}.'
    close = difflib.get_close_matches(value.upper(), known, n=1, cutoff=0.75)
    if close:
        message += f' Did you mean "{close[0]}"?'
    return message


@check(
    "unknown-control",
    severity=Severity.WARNING,
    summary="Every security control ID is a control in FedRAMP's Rev5 control list.",
    reference="SDR-CSF-CTF, SCN-CSO-INF",
    applies_to=[SDR, SCN],
)
def unknown_control(doc: Document, ctx: Context) -> Iterator[Issue]:
    for index, entry in _entries(doc.data, "securityControls"):
        value = entry.get("controlId")
        if isinstance(value, str):
            message = _unknown_control(value, _CONTROL_EXAMPLE, ctx)
            if message:
                yield Issue(("securityControls", index, "controlId"), message)
    for index, value in _impacted(doc.data):
        if not _is_ksi(value):
            message = _unknown_control(value, _IMPACTED_EXAMPLE, ctx)
            if message:
                yield Issue((_IMPACTED, index), message)


_CONTROL_EXAMPLE = "a NIST SP 800-53 control ID such as AC-2 or AC-2(1)"
_IMPACTED_EXAMPLE = "a KSI or NIST SP 800-53 control ID such as KSI-IAM-ELP or AC-2"


def _unknown_control(value: str, expected: str, ctx: Context) -> str | None:
    canonical = canonical_control_id(value)
    if canonical is None:
        return f'"{value}" is not {expected}.'
    if canonical not in ctx.ruleset.controls:
        return f'"{value}" is not in the FedRAMP Rev5 control list ({ctx.ruleset.release}).'
    return None


# -- Security Decision Record ----------------------------------------------------


# The schema describes portNumber as one port, or a range written "start-end".
_PORT = re.compile(r"([0-9]+)(?:-([0-9]+))?")
_HIGHEST_PORT = 65535


@check(
    "port-number",
    severity=Severity.ERROR,
    summary="Every port number is a single port from 1 to 65535 or a range written start-end.",
    reference="github.com/FedRAMP/schemas",
    applies_to=[SDR],
)
def port_number(doc: Document, ctx: Context) -> Iterator[Issue]:
    for index, entry in _entries(doc.data, "portsAndProtocols"):
        value = entry.get("portNumber")
        if not isinstance(value, str):
            continue
        message = _port_problem(value)
        if message:
            yield Issue(("portsAndProtocols", index, "portNumber"), message)


def _port_problem(value: str) -> str | None:
    match = _PORT.fullmatch(value.strip())
    if match is None:
        if "," in value:
            return (
                f'"{value}" lists more than one port. Give each port its own entry, or write '
                "a range as start-end, such as 8000-8100."
            )
        return f'"{value}" is not a port number or a range such as 8000-8100.'
    ports = [int(group) for group in match.groups() if group is not None]
    for port in ports:
        if not 1 <= port <= _HIGHEST_PORT:
            return f"{port} is not a port number; ports run from 1 to {_HIGHEST_PORT}."
    if len(ports) == 2 and ports[1] < ports[0]:
        return f'"{value}" is a range that ends before it starts.'
    return None


@check(
    "duplicate-entry",
    severity=Severity.ERROR,
    summary="Each FedRAMP Rule, KSI and control appears only once in the record.",
    reference="SDR-CSO-FRR",
    applies_to=[SDR],
)
def duplicate_entry(doc: Document, ctx: Context) -> Iterator[Issue]:
    lists: tuple[tuple[str, str, Callable[[str], str | None]], ...] = (
        (*_RULES, str.strip),
        (*_KSIS, str.strip),
        ("securityControls", "controlId", canonical_control_id),
    )
    for list_key, id_key, normalize in lists:
        first_seen: dict[str, int] = {}
        for index, raw, _ in _ids(doc.data, list_key, id_key):
            key = normalize(raw)
            if key is None:
                continue
            if key in first_seen:
                earlier = format_path((list_key, first_seen[key]))
                yield Issue(
                    (list_key, index, id_key), f'"{raw}" is already described in {earlier}.'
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
    if profile.type == "Rev5":
        return
    path: JsonPath = ("keySecurityIndicators",)
    if profile.cls is None:
        yield Issue(path, _not_checked(ctx, "certificationClass"), Severity.NOTE)
        return
    if profile.type is None and profile.cls in ctx.ruleset.classes_by_type["Rev5"]:
        # Both types have this class, so it doesn't say the package is 20x. Checking
        # a Rev5 record anyway would report every required KSI as missing.
        yield Issue(path, _not_checked(ctx, "certificationType"), Severity.NOTE)
        return
    if profile.cls not in ctx.ruleset.classes_by_type["20x"]:
        yield Issue(
            path,
            f"KSI coverage was not checked because FedRAMP {ctx.ruleset.release} has no "
            f"20x Class {profile.cls}.",
            Severity.NOTE,
        )
        return

    present = {ksi_id for _, _, ksi_id in _ids(doc.data, *_KSIS)}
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
        chosen = len(optional & present)
        if chosen < CLASS_A_OPTIONAL_KSIS:
            yield Issue(
                path,
                f"Class A records must also address at least {CLASS_A_OPTIONAL_KSIS} optional "
                f"KSIs of the provider's choice ({CLASS_A_RULE}); this one addresses {chosen}.",
            )


def _not_checked(ctx: Context, key: str) -> str:
    noun = key.removeprefix("certification").lower()
    flag = f"--{noun}"
    if len(ctx.stated[key]) > 1:
        reason = f"the package's overviews disagree on the certification {noun}"
        advice = f"Pass {flag}, or lint one overview at a time."
    else:
        reason = f"the certification {noun} is unknown"
        advice = f"Pass {flag}, or lint the Certification Package Overview alongside this file."
    return f"KSI coverage was not checked because {reason}. {advice}"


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
        (*_RULES, rule_fields),
        (*_KSIS, ["ksiImplementation", "ksiValidation"]),
    )
    for list_key, id_key, fields in expectations:
        required = _required_fields(doc, list_key)
        for index, entry in _entries(doc.data, list_key):
            name = entry.get(id_key) or format_path((list_key, index))
            for field in fields:
                if field not in entry and field in required:
                    continue  # the schema check already reports it
                statements = entry.get(field, [])
                if isinstance(statements, list) and not any(map(_has_text, statements)):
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


# -- dated documents -----------------------------------------------------------

# Fields that record something that has already happened: a last update, a detection,
# a completed evaluation or reduction. Planned and projected dates, such as a change's
# plannedStart or a vulnerability's estimatedAt, are left out. A "*" stands for each
# item of a list.
_VULNERABILITY_DATES: tuple[JsonPath, ...] = (
    ("detection", "detectedAt"),
    ("evaluationCompletedAt",),
    ("painReductionEvents", "*", "reducedAt"),
)
_ACCEPTED_DATES = tuple(
    ("acceptedVulnerabilities", "*", "vulnerabilityDetail", *path) for path in _VULNERABILITY_DATES
)
_PAST_DATES: dict[str, tuple[JsonPath, ...]] = {
    SDR: (
        ("metadata", "lastUpdated"),
        ("keySecurityIndicators", "*", "ksiEvidence", "*", "lastUpdated"),
    ),
    "incident-report": (
        ("timeline", "startedAt"),
        ("timeline", "detectedAt"),
        ("timeline", "evaluationCompletedAt"),
        ("timeline", "milestones", "*", "occurredAt"),
        ("resolvedAt",),
    ),
    "ongoing-certification-report": (
        ("reportableIncidents", "incidents", "*", "occurredAt"),
        ("reportableIncidents", "incidents", "*", "resolvedAt"),
    ),
    "vulnerability-detail-report": tuple(
        ("vulnerabilities", "*", *path) for path in _VULNERABILITY_DATES
    ),
    "accepted-vulnerability-info": _ACCEPTED_DATES,
    "historical-ver-activity": (
        ("generatedAt",),
        *(("activeVulnerabilities", "*", *path) for path in _VULNERABILITY_DATES),
        *_ACCEPTED_DATES,
    ),
    "assessor-information": (("a2laAccreditationDate",), ("foundedDate",)),
}


@check(
    "future-date",
    severity=Severity.ERROR,
    summary="No date of something that has already happened is in the future.",
    reference="SDR-CSO-MTD, github.com/FedRAMP/schemas",
    applies_to=_PAST_DATES,
)
def future_date(doc: Document, ctx: Context) -> Iterator[Issue]:
    for pattern in _PAST_DATES[doc.type.key]:
        for path, value in _values(doc.data, pattern):
            day = _parse_day(value)
            if day is not None and day > ctx.today:
                yield Issue(path, f"{value} is in the future.")


# Pairs of fields where the second can't come before the first. A "*" stands for
# each item of a list, at the same place in both fields.
_PERIOD = (("reportPeriod", "from"), ("reportPeriod", "to"))
_DATE_ORDER: dict[str, tuple[tuple[JsonPath, JsonPath], ...]] = {
    "accepted-vulnerability-info": (_PERIOD,),
    "vulnerability-detail-report": (_PERIOD,),
    "ongoing-certification-report": (
        _PERIOD,
        (
            ("reportableIncidents", "incidents", "*", "occurredAt"),
            ("reportableIncidents", "incidents", "*", "resolvedAt"),
        ),
    ),
    # An incident can be resolved before anyone detects it, so resolvedAt is only
    # held to startedAt.
    "incident-report": (
        (("timeline", "startedAt"), ("timeline", "detectedAt")),
        (("timeline", "detectedAt"), ("timeline", "evaluationCompletedAt")),
        (("timeline", "startedAt"), ("resolvedAt",)),
    ),
    "significant-change-notifications": (
        (("planAndTimeline", "plannedStart"), ("planAndTimeline", "plannedCompletion")),
    ),
}


@check(
    "date-order",
    severity=Severity.ERROR,
    summary="Report periods, incident timelines and change plans don't end before they start.",
    reference="IEC-CSO-IIR, github.com/FedRAMP/schemas",
    applies_to=_DATE_ORDER,
)
def date_order(doc: Document, ctx: Context) -> Iterator[Issue]:
    for start_pattern, end_pattern in _DATE_ORDER[doc.type.key]:
        for start_path, start in _values(doc.data, start_pattern):
            # Compare within the same list item: the end's "*" takes the start's index.
            end_path = tuple(
                start_path[i] if key == "*" else key for i, key in enumerate(end_pattern)
            )
            end = next((value for _, value in _values(doc.data, end_path)), None)
            if not isinstance(start, str) or not isinstance(end, str):
                continue
            first, second = _parse_moment(start), _parse_moment(end)
            if first is None or second is None:
                continue  # malformed, which the schema check reports
            if (first.tzinfo is None) != (second.tzinfo is None):
                continue  # Python can't order a time with a UTC offset against one without
            if second < first:
                yield Issue(end_path, f"{end} is before {format_path(start_path)} {start}.")


# CCM-OCR-AVL: an Ongoing Certification Report summarizes planned changes "during at
# least the next 3 months", which the schema counts from the end of the report period.
PLANNING_MONTHS = 3


@check(
    "planning-horizon",
    severity=Severity.ERROR,
    summary="An Ongoing Certification Report plans at least 3 months past its report period.",
    reference="CCM-OCR-AVL",
    applies_to=["ongoing-certification-report"],
)
def planning_horizon(doc: Document, ctx: Context) -> Iterator[Issue]:
    path = ("plannedCertificationDataChanges", "planningHorizonThrough")
    horizon = next((value for _, value in _values(doc.data, path)), None)
    end = next((value for _, value in _values(doc.data, ("reportPeriod", "to"))), None)
    horizon_day, end_day = _parse_date(horizon), _parse_date(end)
    if horizon_day is None or end_day is None:
        return  # missing or malformed, which the schema check reports
    due = _add_months(end_day, PLANNING_MONTHS)
    if horizon_day < due:
        yield Issue(
            path,
            f"Planned changes are covered only through {horizon}. CCM-OCR-AVL asks for at "
            f"least the {PLANNING_MONTHS} months after the report period ends on {end}, "
            f"through {due}.",
        )


# Where each document keeps its vulnerability records, as VER-RPT-VDT describes them.
_VULNERABILITIES: dict[str, tuple[JsonPath, ...]] = {
    "vulnerability-detail-report": (("vulnerabilities", "*"),),
    "accepted-vulnerability-info": (("acceptedVulnerabilities", "*", "vulnerabilityDetail"),),
    "historical-ver-activity": (
        ("activeVulnerabilities", "*"),
        ("acceptedVulnerabilities", "*", "vulnerabilityDetail"),
    ),
}


@check(
    "pain-reduction",
    severity=Severity.ERROR,
    summary="A vulnerability's projected next reduction targets an N-rating below its current one.",
    reference="VER-RPT-VDT",
    applies_to=_VULNERABILITIES,
)
def pain_reduction(doc: Document, ctx: Context) -> Iterator[Issue]:
    for pattern in _VULNERABILITIES[doc.type.key]:
        for path, vulnerability in _values(doc.data, pattern):
            if not isinstance(vulnerability, dict):
                continue
            planned = vulnerability.get("projectedNextReduction")
            if not isinstance(planned, dict):
                continue
            current = _rating(vulnerability.get("currentRating"))
            target = _rating(planned.get("targetRating"))
            if current is not None and target is not None and target >= current:
                yield Issue(
                    (*path, "projectedNextReduction", "targetRating"),
                    f"The next reduction targets N{target}, which is no lower than the "
                    f"current rating of N{current}.",
                )


def _rating(value: object) -> int | None:
    """An N-rating from N0 to N5. Anything else is left to the schema check."""
    # bool is an int in Python, but not a rating.
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 5:
        return value
    return None


@check(
    "duplicate-vulnerability",
    severity=Severity.ERROR,
    summary="Each vulnerability's tracking ID appears only once in the report.",
    reference="VER-RPT-VDT, VER-RPT-AVI",
    applies_to=_VULNERABILITIES,
)
def duplicate_vulnerability(doc: Document, ctx: Context) -> Iterator[Issue]:
    # One record per vulnerability. A historical snapshot splits them into active and
    # accepted lists, so an ID in both is a contradiction as well as a repeat.
    first_seen: dict[str, JsonPath] = {}
    for pattern in _VULNERABILITIES[doc.type.key]:
        for path, raw in _values(doc.data, (*pattern, "providerTrackingId")):
            if not isinstance(raw, str) or not raw.strip():
                continue
            key = raw.strip()
            if key in first_seen:
                earlier = format_path(first_seen[key][:-1])
                yield Issue(path, f'Tracking ID "{raw}" is already used by {earlier}.')
            else:
                first_seen[key] = path


# -- Certification Package Overview --------------------------------------------


@check(
    "profile-mismatch",
    severity=Severity.WARNING,
    summary="The overview's certification type and class agree with --type, --class and "
    "any other overview.",
    reference="FRC-CSO-FCP",
    applies_to=[CPO],
)
def profile_mismatch(doc: Document, ctx: Context) -> Iterator[Issue]:
    # The profile only differs from a valid value in the overview when --type or
    # --class overrode it, and then every class-dependent check ran for the flag.
    # Without the flag, overviews that disagree leave the profile empty instead.
    identification = doc.data.get("serviceIdentification") if isinstance(doc.data, dict) else None
    if not isinstance(identification, dict):
        return
    fields = (
        ("certificationType", "certification type", "--type", TYPES, ctx.profile.type),
        ("certificationClass", "Class", "--class", CLASSES, ctx.profile.cls),
    )
    for key, label, flag, allowed, used in fields:
        stated = identification.get(key)
        value = choice(stated, allowed)
        if value is None:
            continue  # missing, or invalid and reported by the schema check
        if used is not None and value != used:
            yield Issue(
                ("serviceIdentification", key),
                f'This overview says {label} "{stated}", but {flag} {used} was given, so the '
                f"package was checked against {label} {used}. Make them agree.",
            )
        elif used is None and (others := sorted(ctx.stated[key] - {value})):
            # Unlike a flag, this leaves the checks that depend on the value with
            # nothing to check against, so it mustn't pass CI.
            others_text = " or ".join(f'"{other}"' for other in others)
            yield Issue(
                ("serviceIdentification", key),
                f'This overview says {label} "{stated}", but another overview in the package '
                f"says {others_text}, so none of them was used. Lint one overview at a time, "
                f"or pass {flag}.",
                Severity.ERROR,
            )


# -- helpers -------------------------------------------------------------------


def _entries(data: object, key: str) -> Iterator[tuple[int, dict[str, object]]]:
    """The dict items of the top-level list ``key``, skipping anything malformed."""
    items = data.get(key) if isinstance(data, dict) else None
    if isinstance(items, list):
        for index, item in enumerate(items):
            if isinstance(item, dict):
                yield index, item


def _ids(data: object, list_key: str, id_key: str) -> Iterator[tuple[int, str, str]]:
    """Each entry's index, its ID as written, and the ID without stray whitespace."""
    for index, entry in _entries(data, list_key):
        value = entry.get(id_key)
        if isinstance(value, str):
            yield index, value, value.strip()


def _impacted(data: object) -> Iterator[tuple[int, str]]:
    """The non-blank KSI and control IDs a change notification lists as impacted."""
    items = data.get(_IMPACTED) if isinstance(data, dict) else None
    if isinstance(items, list):
        for index, item in enumerate(items):
            if isinstance(item, str) and item.strip():
                yield index, item


def _is_ksi(value: str) -> bool:
    return value.strip().upper().startswith("KSI-")


def _required_fields(doc: Document, list_key: str) -> frozenset[str]:
    """The fields the document's schema requires in each entry of ``list_key``."""
    items = doc.type.schema.get("properties", {}).get(list_key, {}).get("items", {})
    return frozenset(items.get("required", ()))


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


def _values(data: object, pattern: JsonPath) -> Iterator[tuple[JsonPath, object]]:
    """The value at ``pattern`` and its path, once for each list item a "*" matches."""
    if not pattern:
        yield (), data
        return
    key, rest = pattern[0], pattern[1:]
    items: Iterable[tuple[str | int, object]]
    if key == "*":
        items = enumerate(data) if isinstance(data, list) else ()
    elif isinstance(key, int):
        items = [(key, data[key])] if isinstance(data, list) and key < len(data) else ()
    else:
        items = [(key, data[key])] if isinstance(data, dict) and key in data else ()
    for step, item in items:
        for path, value in _values(item, rest):
            yield (step, *path), value


def _parse_moment(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.upper())
    except ValueError:
        return None


def _parse_date(value: object) -> date | None:
    """A calendar date written as YYYY-MM-DD, the schemas' "date" format."""
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def _add_months(day: date, months: int) -> date:
    """The same day ``months`` later, or the last day of that month if it is shorter."""
    year, month = divmod(day.month - 1 + months, 12)
    year += day.year
    last = calendar.monthrange(year, month + 1)[1]
    return day.replace(year=year, month=month + 1, day=min(day.day, last))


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
