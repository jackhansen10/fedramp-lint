from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import catalog, ruleset, source
from .checks import Context, Document, Profile, checks_for
from .model import Finding, Severity

# Problems with a file as a whole. They can't be turned off, because no other
# check can run on a file that has one.
JSON_SYNTAX = "json-syntax"
DOCUMENT_TYPE = "document-type"


class NothingToLint(Exception):
    """None of the paths held a FedRAMP document, so there was nothing to check."""


@dataclass(frozen=True)
class Options:
    profile: Profile = field(default_factory=Profile)
    document_type: str | None = None
    disabled: frozenset[str] = frozenset()
    rules: ruleset.Ruleset | None = None
    max_evidence_age: int | None = None
    today: date = field(default_factory=date.today)


def lint(paths: Sequence[Path], options: Options) -> list[Finding]:
    findings: list[Finding] = []
    documents: list[Document] = []

    for path, explicit in _collect(paths):
        try:
            loaded = source.load(path)
        except source.SourceError as error:
            findings.append(
                Finding(
                    JSON_SYNTAX,
                    Severity.ERROR,
                    str(error),
                    path.as_posix(),
                    line=error.line,
                    column=error.column,
                )
            )
            continue
        doc_type = (
            catalog.document_types()[options.document_type]
            if options.document_type
            else catalog.detect(loaded.data)
        )
        if doc_type is not None:
            documents.append(Document(loaded, doc_type))
        elif explicit:
            findings.append(
                Finding(
                    DOCUMENT_TYPE,
                    Severity.ERROR,
                    'Could not tell which FedRAMP document this is. Add a "$schema" '
                    "property that names its FedRAMP schema, or pass --document-type.",
                    loaded.name,
                    line=1,
                    column=1,
                )
            )

    if not documents and not findings:
        raise NothingToLint

    rules = options.rules or ruleset.bundled()
    stated = _stated(documents)
    context = Context(
        ruleset=rules,
        profile=_profile(options.profile, stated, rules),
        stated=stated,
        today=options.today,
        max_evidence_age=options.max_evidence_age,
    )
    for document in documents:
        findings.extend(_run_checks(document, context, options.disabled))

    return sorted(findings, key=lambda f: (f.file, f.line or 0, f.column or 0, f.rule))


def _run_checks(
    document: Document, context: Context, disabled: frozenset[str]
) -> Iterator[Finding]:
    for check in checks_for(document.type.key):
        if check.id in disabled:
            continue
        for issue in check.run(document, context):
            line, column = document.source.position(issue.path)
            yield Finding(
                rule=check.id,
                severity=issue.severity or check.severity,
                message=issue.message,
                file=document.source.name,
                path=issue.path,
                line=line,
                column=column,
                reference=check.reference,
            )


def _collect(paths: Sequence[Path]) -> Iterator[tuple[Path, bool]]:
    """Yield each file to lint, and whether it was named on the command line."""
    for path in paths:
        if path.is_dir():
            for found in sorted(path.rglob("*.json")):
                if not any(part.startswith(".") for part in found.relative_to(path).parts):
                    yield found, False
        else:
            yield path, True


def _stated(documents: Sequence[Document]) -> dict[str, frozenset[str]]:
    """Each valid certification type and class the package's overviews give."""
    identifications = [
        entry
        for doc in documents
        if doc.type.key == catalog.CERTIFICATION_PACKAGE_OVERVIEW and isinstance(doc.data, dict)
        if isinstance(entry := doc.data.get("serviceIdentification"), dict)
    ]
    return {
        key: frozenset(
            value for entry in identifications if (value := ruleset.choice(entry.get(key), allowed))
        )
        for key, allowed in (
            ("certificationType", ruleset.TYPES),
            ("certificationClass", ruleset.CLASSES),
        )
    }


def _profile(
    given: Profile, stated: Mapping[str, frozenset[str]], rules: ruleset.Ruleset
) -> Profile:
    """Fill in whatever the user didn't specify from the package's own overviews."""

    def agreed(key: str) -> str | None:
        values = stated[key]
        return next(iter(values)) if len(values) == 1 else None

    cert_type = ruleset.choice(given.type, ruleset.TYPES) or agreed("certificationType")
    cls = ruleset.choice(given.cls, ruleset.CLASSES) or agreed("certificationClass")
    if cert_type is None and cls is not None and not stated["certificationType"]:
        # Some classes exist for only one type, such as Class D for Rev5. Overviews
        # that disagree on the type stay unresolved, so profile-mismatch reports them.
        types = [t for t, classes in rules.classes_by_type.items() if cls in classes]
        cert_type = types[0] if len(types) == 1 else None
    return Profile(type=cert_type, cls=cls)
