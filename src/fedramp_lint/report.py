from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .checks import CHECKS
from .linter import DOCUMENT_TYPE, JSON_SYNTAX
from .model import Finding, Severity, format_path

_COLORS = {Severity.ERROR: "31", Severity.WARNING: "33", Severity.NOTE: "36"}
_ANNOTATION_LEVELS = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.NOTE: "notice"}
_SRCROOT = "%SRCROOT%"
_FILE_RULES = {
    JSON_SYNTAX: "The file is valid JSON.",
    DOCUMENT_TYPE: "The file can be identified as one of FedRAMP's document types.",
}


def text(findings: Sequence[Finding], *, color: bool = False) -> str:
    def paint(code: str, value: str) -> str:
        return f"\033[{code}m{value}\033[0m" if color else value

    lines = []
    for finding in findings:
        where = ":".join(
            str(part) for part in (finding.file, finding.line, finding.column) if part is not None
        )
        severity = paint(_COLORS[finding.severity], str(finding.severity))
        field = f"{format_path(finding.path)}: " if finding.path else ""
        rule = paint("2", f"[{finding.rule}]")
        lines.append(f"{where}: {severity}: {field}{finding.message} {rule}")

    lines.append(_summary(findings))
    return "\n".join(lines) + "\n"


def _summary(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No problems found."
    counts = Counter(finding.severity for finding in findings)
    parts = [
        f"{counts[severity]} {severity}{'' if counts[severity] == 1 else 's'}"
        for severity in sorted(counts, reverse=True)
    ]
    files = len({finding.file for finding in findings})
    return f"{', '.join(parts)} in {files} file{'' if files == 1 else 's'}."


def github(findings: Sequence[Finding]) -> str:
    """GitHub Actions workflow commands, which show up as annotations on the run and the PR."""
    root = Path.cwd().resolve()
    lines = []
    for f in findings:
        relative = _relative_to(f.file, root)
        properties = {
            "file": relative.as_posix() if relative else f.file,
            "line": f.line,
            "col": f.column,
            "title": f"fedramp-lint: {f.rule}",
        }
        props = ",".join(
            f"{key}={_escape_property(str(value))}"
            for key, value in properties.items()
            if value is not None
        )
        field = f"{format_path(f.path)}: " if f.path else ""
        message = _escape_data(f"{field}{f.message}")
        lines.append(f"::{_ANNOTATION_LEVELS[f.severity]} {props}::{message}")

    lines.append(_summary(findings))
    return "\n".join(lines) + "\n"


def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: str) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def as_json(findings: Sequence[Finding], rules_release: str) -> str:
    payload = {
        "tool": {"name": "fedramp-lint", "version": __version__, "rulesRelease": rules_release},
        "findings": [
            {
                "rule": f.rule,
                "severity": str(f.severity),
                "message": f.message,
                "file": f.file,
                "path": format_path(f.path) or None,
                "line": f.line,
                "column": f.column,
                "reference": f.reference,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def sarif(findings: Sequence[Finding], rules_release: str) -> str:
    """SARIF 2.1.0, the format GitHub code scanning and most CI dashboards read."""
    descriptors: list[dict[str, object]] = [
        {
            "id": check.id,
            "shortDescription": {"text": check.summary},
            "properties": {"reference": check.reference},
        }
        for check in CHECKS.values()
    ]
    descriptors += [
        {"id": rule, "shortDescription": {"text": summary}} for rule, summary in _FILE_RULES.items()
    ]
    index = {descriptor["id"]: position for position, descriptor in enumerate(descriptors)}
    root = Path.cwd().resolve()
    artifacts = {f.file: _artifact_location(f.file, root) for f in findings}

    results = []
    for f in findings:
        location: dict[str, object] = {
            "physicalLocation": {
                "artifactLocation": artifacts[f.file],
                "region": {"startLine": f.line or 1, "startColumn": f.column or 1},
            }
        }
        if f.path:
            location["logicalLocations"] = [{"fullyQualifiedName": format_path(f.path)}]
        results.append(
            {
                "ruleId": f.rule,
                "ruleIndex": index[f.rule],
                "level": str(f.severity),
                "message": {"text": f.message},
                "locations": [location],
            }
        )

    log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fedramp-lint",
                        "version": __version__,
                        "rules": descriptors,
                        "properties": {"rulesRelease": rules_release},
                    }
                },
                "originalUriBaseIds": {_SRCROOT: {"uri": root.as_uri() + "/"}},
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2) + "\n"


def _artifact_location(file: str, root: Path) -> dict[str, str]:
    """A URI relative to ``root``, which is how code scanning wants it."""
    relative = _relative_to(file, root)
    if relative is None:
        return {"uri": Path(file).resolve().as_uri()}
    return {"uri": quote(relative.as_posix()), "uriBaseId": _SRCROOT}


def _relative_to(file: str, root: Path) -> Path | None:
    try:
        return Path(file).resolve().relative_to(root)
    except ValueError:
        return None
