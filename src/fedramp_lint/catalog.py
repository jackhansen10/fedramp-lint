"""The FedRAMP document types we know about, and how to tell them apart."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

COMMON_DEFINITIONS = "common-definitions"
CERTIFICATION_PACKAGE_OVERVIEW = "certification-package-overview"
SECURITY_DECISION_RECORD = "security-decision-record"
SIGNIFICANT_CHANGE_NOTIFICATIONS = "significant-change-notifications"

_FILENAME = re.compile(r"^fedramp-(?P<key>.+)-schema-\d{4}-\d{2}-\d{2}\.json$")


@dataclass(frozen=True)
class DocumentType:
    key: str
    filename: str
    schema: Mapping[str, Any]

    @property
    def properties(self) -> frozenset[str]:
        return frozenset(self.schema.get("properties", {}))

    @property
    def required(self) -> frozenset[str]:
        return frozenset(self.schema.get("required", ()))


@cache
def schemas() -> dict[str, Mapping[str, Any]]:
    """Every bundled schema, keyed by filename."""
    folder = resources.files("fedramp_lint").joinpath("data", "schemas")
    return {
        entry.name: json.loads(entry.read_text(encoding="utf-8"))
        for entry in folder.iterdir()
        if entry.name.endswith(".json")
    }


@cache
def document_types() -> dict[str, DocumentType]:
    types = {}
    for filename, schema in sorted(schemas().items()):
        match = _FILENAME.match(filename)
        if match and match["key"] != COMMON_DEFINITIONS:
            types[match["key"]] = DocumentType(match["key"], filename, schema)
    return types


def detect(data: object) -> DocumentType | None:
    """Work out which document ``data`` is.

    A ``$schema`` that names a FedRAMP schema wins, whatever its date. Otherwise each
    type is scored on the top-level keys: one point for each key it declares and minus
    one for each key it doesn't. The best score has to be positive. When types share
    it, the one whose required keys are all present wins; if that doesn't settle it, we
    don't know. (FedRAMP's own advisor and assessor samples, for one, can't be told
    apart.)

    The result is a best guess, not a verdict: the schema check still reports
    every missing or unexpected key.
    """
    if not isinstance(data, dict):
        return None
    types = document_types()

    declared = data.get("$schema")
    if isinstance(declared, str):
        match = _FILENAME.match(declared.rsplit("/", 1)[-1])
        if match and match["key"] in types:
            return types[match["key"]]

    keys = data.keys() - {"$schema"}
    scores = [(len(keys & t.properties) - len(keys - t.properties), t) for t in types.values()]
    best = max(score for score, _ in scores)
    if best <= 0:
        return None
    candidates = [t for score, t in scores if score == best]
    if len(candidates) > 1:
        candidates = [t for t in candidates if t.required <= keys]
    return candidates[0] if len(candidates) == 1 else None
