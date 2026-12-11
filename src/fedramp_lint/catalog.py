"""The FedRAMP document types we know about, and how to tell them apart."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

COMMON_DEFINITIONS = "fedramp-common-definitions-schema-2026-06-24.json"
CERTIFICATION_PACKAGE_OVERVIEW = "certification-package-overview"
SECURITY_DECISION_RECORD = "security-decision-record"

_FILENAME = re.compile(r"^fedramp-(?P<key>.+)-schema-\d{4}-\d{2}-\d{2}\.json$")


@dataclass(frozen=True)
class DocumentType:
    key: str
    filename: str
    schema: Mapping[str, Any]

    @property
    def title(self) -> str:
        return str(self.schema["title"])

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
        if match and filename != COMMON_DEFINITIONS:
            types[match["key"]] = DocumentType(match["key"], filename, schema)
    return types


def detect(data: object) -> DocumentType | None:
    """Work out which document ``data`` is.

    A ``$schema`` that names a FedRAMP schema wins. Otherwise each type is scored on
    the top-level keys: one point for each key it declares, minus one for each key
    it doesn't and for each required key that is missing. Keys alone can't always
    decide, so a tie for first place means we don't know.

    The result is a best guess, not a verdict: the schema check still reports
    every missing or unexpected key.
    """
    if not isinstance(data, dict):
        return None
    types = document_types().values()

    declared = data.get("$schema")
    if isinstance(declared, str):
        filename = declared.rsplit("/", 1)[-1]
        for doc_type in types:
            if doc_type.filename == filename:
                return doc_type

    keys = data.keys() - {"$schema"}
    scored = sorted(
        (
            (
                len(keys & doc_type.properties)
                - len(keys - doc_type.properties)
                - len(doc_type.required - keys),
                doc_type,
            )
            for doc_type in types
        ),
        key=lambda pair: pair[0],
        reverse=True,
    )
    (best, best_type), (runner_up, _) = scored[0], scored[1]
    if best == runner_up or not keys & best_type.properties:
        return None
    return best_type
