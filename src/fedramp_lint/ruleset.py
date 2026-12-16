"""Read FedRAMP's machine-readable Consolidated Rules (github.com/FedRAMP/rules).

Only the parts the checks need are kept: the IDs of every FedRAMP Rule (FRR), every
Key Security Indicator (KSI) with its force for each certification class, and the
Rev5 control list (CTL).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

CLASSES = ("A", "B", "C", "D")
TYPES = ("20x", "Rev5")

_CONTROL_ID = re.compile(
    r"^(?P<family>[A-Za-z]{2})-0*(?P<number>\d{1,3})"
    r"(?:\s*(?:\(\s*0*(?P<paren>\d{1,3})\s*\)|[.-]0*(?P<dotted>\d{1,3})))?$"
)


@dataclass(frozen=True)
class Indicator:
    id: str
    force_by_class: Mapping[str, str]

    def force(self, cls: str) -> str | None:
        return self.force_by_class.get(cls)


@dataclass(frozen=True)
class Ruleset:
    release: str
    requirements: frozenset[str]
    indicators: Mapping[str, Indicator]
    controls: frozenset[str]
    classes_by_type: Mapping[str, frozenset[str]]

    def indicators_with_force(self, cls: str, force: str) -> list[Indicator]:
        return [i for i in self.indicators.values() if i.force(cls) == force]


def canonical_control_id(raw: str) -> str | None:
    """Turn ``AC-2``, ``ac-02 (1)`` or ``AC-2.1`` into the dataset's ``AC-02-01`` form."""
    match = _CONTROL_ID.match(raw.strip())
    if not match:
        return None
    canonical = f"{match['family'].upper()}-{int(match['number']):02d}"
    enhancement = match["paren"] or match["dotted"]
    return f"{canonical}-{int(enhancement):02d}" if enhancement else canonical


@cache
def bundled() -> Ruleset:
    text = (
        resources.files("fedramp_lint")
        .joinpath("data", "fedramp-consolidated-rules.json")
        .read_text(encoding="utf-8")
    )
    return from_data(json.loads(text))


def load(path: Path) -> Ruleset:
    return from_data(json.loads(path.read_text(encoding="utf-8")))


def from_data(data: Mapping[str, Any]) -> Ruleset:
    info = data["info"]
    return Ruleset(
        release=f"{info['meta']['baseline']}.v{info['version']}",
        requirements=frozenset(
            rule_id
            for process in data["FRR"].values()
            for bucket in process["data"].values()
            for subset in bucket.values()
            for rule_id in subset
        ),
        indicators={
            indicator_id: _indicator(indicator_id, entry)
            for theme in data["KSI"].values()
            for indicator_id, entry in theme["indicators"].items()
        },
        controls=frozenset(
            control_id for family in data.get("CTL", {}).values() for control_id in family
        ),
        classes_by_type=_classes_by_type(info["meta"].get("profiles", {})),
    )


def _classes_by_type(profiles: Mapping[str, list[str]]) -> dict[str, frozenset[str]]:
    # The rules list classes per type as {"20x": ["a", "b", "c"], "rev5": [...]}.
    # Without that list, don't rule any class out.
    named = {
        key.lower(): frozenset(c.upper() for c in classes) for key, classes in profiles.items()
    }
    return {cert_type: named.get(cert_type.lower(), frozenset(CLASSES)) for cert_type in TYPES}


def _indicator(indicator_id: str, entry: Mapping[str, Any]) -> Indicator:
    # A class entry overrides the top-level value; a missing class entry inherits it.
    overrides = entry.get("varies_by_class", {})
    forces = {}
    for cls in CLASSES:
        force = overrides.get(cls.lower(), {}).get("force", entry.get("force"))
        if force:
            forces[cls] = force
    return Indicator(indicator_id, forces)


def choice(value: object, allowed: Sequence[str]) -> str | None:
    """``value`` spelled as in ``allowed``, or None if it isn't one of them."""
    if isinstance(value, str):
        for option in allowed:
            if value.strip().lower() == option.lower():
                return option
    return None
