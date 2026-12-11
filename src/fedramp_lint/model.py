from __future__ import annotations

import enum
from dataclasses import dataclass

JsonPath = tuple[str | int, ...]


class Severity(enum.IntEnum):
    NOTE = 1
    WARNING = 2
    ERROR = 3

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    message: str
    file: str
    path: JsonPath = ()
    line: int | None = None
    column: int | None = None
    reference: str | None = None


def format_path(path: JsonPath) -> str:
    """Render a JSON path the way people write it: ``contacts[1].email``."""
    out = ""
    for part in path:
        out += f"[{part}]" if isinstance(part, int) else (f".{part}" if out else part)
    return out
