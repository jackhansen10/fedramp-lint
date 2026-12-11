"""Parse JSON while remembering where every value starts.

The standard library parser gives us the data but throws away positions, and it
silently keeps only the last of two identical keys. Findings are only useful if
they point at a line, so we make a second, cheap pass over text that ``json``
has already accepted and record the offset of every value and repeated key.
"""

from __future__ import annotations

import bisect
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .model import JsonPath

# Real package documents are a handful of levels deep. The limit keeps pathological
# input from exhausting Python's recursion limit in the parser or the checks.
MAX_DEPTH = 64

_WHITESPACE = re.compile(r"[ \t\n\r]*")
_DECODER = json.JSONDecoder()


class SourceError(Exception):
    def __init__(self, message: str, line: int | None = None, column: int | None = None) -> None:
        super().__init__(message)
        self.line = line
        self.column = column


@dataclass
class SourceFile:
    path: Path
    text: str
    data: Any
    offsets: dict[JsonPath, int] = field(repr=False)
    duplicate_keys: list[JsonPath]
    _line_starts: list[int] = field(repr=False)

    @property
    def name(self) -> str:
        return self.path.as_posix()

    def position(self, path: JsonPath) -> tuple[int, int]:
        """1-based line and column of the value at ``path``, or its nearest ancestor."""
        while path not in self.offsets:
            path = path[:-1]
        return self.position_of_offset(self.offsets[path])

    def position_of_offset(self, offset: int) -> tuple[int, int]:
        line = bisect.bisect_right(self._line_starts, offset)
        return line, offset - self._line_starts[line - 1] + 1


def load(path: Path) -> SourceFile:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SourceError(f"File is not UTF-8 text ({exc.reason}).") from None
    except OSError as exc:
        raise SourceError(f"Cannot read file: {exc.strerror}.") from None
    return parse(text, path)


def parse(text: str, path: Path) -> SourceFile:
    try:
        data = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise SourceError(f"Invalid JSON: {exc.msg}.", exc.lineno, exc.colno) from None
    except ValueError as exc:
        raise SourceError(f"Invalid JSON: {exc}.") from None
    except RecursionError:
        raise SourceError(f"JSON is nested more than {MAX_DEPTH} levels deep.") from None

    indexer = _Indexer(text)
    indexer.value(0, ())
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    return SourceFile(path, text, data, indexer.offsets, indexer.duplicates, line_starts)


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not allowed in JSON")


class _Indexer:
    """Walks JSON text that is already known to be valid."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.offsets: dict[JsonPath, int] = {}
        self.duplicates: list[JsonPath] = []

    def value(self, pos: int, path: JsonPath) -> int:
        pos = self._skip(pos)
        if len(path) > MAX_DEPTH:
            line = self.text.count("\n", 0, pos) + 1
            column = pos - self.text.rfind("\n", 0, pos)
            raise SourceError(f"JSON is nested more than {MAX_DEPTH} levels deep.", line, column)
        self.offsets[path] = pos
        char = self.text[pos]
        if char == "{":
            return self._object(pos + 1, path)
        if char == "[":
            return self._array(pos + 1, path)
        return self._scalar(pos)[1]

    def _scalar(self, pos: int) -> tuple[object, int]:
        value, end = _DECODER.raw_decode(self.text, pos)
        return value, end

    def _object(self, pos: int, path: JsonPath) -> int:
        seen: set[str] = set()
        pos = self._skip(pos)
        if self.text[pos] == "}":
            return pos + 1
        while True:
            key, pos = self._scalar(pos)
            assert isinstance(key, str)
            if key in seen and (*path, key) not in self.duplicates:
                self.duplicates.append((*path, key))
            seen.add(key)
            pos = self._skip(pos) + 1  # the colon
            pos = self._skip(self.value(pos, (*path, key)))
            if self.text[pos] == "}":
                return pos + 1
            pos = self._skip(pos + 1)  # the comma

    def _array(self, pos: int, path: JsonPath) -> int:
        pos = self._skip(pos)
        if self.text[pos] == "]":
            return pos + 1
        index = 0
        while True:
            pos = self._skip(self.value(pos, (*path, index)))
            if self.text[pos] == "]":
                return pos + 1
            pos += 1
            index += 1

    def _skip(self, pos: int) -> int:
        match = _WHITESPACE.match(self.text, pos)
        assert match
        return match.end()
