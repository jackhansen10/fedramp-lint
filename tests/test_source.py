from __future__ import annotations

import json
from pathlib import Path

import pytest

from fedramp_lint.source import SourceError, load, parse

TEXT = """{
  "name": "Ledger",
  "contacts": [
    {"type": "Security", "phone": "202-555-0110"},
    {"type": "Sales"}
  ],
  "empty": {},
  "list": [],
  "flags": [true, false, null, -1.5e3]
}"""


def test_positions_point_at_each_value() -> None:
    source = parse(TEXT, Path("doc.json"))
    assert source.position(()) == (1, 1)
    assert source.position(("name",)) == (2, 11)
    assert source.position(("contacts", 0, "phone")) == (4, 35)
    assert source.position(("contacts", 1)) == (5, 5)
    assert source.position(("flags", 3)) == (9, 32)


def test_position_of_missing_path_falls_back_to_nearest_ancestor() -> None:
    source = parse(TEXT, Path("doc.json"))
    assert source.position(("contacts", 1, "email")) == source.position(("contacts", 1))


def test_duplicate_keys_are_reported_once_per_key() -> None:
    source = parse('{"a": 1, "b": {"c": 1, "c": 2, "c": 3}, "a": 2}', Path("doc.json"))
    assert source.duplicate_keys == [("b", "c"), ("a",)]
    assert source.data == {"a": 2, "b": {"c": 3}}


def test_escaped_strings_do_not_confuse_positions() -> None:
    source = parse('{"a\\"b": "x\\\\", "next": 1}', Path("doc.json"))
    assert source.position(("next",)) == (1, 25)


def test_invalid_json_reports_line_and_column() -> None:
    with pytest.raises(SourceError) as raised:
        parse('{\n  "a": 1\n  "b": 2\n}', Path("doc.json"))
    assert (raised.value.line, raised.value.column) == (3, 3)  # the missing comma
    assert "Invalid JSON" in str(raised.value)


def test_non_standard_constants_are_rejected() -> None:
    with pytest.raises(SourceError, match="NaN is not allowed"):
        parse('{"score": NaN}', Path("doc.json"))


def test_byte_order_mark_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_bytes(b'\xef\xbb\xbf{"a": 1}')
    assert load(path).position(("a",)) == (1, 7)


def test_non_utf8_file_is_a_source_error(tmp_path: Path) -> None:
    path = tmp_path / "latin1.json"
    path.write_bytes(b'{"name": "caf\xe9"}')
    with pytest.raises(SourceError, match="not UTF-8"):
        load(path)


@pytest.mark.parametrize("depth", [65, 100_000])
def test_deep_nesting_is_a_source_error(depth: int) -> None:
    with pytest.raises(SourceError, match="nested more than 64 levels") as error:
        parse('{"a": ' + "[" * depth + "]" * depth + "}", Path("deep.json"))
    assert (error.value.line, error.value.column) == (1, 70)


def test_brackets_inside_strings_do_not_count_as_nesting() -> None:
    assert parse(json.dumps({"text": "[" * 100}), Path("text.json")).data == {"text": "[" * 100}
