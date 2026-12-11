"""JSON Schema validation that explains itself in plain English."""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Iterator, Mapping
from datetime import date, datetime
from functools import cache
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

from . import catalog
from .model import JsonPath

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATE_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$", re.I)
_URI_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_FORMAT_HINTS = {
    "uri": "a full URI with a scheme, such as https://example.com/page",
    "email": "a valid email address",
    "date": "a date in YYYY-MM-DD form",
    "date-time": "a date and time with a time zone, such as 2026-12-11T14:30:00Z",
}
_TYPE_NAMES = {
    "string": "text",
    "array": "a list",
    "object": "an object",
    "integer": "a whole number",
    "number": "a number",
    "boolean": "true or false",
    "null": "null",
}
_ENUM_LISTING_LIMIT = 8


def _is_date(value: object) -> bool:
    if not isinstance(value, str):
        return True
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return bool(_DATE.match(value))


def _is_date_time(value: object) -> bool:
    if not isinstance(value, str):
        return True
    try:
        datetime.fromisoformat(value.upper())
    except ValueError:
        return False
    return bool(_DATE_TIME.match(value))


def _is_uri(value: object) -> bool:
    if not isinstance(value, str):
        return True
    if any(char.isspace() for char in value):
        return False
    parts = urlsplit(value)
    if not _URI_SCHEME.match(parts.scheme):
        return False
    return bool(parts.netloc) if parts.scheme.lower() in ("http", "https") else True


def _is_email(value: object) -> bool:
    return not isinstance(value, str) or bool(_EMAIL.match(value))


# jsonschema leans on optional third-party packages for most formats. These four are
# the only ones FedRAMP's schemas use, and they are simple enough to check here.
_FORMAT_CHECKER = FormatChecker(formats=())
_FORMAT_CHECKER.checks("date")(_is_date)
_FORMAT_CHECKER.checks("date-time")(_is_date_time)
_FORMAT_CHECKER.checks("uri")(_is_uri)
_FORMAT_CHECKER.checks("email")(_is_email)


@cache
def _validator(filename: str) -> Draft202012Validator:
    bundled = catalog.schemas()
    registry: Registry[Any] = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in bundled.values()
    )
    return Draft202012Validator(
        bundled[filename], registry=registry, format_checker=_FORMAT_CHECKER
    )


def validate(data: object, doc_type: catalog.DocumentType) -> Iterator[tuple[JsonPath, str]]:
    """Yield ``(path, message)`` for every way ``data`` breaks its schema."""
    errors = sorted(
        _validator(doc_type.filename).iter_errors(data),
        key=lambda error: [str(part) for part in error.absolute_path],
    )
    seen: set[tuple[JsonPath, str]] = set()
    for error in errors:
        for problem in _explain(error):
            if problem not in seen:
                seen.add(problem)
                yield problem


def _explain(error: ValidationError) -> Iterator[tuple[JsonPath, str]]:
    path: JsonPath = tuple(error.absolute_path)
    schema: Mapping[str, Any] = error.schema if isinstance(error.schema, Mapping) else {}
    label = schema.get("title", "Value")
    keyword = error.validator
    expected: Any = error.validator_value
    value: Any = error.instance

    if keyword == "required":
        # One error per missing key, but nothing on the error says which key it is.
        # Work it out from the instance instead of parsing the message.
        properties = schema.get("properties", {})
        for name in expected:
            if isinstance(value, dict) and name not in value:
                title = properties.get(name, {}).get("title")
                suffix = f" ({title})" if title and title.lower() != name.lower() else ""
                yield path, f'Missing required field "{name}"{suffix}.'
    elif keyword == "type":
        wanted = expected if isinstance(expected, list) else [expected]
        names = " or ".join(_TYPE_NAMES.get(str(name), str(name)) for name in wanted)
        yield path, f"{label} must be {names}, not {_json_type(value)}."
    elif keyword == "enum":
        yield path, _explain_enum(label, value, expected)
    elif keyword == "const":
        reason = schema.get("description", "")
        yield path, f"{label} must be {_quote(expected)}. {reason}".strip()
    elif keyword == "format":
        hint = _FORMAT_HINTS.get(expected, f"a valid {expected}")
        yield path, f"{label} {_quote(value)} is not {hint}."
    elif keyword == "pattern":
        description = schema.get("description", "")
        explanation = (
            description
            if re.search(r"\bmust\b|e\.g\.", description, re.I)
            else f"It must match the pattern {expected}."
        )
        yield path, f"{label} {_quote(value)} is not in the expected format. {explanation}"
    elif keyword == "minItems":
        needed = "must not be empty" if expected == 1 else f"needs at least {expected} items"
        yield path, f"{label} {needed}."
    elif keyword == "maxItems":
        yield path, f"{label} can have at most {expected} items, but has {len(value)}."
    elif keyword == "contains":
        yield path, _explain_contains(expected)
    else:
        yield path, error.message[0].upper() + error.message[1:] + "."


def _explain_enum(label: str, value: object, allowed: list[Any]) -> str:
    message = f"{label} {_quote(value)} is not an allowed value."
    options = [option for option in allowed if isinstance(option, str)]
    if isinstance(value, str):
        same_but_case = [option for option in options if option.lower() == value.lower()]
        close = same_but_case or difflib.get_close_matches(value, options, n=1)
        if close:
            return f"{message} Did you mean {_quote(close[0])}?"
    if len(allowed) <= _ENUM_LISTING_LIMIT:
        return f"{message} Use one of: {', '.join(_quote(option) for option in allowed)}."
    return f"{message} See the schema for the {len(allowed)} allowed values."


def _explain_contains(subschema: Mapping[str, Any]) -> str:
    for name, rule in subschema.get("properties", {}).items():
        if "const" in rule:
            return f"Must include at least one entry whose {name} is {_quote(rule['const'])}."
    return "Must include at least one entry that matches the schema."


def _json_type(value: object) -> str:
    for python_type, name in (
        (bool, "boolean"),
        (str, "string"),
        (int, "integer"),
        (float, "number"),
        (list, "array"),
        (dict, "object"),
    ):
        if isinstance(value, python_type):
            return _TYPE_NAMES[name]
    return "null"


def _quote(value: object, limit: int = 60) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 4] + '..."'
