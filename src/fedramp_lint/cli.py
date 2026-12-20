from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__, catalog, report, ruleset
from .checks import CHECKS, Profile
from .linter import NothingToLint, Options, lint
from .model import Severity

EXIT_OK, EXIT_FINDINGS = 0, 1  # argparse exits with 2 on a usage error


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)

    try:
        rules = ruleset.load(args.rules) if args.rules else ruleset.bundled()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(f"cannot read FedRAMP rules from {args.rules}: {exc}")
        raise  # Not reached: parser.error exits, which static analysis can't see.

    if args.list_rules:
        _list_rules(rules, bundled=args.rules is None)
        return EXIT_OK
    if not args.paths:
        parser.error("give at least one file or directory to lint")

    unknown = set(args.disable) - CHECKS.keys()
    if unknown:
        parser.error(f"unknown rule(s) for --disable: {', '.join(sorted(unknown))}")
    if args.type and args.cls and args.cls not in rules.classes_by_type[args.type]:
        classes = ", ".join(sorted(rules.classes_by_type[args.type]))
        parser.error(
            f"FedRAMP {rules.release} has no {args.type} Class {args.cls}; "
            f"{args.type} classes are {classes}"
        )

    missing = [path for path in args.paths if not path.exists()]
    if missing:
        parser.error(f"no such file or directory: {', '.join(map(str, missing))}")

    options = Options(
        profile=Profile(type=args.type, cls=args.cls),
        document_type=args.document_type,
        disabled=frozenset(args.disable),
        rules=rules,
        max_evidence_age=args.max_evidence_age,
    )
    try:
        findings = lint(args.paths, options)
    except NothingToLint:
        # A clean exit here would let a CI job pointed at the wrong directory pass.
        parser.error(f"no FedRAMP documents found in {', '.join(map(str, args.paths))}")
        raise  # Not reached: parser.error exits, which static analysis can't see.

    if args.format == "json":
        output = report.as_json(findings, rules.release)
    elif args.format == "sarif":
        output = report.sarif(findings, rules.release)
    elif args.format == "github":
        output = report.github(findings)
    else:
        output = report.text(findings, color=_use_color())
    sys.stdout.write(output)

    threshold = Severity[args.fail_on.upper()]
    return EXIT_FINDINGS if any(f.severity >= threshold for f in findings) else EXIT_OK


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fedramp-lint",
        description="Check FedRAMP 20x machine-readable package files and explain what's wrong.",
    )
    parser.add_argument("paths", nargs="*", type=Path, help="JSON files or directories to lint")
    parser.add_argument(
        "--class",
        dest="cls",
        choices=ruleset.CLASSES,
        help="certification class (default: read from the Certification Package Overview)",
    )
    parser.add_argument(
        "--type",
        choices=ruleset.TYPES,
        help="certification type (default: read from the Certification Package Overview)",
    )
    parser.add_argument(
        "--document-type",
        choices=sorted(catalog.document_types()),
        metavar="TYPE",
        help="treat every file as this FedRAMP document type instead of detecting it",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=[str(severity) for severity in sorted(Severity, reverse=True)],
        default="error",
        help="lowest severity that makes the exit code 1 (default: error)",
    )
    parser.add_argument(
        "--disable",
        type=_rule_list,
        action="extend",
        default=[],
        metavar="RULE[,RULE]",
        help="turn off these rules (repeatable)",
    )
    parser.add_argument(
        "--max-evidence-age",
        type=_positive_int,
        metavar="DAYS",
        help="warn about KSI evidence last updated more than DAYS days ago",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        metavar="FILE",
        help="a fedramp-consolidated-rules.json to use instead of the bundled copy",
    )
    parser.add_argument("--list-rules", action="store_true", help="list the rules and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _list_rules(rules: ruleset.Ruleset, *, bundled: bool) -> None:
    width = max(len(rule_id) for rule_id in CHECKS)
    for check in CHECKS.values():
        print(f"{check.id:<{width}}  {check.severity!s:<7}  {check.summary}")
        print(f"{'':<{width}}  {'':<7}  Source: {check.reference}")
    print(f"\nFedRAMP rules: {rules.release}{' (bundled)' if bundled else ''}")


def _rule_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a whole number of days, 1 or more")
    return number


def _use_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ
