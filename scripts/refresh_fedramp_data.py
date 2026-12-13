"""Copy the latest FedRAMP rules and schemas into the package.

Clones FedRAMP/rules and FedRAMP/schemas, copies their published files over the
bundled ones and rewrites PROVENANCE.md to match. A source whose files haven't
changed keeps its old provenance row, so an upstream commit that only touches
FedRAMP's tooling leaves the package untouched.

    uv run --no-project python scripts/refresh_fedramp_data.py

Prints a Markdown summary of what changed, which the weekly workflow uses as the
pull request body. Prints nothing when everything is already current.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "src" / "fedramp_lint" / "data"
RULES_URL = "https://github.com/FedRAMP/rules"
SCHEMAS_URL = "https://github.com/FedRAMP/schemas"
RULES_FILE = "fedramp-consolidated-rules.json"
SCHEMA_FILE = re.compile(r"^fedramp-.+-schema-\d{4}-\d{2}-\d{2}\.json$")
_ROW = re.compile(r"^\| (?P<files>.+) \| (?P<url>\S+) \| `(?P<commit>\w+)` \| (?P<date>[\d-]+) \|$")

PROVENANCE = """\
# Bundled FedRAMP data

Copied unchanged from FedRAMP's public repositories. FedRAMP publishes them as works
of the US government, in the public domain in the US and dedicated worldwide under
CC0 1.0.

| Files | Source | Commit | Date |
| --- | --- | --- | --- |
{rows}

`scripts/refresh_fedramp_data.py` copies newer files over these and rewrites this
table; a weekly workflow runs it and opens a pull request when FedRAMP publishes a
change. Schema files keep FedRAMP's names and the linter finds them by name, so a
new schema date needs no code change. Users can also point `--rules` at a newer
rules file without upgrading.
"""


@dataclass(frozen=True)
class Source:
    """One row of the provenance table."""

    files: str
    url: str
    commit: str
    date: str

    def row(self) -> str:
        return f"| {self.files} | {self.url} | `{self.commit}` | {self.date} |"


def read_sources(provenance: Path) -> dict[str, Source]:
    """The provenance rows already recorded, keyed by source URL."""
    sources = {}
    for line in provenance.read_text(encoding="utf-8").splitlines():
        if match := _ROW.match(line):
            sources[match["url"]] = Source(**match.groupdict())
    return sources


def release(rules_file: Path) -> str:
    """The release name, read the same way the linter reads it."""
    info = json.loads(rules_file.read_text(encoding="utf-8"))["info"]
    return f"{info['meta']['baseline']}.v{info['version']}"


def published_schemas(folder: Path) -> dict[str, bytes]:
    """FedRAMP's schema files, checked to be JSON before anything is copied."""
    schemas = {}
    for path in sorted(folder.iterdir()):
        if SCHEMA_FILE.match(path.name):
            json.loads(path.read_text(encoding="utf-8"))
            schemas[path.name] = path.read_bytes()
    if not schemas:
        raise ValueError(f"no schema files found in {folder}")
    return schemas


def refresh(
    data: Path,
    rules_checkout: Path,
    rules_commit: tuple[str, str],
    schemas_checkout: Path,
    schemas_commit: tuple[str, str],
) -> list[str]:
    """Bring ``data`` up to date and return one summary line per changed source.

    ``*_commit`` is ``(sha, date)`` for the checkout it goes with.
    """
    # Read and check everything new before touching the package.
    new_rules = rules_checkout / RULES_FILE
    new_release = release(new_rules)
    new_schemas = published_schemas(schemas_checkout)

    provenance = data / "PROVENANCE.md"
    sources = read_sources(provenance)
    changes = []

    bundled_rules = data / RULES_FILE
    if new_rules.read_bytes() != bundled_rules.read_bytes():
        old_release = release(bundled_rules)
        shutil.copyfile(new_rules, bundled_rules)
        sha, date = rules_commit
        sources[RULES_URL] = Source(
            f"`{RULES_FILE}` (release {new_release})", RULES_URL, sha[:7], date
        )
        moved = f"{old_release} to {new_release}" if old_release != new_release else new_release
        changes.append(f"Rules: {moved}, from FedRAMP/rules@{sha[:7]} ({date}).")

    schema_dir = data / "schemas"
    old_schemas = {path.name: path.read_bytes() for path in schema_dir.glob("*.json")}
    if new_schemas != old_schemas:
        for name in old_schemas.keys() - new_schemas.keys():
            (schema_dir / name).unlink()
        for name, content in new_schemas.items():
            (schema_dir / name).write_bytes(content)
        sha, date = schemas_commit
        sources[SCHEMAS_URL] = Source("`schemas/*.json`", SCHEMAS_URL, sha[:7], date)
        changes.append(f"Schemas: FedRAMP/schemas@{sha[:7]} ({date}).")

    if changes:
        rows = "\n".join(sources[url].row() for url in (RULES_URL, SCHEMAS_URL))
        provenance.write_text(PROVENANCE.format(rows=rows), encoding="utf-8")
    return changes


def clone(url: str, into: Path) -> tuple[str, str]:
    """Shallow-clone ``url`` and return its head commit as ``(sha, date)``."""
    subprocess.run(["git", "clone", "--quiet", "--depth", "1", url, str(into)], check=True)
    head = subprocess.run(
        ["git", "-C", str(into), "log", "-1", "--format=%H %cs"],
        check=True,
        capture_output=True,
        text=True,
    )
    sha, date = head.stdout.split()
    return sha, date


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        rules, schemas = Path(tmp, "rules"), Path(tmp, "schemas")
        changes = refresh(
            DATA, rules, clone(RULES_URL, rules), schemas, clone(SCHEMAS_URL, schemas)
        )
    if changes:
        print("Updates the bundled FedRAMP data:\n")
        print("\n".join(f"- {line}" for line in changes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
