import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_hook_runs_the_installed_command() -> None:
    # pre-commit users pin this repo, so renaming the script breaks their hooks.
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    entries = re.findall(r"^\s+entry:\s*(\S+)\s*$", hooks, re.MULTILINE)
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "scripts"
    ]
    assert entries
    assert set(entries) <= scripts.keys()
