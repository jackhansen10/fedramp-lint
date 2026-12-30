import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_readme_links_work_on_pypi() -> None:
    # PyPI renders the README as the project page, where a link relative to the
    # repository has nothing to resolve against.
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    targets = re.findall(r"\]\(([^)\s]+)\)", readme)
    relative = [t for t in targets if not t.startswith(("https://", "http://", "#"))]
    assert targets
    assert relative == []
