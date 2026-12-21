"""Every link the harness builds into the repo resolves: the doclinks map (PR comment, Grafana),
the `harness/README.md#...` references in fix hints and config, and the generated dashboard."""
import json
import re
from pathlib import Path

from harnesslib import doclinks

ROOT = Path(__file__).resolve().parents[2]
DASHBOARDS = sorted((ROOT / "harness" / "azure" / "dashboards").glob("*.json"))
assert len(DASHBOARDS) >= 3, "no dashboard JSON found: the glob matches nothing"
MD_ANCHOR = re.compile(r"((?:harness/)?[A-Za-z0-9_./-]*README\.md)#([A-Za-z0-9_-]+)")


def slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def anchors(md: Path) -> set[str]:
    text = md.read_text(encoding="utf-8")
    found = set(re.findall(r'<a\s+(?:id|name)="([^"]+)"', text))
    fence = False
    for line in text.splitlines():
        if line.startswith("```"):
            fence = not fence
        elif not fence and (m := re.match(r"#{1,6}\s+(.*)", line)):
            found.add(slug(m.group(1)))
    return found


def test_every_doclinks_path_and_anchor_exists():
    for key, (file, anchor) in doclinks.LINKS.items():
        assert (ROOT / file).is_file(), f"{key}: {file} does not exist"
        if anchor:
            assert anchor in anchors(ROOT / file), f"{key}: no anchor #{anchor} in {file}"


def test_links_point_at_head_not_a_commit():
    assert doclinks.REF == "HEAD"
    assert doclinks.url("rollout-dates", "https://github.example", "o/r") == \
        "https://github.example/o/r/blob/HEAD/harness/README.md#rollout-dates"
    assert doclinks.url("rollout-dates", "https://github.example", "") == "harness/README.md#rollout-dates"
    assert len(DASHBOARDS) == 3
    text = "".join(d.read_text(encoding="utf-8") for d in DASHBOARDS)
    assert "/blob/HEAD/harness/README.md#response-cards" in text
    assert not re.search(r'"/blob/", *iff\(isnotempty\(commit\)', text), "a dashboard link still uses the row's commit"


def _readme_refs():
    files = [ROOT / "harness" / "config" / "fix-hints.yml", *DASHBOARDS]
    files += sorted((ROOT / "harness" / "config").glob("*.yml")) + sorted((ROOT / ".github").rglob("*.yml"))
    files += sorted((ROOT / "harness" / "lib" / "harnesslib").glob("*.py"))
    for f in dict.fromkeys(files):
        for path, anchor in MD_ANCHOR.findall(f.read_text(encoding="utf-8")):
            yield f, path, anchor


def test_every_readme_anchor_named_in_config_code_and_dashboard_exists():
    seen = 0
    for f, path, anchor in _readme_refs():
        target = ROOT / (path if path.startswith("harness/") else "harness/README.md")
        seen += 1
        assert target.is_file(), f"{f.relative_to(ROOT)}: {path}"
        assert anchor in anchors(target), f"{f.relative_to(ROOT)}: {path}#{anchor} has no such anchor"
    assert seen > 10


def test_no_numbered_readme_section_references():
    """'README.md section 3' breaks silently when sections are renumbered; use a named anchor."""
    bad = []
    for f in [*(ROOT / ".github").rglob("*"), *(ROOT / "harness").rglob("*")]:
        if not f.is_file() or f.suffix not in {".py", ".yml", ".toml", ".sh", ".bicep", ".md", ".json"}:
            continue
        if "CHANGELOG" in f.name or "fixtures" in f.parts or f.resolve() == Path(__file__).resolve():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        if re.search(r"README(\.md)?`?,?\s+(#\s*)?section \d", text):
            bad.append(str(f.relative_to(ROOT)))
    assert not bad, bad
