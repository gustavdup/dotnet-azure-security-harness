"""The operator docs stay true to the tree: paths exist, check ids match the registry, and every
Markdown anchor the code links to exists.

- Every `harness/...` or `.github/...` path written in backticks in harness/README.md and
  harness/docs/SETUP-GUIDE.md exists (local-only files such as setup.env are listed below).
- Every check id in harness/config/checks.yml is named in harness/README.md, and every check id
  the README names is in checks.yml (or is a synthetic verdict row or a rollout-only gate).
- Every `<file>.md#<anchor>` in harness code, config, workflows or the generated dashboard points
  at a heading or an explicit `<a id="...">` in that file.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
DOCS = [HARNESS / "README.md", HARNESS / "docs" / "SETUP-GUIDE.md"]
# Files a person creates locally from an *.example and never commits (ignored by .gitignore).
LOCAL_ONLY = {"setup.env", "results.parameters.json", "alerts.parameters.json"}
PATH_IN_CODE = re.compile(r"(?<![\w/.-])((?:\.github|harness)/[\w./-]*)")
CHECK_ID = re.compile(r"(?<![\w-])((?:PR|EST|WF|HX|GH|AW)-[A-Z0-9]+(?:-[A-Z0-9]+)*)(?![\w-])")
SYNTHETIC = {"HX-POLICY", "HX-RESULTS"}  # rows the aggregator adds; not in the registry
MD_ANCHOR = re.compile(r"([A-Za-z0-9_./-]+\.md)#([A-Za-z0-9_-]+)")
CODE_SUFFIXES = {".py", ".yml", ".yaml", ".sh", ".json", ".bicep", ".html", ".toml"}


def _existing_docs():
    missing = [str(d.relative_to(ROOT)) for d in DOCS if not d.exists()]
    assert not missing, f"docs this test must cover are gone (moved? update DOCS): {missing}"
    return DOCS


def test_backticked_paths_in_the_docs_exist():
    missing = []
    for doc in _existing_docs():
        for span in set(re.findall(r"`([^`\n]+)`", doc.read_text(encoding="utf-8"))):
            for tok in PATH_IN_CODE.findall(span):
                p = tok.rstrip("/.")
                if Path(p).name in LOCAL_ONLY:
                    continue
                if not (ROOT / p).exists():
                    missing.append(f"{doc.relative_to(ROOT)}: `{span}`")
    assert not missing, "paths in the docs that do not exist:\n" + "\n".join(sorted(missing))


def _registry_ids() -> set[str]:
    reg = yaml.safe_load((HARNESS / "config" / "checks.yml").read_text(encoding="utf-8"))
    # 4.0.0: a planned check is documented when it is wired (group Q2).
    return {c["id"] for w in reg["workflows"].values() for c in w["checks"] if not c.get("planned")}


def test_readme_names_every_registry_check_and_no_unknown_one():
    ids = {i for i in _registry_ids() if CHECK_ID.fullmatch(i)}
    readme = (HARNESS / "README.md").read_text(encoding="utf-8")
    other = sorted(i for i in _registry_ids() - ids if i not in readme)  # ids like advisory-watch
    assert not other, f"checks.yml ids the README never names: {other}"
    gates = set((yaml.safe_load((HARNESS / "config" / "rollout.yml").read_text(encoding="utf-8")).get("gates") or {}))
    named = set(CHECK_ID.findall(readme))
    assert not ids - named, f"checks.yml ids the README never names: {sorted(ids - named)}"
    unknown = named - ids - SYNTHETIC - gates
    assert not unknown, f"the README names check ids that do not exist: {sorted(unknown)}"


def slug(heading: str) -> str:
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def anchors(md: Path) -> set[str]:
    text = md.read_text(encoding="utf-8")
    found = set(re.findall(r'<a\s+(?:id|name)="([^"]+)"', text))
    in_fence = False
    for line in text.splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
        elif not in_fence and (m := re.match(r"#{1,6}\s+(.*)", line)):
            found.add(slug(m.group(1)))
    return found


def _code_files():
    for d in (ROOT / ".github", HARNESS):
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix in CODE_SUFFIXES and "fixtures" not in p.parts and "__pycache__" not in p.parts:
                yield p


def test_every_markdown_anchor_the_code_links_to_exists():
    bad, seen = [], 0
    for p in _code_files():
        if p.resolve() == Path(__file__).resolve():
            continue
        for path, anchor in MD_ANCHOR.findall(p.read_text(encoding="utf-8", errors="replace")):
            target = path.lstrip("/")
            target = target[target.index("harness/"):] if "harness/" in target else target
            md = ROOT / target
            if not md.exists() and "/" not in target:
                md = HARNESS / "docs" / target  # a link the code writes into a file under harness/docs/
            seen += 1
            if not md.exists():
                bad.append(f"{p.relative_to(ROOT)}: {path}#{anchor} (no such file)")
            elif anchor not in anchors(md):
                bad.append(f"{p.relative_to(ROOT)}: {path}#{anchor} (no such anchor)")
    assert seen, "expected at least one Markdown link in the code (the PR comment links the README)"
    assert not bad, "broken Markdown links built by the harness:\n" + "\n".join(sorted(set(bad)))


def test_slug_matches_github():
    assert slug("2. Reading the verdict") == "2-reading-the-verdict"
    assert slug("Suppressions and baselines") == "suppressions-and-baselines"
