"""Doc claims that drifted from the tree before 3.3.0 (final review F4-8, F4-3, F4-5, P4B-2, P4B-3,
P4-A1, P4-A3). Each test ties one kind of sentence to the file that decides it.

- the release in the install and release commands equals harness/VERSION;
- every `harness-run-...` archive name in the docs is a name a workflow uploads;
- "N callers" equals the number of caller templates;
- every `repo-baseline <word>` names a subcommand of the tool;
- a workflow input the docs tell you to tick is an input of the caller template;
- a file SETUP-GUIDE tells a product team to edit is in the product repo.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
VERSION = (HARNESS / "VERSION").read_text().strip()
INSTALL_DOCS = [ROOT / "README.md", HARNESS / "README.md", HARNESS / "docs" / "SETUP-GUIDE.md"]
# Every Markdown file a reader acts on. The CHANGELOG is history: only its newest entry is current.
CURRENT_DOCS = INSTALL_DOCS + [
    HARNESS / "github" / "repo-baseline" / "README.md",
    HARNESS / "github" / "advisory-watch" / "README.md",
    HARNESS / "azure" / "estate" / "README.md",
    HARNESS / "docs" / "TO-CONFIGURE.md",
    HARNESS / "docs" / "TO-TEST.md",
    HARNESS / "docs" / "TODO.md",
]
RUN_NAME = re.compile(r"harness-run-(?:[\w-]|<[^>]+>)+")
# 4.0.0 W1: a caller whose guide section is pending (setup-guide/inventory.py PENDING_WORKFLOWS) is not
# counted in the docs yet; Q1 writes its section, removes the pending entry and the count follows.
_PENDING: set[str] = set()
CALLERS = sorted(p for p in (HARNESS / "templates" / "caller").glob("*.yml") if p.name not in _PENDING)
NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9}


def _newest_changelog_entry() -> str:
    text = (HARNESS / "CHANGELOG.md").read_text(encoding="utf-8")
    heads = [m.start() for m in re.finditer(r"^## ", text, re.M)]
    assert heads, "CHANGELOG.md has no '## ' entry"
    return text[heads[0]:heads[1] if len(heads) > 1 else len(text)]


def _docs_text() -> dict[str, str]:
    out = {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8") for p in CURRENT_DOCS}
    out["harness/CHANGELOG.md (newest entry)"] = _newest_changelog_entry()
    return out


def _code(text: str) -> list[str]:
    """Fenced blocks and inline code spans: where a reader copies commands from."""
    spans, fence = [], []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            fence.append(line)
        else:
            spans.extend(re.findall(r"`([^`]+)`", line))
    return fence + spans


def _versions(snippet: str) -> list[str]:
    """Release versions in a command, a beta (X.Y.Z-beta.N) whole."""
    return re.findall(r"(?<![\w.])v?(\d+\.\d+\.\d+(?:-beta\.\d+)?)(?![\w.-])", snippet)


def test_versions_read_a_beta_whole():
    assert _versions("git clone --branch v4.0.0-beta.1 x") == ["4.0.0-beta.1"]
    assert _versions("pin-image.sh ghcr.io/o/h:4.0.0-beta.12@sha256:x") == ["4.0.0-beta.12"]
    assert _versions("git tag -a v4.0.0 -m v4.0.0") == ["4.0.0", "4.0.0"]
    assert _versions("releasecheck verify vX.Y.Z-beta.N") == []


def test_install_and_release_commands_use_the_current_release():
    bad = []
    for p in INSTALL_DOCS:
        for snippet in _code(p.read_text(encoding="utf-8")):
            if not re.search(r"clone --branch|release view|@v\d|# v\d|releasecheck|pin-image|git tag|git push", snippet):
                continue
            for v in _versions(snippet):
                if v != VERSION:
                    bad.append(f"{p.relative_to(ROOT)}: {snippet.strip()[:100]}")
    assert not bad, f"commands name a release other than harness/VERSION ({VERSION}): {bad}"


def _upload_names() -> set[str]:
    names = set()
    for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
        for m in re.finditer(r"^\s*name:\s*(harness-run-.+?)\s*$", wf.read_text(encoding="utf-8"), re.M):
            names.add(m.group(1).replace("${{ github.run_id }}", "<run id>").replace("${{ github.run_attempt }}", "<attempt>"))
    return names


def test_every_run_archive_name_in_the_docs_is_uploaded():
    names = _upload_names()
    assert {"harness-run-pr-gate-<run id>", "harness-run-repo-nightly-<run id>-<attempt>",
            "harness-run-repo-watch-<run id>-<attempt>"} <= names, names
    bad = []
    for rel, text in _docs_text().items():
        for m in re.finditer(RUN_NAME, text):
            name = m.group(0).rstrip("-")
            if name not in names:
                bad.append(f"{rel}: {name}")
    assert not bad, f"archive names no workflow uploads (uploaded: {sorted(names)}): {bad}"


def test_the_caller_count_matches_the_templates():
    assert len(CALLERS) >= 6
    bad = []
    for rel, text in _docs_text().items():
        for m in re.finditer(r"(?<![\w.])(\w+) (?:short )?caller(?:s| workflows)\b", text):
            word = m.group(1).lower()
            n = NUMBER_WORDS.get(word) or (int(word) if word.isdigit() else None)
            if n is not None and n != len(CALLERS):
                bad.append(f"{rel}: {m.group(0)}")
    assert not bad, f"caller counts other than {len(CALLERS)} ({[c.name for c in CALLERS]}): {bad}"


def _subcommands() -> set[str]:
    cli = (HARNESS / "github" / "repo-baseline" / "repobaseline" / "cli.py").read_text(encoding="utf-8")
    subs = set(re.findall(r'sub\.add_parser\("([a-z-]+)"', cli))
    assert {"plan", "verify", "init"} <= subs, subs
    return subs


def test_every_repo_baseline_command_is_a_subcommand():
    subs = _subcommands()
    bad = []
    for rel, text in _docs_text().items():
        for snippet in _code(text):
            # repo-baseline [--config FILE | --repo X ...] <word>
            for m in re.finditer(r"repo-baseline(?:\s+--\w[\w-]*(?:[ =](?!-)\S+)?)*\s+([a-z][a-z-]+)\b", snippet):
                if m.group(1) not in subs:
                    bad.append(f"{rel}: {snippet.strip()[:100]}")
        for m in re.finditer(r"(?:then|run)\s+`?apply\s+--yes|`apply`\s+and\s+`verify`", text):
            bad.append(f"{rel}: {m.group(0)} (applying is `plan --repo OWNER/REPO --apply --yes`)")
    assert not bad, f"repo-baseline has no such subcommand (it has {sorted(subs)}): {bad}"


def _input_labels() -> set[str]:
    labels = set()
    for wf in CALLERS + sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        on = doc.get("on", doc.get(True)) or {}
        for trig in ("workflow_dispatch", "workflow_call"):
            for name, spec in ((on.get(trig) or {}) if isinstance(on, dict) else {}).get("inputs", {}).items():
                labels.add(name)
                if isinstance(spec, dict) and spec.get("description"):
                    labels.add(str(spec["description"]))
    return labels


def test_a_workflow_input_the_docs_tell_you_to_tick_exists():
    labels = _input_labels()
    bad = []
    for rel, text in _docs_text().items():
        for line in text.splitlines():
            if not re.search(r"advisory-watch|repo-watch|Run workflow|by hand", line):
                continue
            for m in re.finditer(r'tick(?:ed)? "([^"]+)"|"([^"]+)" ticked|tick(?:ed)? \*\*([^*]+)\*\*', line):
                label = next(g for g in m.groups() if g)
                if label not in labels:
                    bad.append(f"{rel}: {label!r}")
    assert not bad, f"workflow inputs that do not exist: {bad}"


def test_files_a_product_team_is_told_to_edit_are_in_the_product_repo():
    text = (HARNESS / "docs" / "SETUP-GUIDE.md").read_text(encoding="utf-8")
    bad = []
    for line in text.splitlines():
        for m in re.finditer(r"\b(?:Edit|edit|Change|change|Add .* to) `([^`]+)`", line):
            path = m.group(1)
            if path.startswith("harness/") and "harness repo" not in line:
                bad.append(line.strip()[:120])
    assert not bad, ("SETUP-GUIDE tells a product team to edit a file in the harness repo; the product's "
                     f"own copy is under .harness/ or .github/: {bad}")


def test_the_doc_tests_see_the_old_mistakes():
    """Each pattern above finds the sentence it was written for."""
    assert RUN_NAME.search(
        "`harness-run-<workflow>-<run id>-<attempt>`").group(0) == "harness-run-<workflow>-<run id>-<attempt>"
    assert re.search(r"(?<![\w.])(\w+) (?:short )?caller(?:s| workflows)\b", "keeps five short caller workflows").group(1) == "five"
    m = re.search(r"repo-baseline(?:\s+--\w[\w-]*(?:[ =](?!-)\S+)?)*\s+([a-z][a-z-]+)\b",
                  "repo-baseline --config .harness/baseline.toml apply --yes")
    assert m and m.group(1) == "apply"
    m = re.search(r"repo-baseline(?:\s+--\w[\w-]*(?:[ =](?!-)\S+)?)*\s+([a-z][a-z-]+)\b",
                  "repo-baseline --config .harness/baseline.toml plan --repo OWNER/APP --apply --yes")
    assert m and m.group(1) == "plan"
