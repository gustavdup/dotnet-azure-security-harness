"""4.0.0-beta.6 follow-up to #308: the harness's own Bicep stays at zero under PR-07.

PR-07 reads Checkov reports of harness/azure and the PR-07-BASICAUTH snippet in the harness repo. From
scanners.HARNESS_IAC_UNTIL every finding there, and every file the pinned Checkov cannot parse, blocks
every harness pull request. These tests keep it at zero:

1. Static (always runs): the Bicep avoids the syntax the pinned Checkov's Bicep parser (pycep 0.5.1, in
   bridgecrew/checkov 3.4.15) cannot read: a lambda other than filter() (map, reduce, sort, ...), a quoted
   string that ends in a backslash, and comment runs longer than its grammar allows (9 lines right after
   `{` or `[`, 4 between two items). Each such file is a parse error, so Checkov reads none of it.
2. Docker (skipped unless the pinned Checkov image is already here; never pulls): the two scans the
   pr-gate iac job runs, read by scanners.harness_iac with this repo's suppressions.yml. No parse error,
   no finding outside an active PR-07 suppression.
3. The one suppression this needs (CKV_AZURE_134 on the self-improvement Foundry account) names that one
   resource, carries a reason, a compensating control and an expiry, and is not wider than medium.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from harnesslib import policy, scanners

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
SNIPPET = "harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep"
CUSTOM = "/harness/github/pr-gate/PR-07-checkov/custom-checks"


def _harness_bicep() -> list[Path]:
    files = sorted((HARNESS / "azure").rglob("*.bicep")) + [ROOT / SNIPPET]
    assert len(files) > 10
    return files


# ------------------------------------------------------------------ 1. static: what pycep 0.5.1 cannot parse

_LAMBDAS = re.compile(r"\b(map|reduce|sort|groupBy|toObject|mapValues|objectKeys|shallowMerge)\s*\(")


def _scan(text: str):
    """Bicep text -> (code with every string and comment blanked, [(line, kind, depth, opener)]).
    kind: 'comment' for a line holding only a // comment, else 'code'. depth: the bracket depth at the
    start of the line. opener: True when the last code character of the line before is `{` or `[`."""
    code, i, n, comment_lines = [], 0, len(text), set()
    while i < n:
        if text.startswith("'''", i):
            j = text.find("'''", i + 3)
            j = n if j < 0 else j + 3
            code.append("".join("\n" if c == "\n" else " " for c in text[i:j]))
            i = j
        elif text[i] == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            code.append("'" + "".join("\n" if c == "\n" else "s" for c in text[i + 1:j]) + "'")
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            comment_lines.add(text.count("\n", 0, i) + 1)
            code.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            code.append("".join("\n" if c == "\n" else " " for c in text[i:j]))
            i = j
        else:
            code.append(text[i])
            i += 1
    blank = "".join(code)
    lines, depth, last, rows = text.split("\n"), 0, "", []
    for k, (raw, cl) in enumerate(zip(lines, blank.split("\n")), start=1):
        if cl.strip() == "" and k in comment_lines:
            rows.append((k, "comment", depth, last in "{["))
            continue
        if cl.strip():
            rows.append((k, "code", depth, False))
            last = cl.rstrip()[-1]
        depth += cl.count("{") + cl.count("[") + cl.count("(") - cl.count("}") - cl.count("]") - cl.count(")")
    return blank, rows


def _problems(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    blank, rows = _scan(text)
    out = [f"line {blank.count(chr(10), 0, m.start()) + 1}: {m.group(1)}() lambda (only filter() parses)"
           for m in _LAMBDAS.finditer(blank)]
    # A single-quoted string whose text ends in an (escaped) backslash: pycep reads the closing quote as
    # escaped and the string runs on. Bicep's '\u{5C}' is the same character and parses.
    out += [f"line {text.count(chr(10), 0, m.start()) + 1}: a string that ends in a backslash"
            for m in re.finditer(r"(?<!')'(?:[^'\n\\]|\\.)*\\\\'", text)
            if blank[m.start()] == "'"]
    run, start = 0, None
    for k, kind, depth, opener in rows + [(0, "code", 0, False)]:
        if kind == "comment" and depth > 0:
            if run == 0:
                start = (k, opener)
            run += 1
            continue
        if run:
            cap = 9 if start[1] else 4
            if run > cap:
                out.append(f"line {start[0]}: {run} comment lines in a row inside an object or array (at most {cap} here)")
        run = 0
    return out


def test_the_harness_bicep_avoids_what_the_pinned_checkov_cannot_parse():
    bad = {str(p.relative_to(ROOT)): _problems(p) for p in _harness_bicep()}
    assert {k: v for k, v in bad.items() if v} == {}


@pytest.mark.parametrize("text, found", [
    ("var a = string(map(xs, x => toLower(x)))\n", "map() lambda"),
    ("var a = filter(xs, x => !empty(x))\n", None),
    ("var a = 'map(x)'\n// map(x)\n", None),
    ("var a = replace(b, '\\\\', '')\n", "ends in a backslash"),
    ("var a = replace(b, '\\u{5C}', '')\n", None),
    ("var a = [\n  {\n" + "    // c\n" * 10 + "    k: 1\n  }\n]\n", "10 comment lines"),
    ("var a = [\n  {\n" + "    // c\n" * 9 + "    k: 1\n  }\n]\n", None),
    ("var a = [\n  {\n    k: 1\n  }\n" + "  // c\n" * 5 + "  {\n    k: 2\n  }\n]\n", "5 comment lines"),
    ("var a = [\n  {\n    k: 1\n  }\n" + "  // c\n" * 4 + "  {\n    k: 2\n  }\n]\n", None),
    ("// top\n" * 30 + "var a = 1\n", None),
    ("var a = [\n  {\n    q: '''\n" + "// kql\n" * 12 + "'''\n  }\n]\n", None),
])
def test_the_static_check_finds_each_known_gap(tmp_path, text, found):
    p = tmp_path / "a.bicep"
    p.write_text(text)
    got = _problems(p)
    if found is None:
        assert got == []
    else:
        assert len(got) == 1 and found in got[0]


# ------------------------------------------------------------------ 2. Docker: the gate's two scans


def _checkov_image() -> str:
    line = (HARNESS / "images" / "checkov" / "Dockerfile").read_text().splitlines()[0]
    m = re.fullmatch(r"FROM\s+(\S+@sha256:[0-9a-f]{64})\s*", line)
    assert m, line
    return m.group(1)


def _docker_ok() -> bool:
    """Docker runs and the pinned Checkov image is already here: no pull."""
    if not shutil.which("docker"):
        return False
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode != 0:
            return False
        return subprocess.run(["docker", "image", "inspect", _checkov_image()], capture_output=True,
                              timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _checkov(target: list[str], out: Path) -> Path:
    # As the pr-gate iac step: offline, read-only checkout, the custom checks, soft fail, JSON.
    p = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "-v", f"{ROOT}:/repo:ro",
                        "-v", f"{HARNESS}:/harness:ro", "-w", "/repo", _checkov_image(), *target, "--framework",
                        "bicep", "--external-checks-dir", CUSTOM, "--compact", "--soft-fail", "-o", "json"],
                       capture_output=True, text=True, timeout=900)
    assert p.returncode == 0, p.stderr[-400:]
    out.write_text(p.stdout)
    return out


@pytest.mark.skipif(not _docker_ok(), reason="no Docker (the pinned Checkov image)")
def test_the_gate_scans_of_the_harness_bicep_find_nothing(tmp_path):
    azure = _checkov(["-d", "harness/azure"], tmp_path / "harness-azure.json")
    snippet = _checkov(["-f", SNIPPET], tmp_path / "harness-snippet.json")
    runs = json.loads(azure.read_text())
    runs = runs if isinstance(runs, list) else [runs]
    assert [r.get("results", {}).get("parsing_errors") for r in runs if r.get("results", {}).get("parsing_errors")] == []
    sup = policy.load_suppressions(ROOT / ".harness" / "suppressions.yml", date.today())
    h = scanners.harness_iac([(azure, "harness/azure"), (snippet, "")], sup.active, None, date.today())
    assert (h.error, h.new, h.window) == ("", [], [])
    assert h.suppressed == ["CKV_AZURE_134 (EX-HARNESS-001)"]


# ------------------------------------------------------------------ 3. the one suppression


def test_the_foundry_suppression_is_narrow_and_dated():
    sup = policy.load_suppressions(ROOT / ".harness" / "suppressions.yml", date(2026, 12, 27))
    assert sup.errors == []
    s = next(x for x in sup.active if x.id == "EX-HARNESS-001")
    assert (s.check, s.finding) == ("PR-07", "CKV_AZURE_134:Microsoft.CognitiveServices/accounts.account")
    assert s.severity in ("medium", "high", "critical") and s.reason and s.compensating_control
    assert (s.expires - date(2026, 12, 27)).days <= 90
    # The template still says why it is public, and still has key auth off (the compensating control).
    foundry = (HARNESS / "azure" / "selfimprove" / "foundry.bicep").read_text()
    assert "disableLocalAuth: true" in foundry and "publicNetworkAccess: 'Enabled'" in foundry
