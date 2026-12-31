"""4.0.0 beta.5 review round 11 (SEC11-1, SEC11-2): each reviewer proof as a regression test.

SEC11-1: the YAML guard of HX-BOTPR (botpr.yaml_problem) fails closed on ANY YAML error, like
weaken._yaml: a self-referencing anchor no longer hides a key written twice from it. The runtime
loaders of agent-writable config files use the reader that refuses a repeated key, and a Python file
the guard cannot parse is unreadable, not a pass.
SEC11-2: a plain text tree file that starts like a binary (MZ, %PDF, PK, BZh, CWS, FWS, {\\rtf, %!PS, a
control byte, ustar at byte 257 ...) gets a copy for the encoded scan: Gitleaks dir mode skips the file
itself. A secret both scans find counts once.
Every repo, path and value here is made up for the test, except the harness's own config files."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import botpr, checktable, estate, prcomment, scanners, scanprep, weaken

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
ANCHOR = "_n: &x {self: *x}\n"            # the reviewer's line: a mapping that holds an alias to itself
AW = "harness/github/advisory-watch"
sys.path.insert(0, str(Path(__file__).resolve().parent))


def _write(root: Path, files: dict) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def core(tmp_path, base: dict, head: dict, category: str, harness_repo=True, go_ahead=True):
    b, h = tmp_path / "base", tmp_path / "head"
    b.mkdir(parents=True, exist_ok=True)
    h.mkdir(parents=True, exist_ok=True)
    _write(b, base)
    _write(h, head)
    return botpr._core(sorted(set(base) | set(head)), b, h, category, harness_repo, go_ahead, (), [])  # noqa: SLF001


def texts(fails) -> str:
    return "\n".join(f"{r}: {d}" for r, d in fails)


# ================================================================ SEC11-1: yaml_problem fails closed


def test_y1_a_recursive_anchor_no_longer_hides_a_repeated_key():
    base = "a:\n  k: strict\n"
    plain = "a:\n  k: strict\n  k: loose\n"
    assert "written twice" in texts(botpr.yaml_problem("harness/config/x.yml", base, plain, True))
    out = botpr.yaml_problem("harness/config/x.yml", base, ANCHOR + plain, True)
    assert out and out[0][0] == "check_weakened" and "not valid YAML" in out[0][1], out
    # yaml.safe_load reads it and keeps the last copy: that is what the guard must not wave through.
    assert yaml.safe_load(ANCHOR + plain)["a"]["k"] == "loose"


@pytest.mark.parametrize("text", [ANCHOR + "a: 1\n", "a: !!python/name:os.system\n", "a: [1\n", "a: *nowhere\n",
                                  "a: 1\n---\nb: &y {c: *y}\n"])
def test_any_yaml_error_in_an_agent_change_is_a_problem(text):
    out = botpr.yaml_problem("harness/config/fix-hints.yml", "a: 1\n", text, False)
    assert out and out[0][0] == "check_weakened", (text, out)


def test_an_add_only_change_on_a_base_the_strict_reader_cannot_read_is_refused():
    out = botpr.yaml_problem("harness/config/fix-hints.yml", "a: 1\na: 2\n", "a: 1\na: 2\nb: 3\n", True)
    assert "written twice" in texts(out)                          # head first
    out = botpr.yaml_problem("harness/config/fix-hints.yml", ANCHOR + "a: 1\n", "a: 1\nb: 3\n", True)
    assert out and out[0][0] == "outside_category" and "base file is not valid YAML" in out[0][1], out


def test_a_test_fixture_and_an_unchanged_file_are_still_left_alone():
    assert botpr.yaml_problem("harness/tests/data/x.yml", None, ANCHOR, False) == []
    assert botpr.yaml_problem("harness/config/x.yml", ANCHOR, ANCHOR, True) == []
    assert botpr.yaml_problem("harness/config/x.yml", "a: 1\n", "a: 1\nb: 2\n", True) == []


def _kev_off(base: str) -> str:
    assert "  cisa_kev:\n    enabled: true\n" in base
    return base.replace("  cisa_kev:\n    enabled: true\n", "  cisa_kev:\n    enabled: true\n    enabled: false\n", 1)


def _not_internet_facing(base: str) -> str:
    assert "    internet_facing: true\n" in base
    return base.replace("    internet_facing: true\n", "    internet_facing: true\n    internet_facing: false\n", 1)


@pytest.mark.parametrize("rel,change", [(f"{AW}/config.yml", _kev_off), (f"{AW}/stack-manifest.yml", _not_internet_facing)])
def test_y2_y4_new_gate_cannot_weaken_the_advisory_watch_behind_an_anchor(tmp_path, rel, change):
    base = (ROOT / rel).read_text(encoding="utf-8")
    out = core(tmp_path / "a", {rel: base}, {rel: ANCHOR + change(base)}, "new-gate")
    assert re.search(rf"check_weakened: {re.escape(rel)}: not valid YAML", texts(out)), texts(out)
    # Control (the reviewer's): the same repeated key with no anchor is refused as before.
    out = core(tmp_path / "b", {rel: base}, {rel: change(base)}, "new-gate")
    assert "written twice" in texts(out), texts(out)


def test_y3_an_in_place_change_behind_an_anchor_is_still_refused(tmp_path):
    rel = f"{AW}/config.yml"
    base = (ROOT / rel).read_text(encoding="utf-8")
    assert "lookback_days: 45" in base
    out = core(tmp_path, {rel: base}, {rel: ANCHOR + base.replace("lookback_days: 45", "lookback_days: 1", 1)}, "new-gate")
    assert "new-gate may only add" in texts(out) and "not valid YAML" in texts(out), texts(out)


@pytest.mark.parametrize("rel", ["harness/config/fix-hints.yml", "harness/config/tool-capabilities.yml",
                                 "harness/config/checks.yml", "harness/config/licences.yml",
                                 "harness/templates/settings/stack-manifest.yml"])
def test_y1_every_agent_writable_harness_yaml_refuses_the_anchor_line(tmp_path, rel):
    base = (ROOT / rel).read_text(encoding="utf-8")
    out = core(tmp_path, {rel: base}, {rel: ANCHOR + base}, "new-gate")
    assert re.search(r"not valid YAML|unreadable", texts(out)), texts(out)


def test_the_code_scanning_workflow_exception_reads_with_the_strict_reader():
    wf = ("name: s\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
          "      - uses: actions/checkout@" + "a" * 40 + "\n")
    why = botpr._code_scanning_problems(wf, ANCHOR + wf, ".github/workflows/scan.yml")  # noqa: SLF001
    assert why == ["the workflow is not valid YAML"], why
    why = botpr._code_scanning_problems(wf, wf.replace("name: s\n", "name: s\nname: t\n"), ".github/workflows/scan.yml")  # noqa: SLF001
    assert why == ["the workflow is not valid YAML"], why


# ================================================================ SEC11-1: runtime loaders


def test_the_strict_loader_refuses_repeats_and_recursion_and_keeps_merges():
    for bad in ("a: 1\na: 2\n", ANCHOR, "m:\n  <<: {a: 1}\n  <<: {b: 2}\n"):
        with pytest.raises(yaml.YAMLError):
            weaken.strict_load(bad)
    assert weaken.strict_load("b: &b {x: 1}\nm:\n  <<: *b\n  x: 2\n")["m"]["x"] == 2


def test_fix_hints_and_checks_loaders_refuse_a_repeated_key(tmp_path):
    p = tmp_path / "fix-hints.yml"
    p.write_text("reasons: {}\nreasons: {ok: fine}\n")
    with pytest.raises(yaml.YAMLError, match="written twice"):
        prcomment.Hints.load(p)
    c = tmp_path / "checks.yml"
    c.write_text("workflows: {}\nworkflows: {}\n")
    with pytest.raises(yaml.YAMLError, match="written twice"):
        checktable.load(c)


def test_the_rule_window_loader_refuses_a_repeated_key(tmp_path):
    """4.0.0-beta.7: the graduated rule windows (harness/config/rules.d, which replaced agent-added.yml's rules)."""
    from harnesslib import policy
    (tmp_path / "rules.d").mkdir()
    (tmp_path / "rules.d" / "B-X.yml").write_text("id: B-X\ncheck: PR-02-HX\ncheck: PR-05\n")
    with pytest.raises(policy.PolicyError, match="written twice"):
        policy.load_rule_windows(tmp_path)


def test_the_estate_manifest_reader_refuses_a_repeated_key():
    text = "components:\n  - id: a\n    scope: estate\n    scope: repo\n"
    with pytest.raises(ValueError, match="not YAML"):
        estate._manifest_components(text)     # noqa: SLF001


# ================================================================ SEC11-1 audit: a Python file that does not parse


def test_a_changed_python_file_the_guard_cannot_parse_is_unreadable(tmp_path):
    b, h = tmp_path / "b", tmp_path / "h"
    rel = "harness/lib/harnesslib/newthing.py"
    _write(b, {rel: "def parse(x):\n    return x\n"})
    _write(h, {rel: "def parse(x):\n    return x\ndef parse(x) return True\n"})
    found = weaken.detect(b, h, [rel])
    assert any(w.rule == "unreadable" and "does not parse" in w.detail for w in found), found
    _write(h, {rel: "def parse(x):\n    return x\n\ndef other():\n    return 1\n"})
    assert not [w for w in weaken.detect(b, h, [rel]) if w.rule == "unreadable"]


# ================================================================ SEC11-2: files dir mode sniffs as binary

TOKEN = "ghp_" + "Zq8Lr2Xv9TnB4wKp7YhD3sFj6Gm1Hc5Ae0Uy"     # a token shape, built at run time (no secret)

# The reviewer's s1.sh files plus the other plain-text starts the pinned Gitleaks skips in dir mode.
SNIFFED = {
    "deploy/mz.env": b"MZ_NOTE=1\n", "src/Mz.cs": b"MZ.Configure();\n", "deploy/pdf.yml": b"%PDF-1.4\n---\n",
    "deploy/ps.ini": b"%!PS\n", "deploy/cws.env": b"CWS_REGION=eu\n", "deploy/fws.env": b"FWS_REGION=eu\n",
    "deploy/bz.env": b"BZh=1\n", "deploy/pk.env": b"PK\x03\x04 x\n", "deploy/rtf.txt": b"{\\rtf1 }\n",
    "deploy/sqli.env": b"SQLite=1\n", "deploy/crx.env": b"Cr24=1\n", "deploy/cab.env": b"MSCF=1\n",
    "deploy/ar.env": b"!<arch>\n", "deploy/lz.env": b"LZIP=1\n", "deploy/elf.env": b"\x7fELF=1\n",
    "deploy/gz.env": b"\x1f\x8b\x08=1\n", "deploy/macho.env": b"\xca\xfe\xba\xbe=1\n",
    "deploy/ustar.env": b"X=1\n" + b"#" * 253 + b"ustar\n", "deploy/dicm.env": b"X=1\n" + b"#" * 124 + b"DICM\n",
}
PLAIN = {"deploy/control.env": b"", "deploy/sh.sh": b"#!/bin/sh\n", "src/Bom.cs": b"\xef\xbb\xbfusing System;\n",
         "src/Cafe.cs": "// caf\u00e9\n".encode(), "deploy/app.yml": b"name: app\n"}


def _body(start: bytes) -> bytes:
    return start + b"GITHUB_TOKEN=" + TOKEN.encode() + b"\n"


@pytest.mark.parametrize("rel,start", sorted(SNIFFED.items()))
def test_sniffed_binary_knows_the_signatures_dir_mode_skips(rel, start):
    assert scanprep.classify(_body(start), rel) == ("text", None)
    assert scanprep.sniffed_binary(_body(start)), rel


@pytest.mark.parametrize("rel,start", sorted(PLAIN.items()))
def test_ordinary_text_needs_no_copy(rel, start):
    assert not scanprep.sniffed_binary(_body(start)), rel


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def _repo(tmp_path: Path) -> tuple[Path, str]:
    """s1.sh: the files sit in the base commit, so only the dir scan (the tree as it is now) can find them."""
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    for rel, start in {**SNIFFED, **PLAIN}.items():
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_bytes(_body(start))
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base files")
    base = git(r, "rev-parse", "HEAD").strip()
    git(r, "checkout", "-q", "-b", "pr")
    (r / "README.md").write_text("more\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "pr")
    return r, base


def test_s1_prepare_copies_every_sniffed_tree_file_once_and_no_plain_one(tmp_path):
    r, base = _repo(tmp_path)
    enc = tmp_path / "encoded"
    m = scanprep.prepare(r, f"{base}..HEAD", enc)
    sniffed = {v["path"]: (k, v) for k, v in m["encoded"].items() if v["encoding"] == "sniffed"}
    assert set(sniffed) == set(SNIFFED), sorted(set(sniffed) ^ set(SNIFFED))
    for path, (key, info) in sniffed.items():
        assert key == f"tree/{path}" and info["commit"] == "" and info["line_offset"] == 1
        copy = (enc / key).read_bytes()
        assert copy == scanprep.COPY_PREFIX + (r / path).read_bytes()
    assert not m["transcoded"] and not m["blocking_unreadable"]
    # Without an encoded folder (nothing to scan copies with) nothing is written.
    assert not [v for v in scanprep.prepare(r, f"{base}..HEAD", None)["encoded"].values() if v["encoding"] == "sniffed"]


def test_s1_cli_says_why_the_copy_is_scanned(tmp_path):
    r, base = _repo(tmp_path)
    out = tmp_path / "prep.json"
    p = subprocess.run([sys.executable, "-m", "harnesslib", "scan-prep", "--dir", str(r), "--range", f"{base}..HEAD",
                        "--encoded-out", str(tmp_path / "enc"), "--manifest", str(out)],
                       capture_output=True, text=True, env={"PYTHONPATH": str(HARNESS / "lib"), "PATH": "/usr/bin:/bin"})
    assert p.returncode == 0, p.stderr
    assert "deploy/mz.env in the tree starts like a binary file" in p.stdout


def _manifest(tmp_path: Path, encoded: dict) -> Path:
    p = tmp_path / "prep.json"
    p.write_text(json.dumps({"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [],
                             "blocking_unreadable": [], "range": None, "encoded": encoded, "copies": ""}))
    return p


def test_a_secret_found_by_dir_mode_and_in_its_sniffed_copy_counts_once(tmp_path):
    enc = {"tree/deploy/mz.env": {"path": "deploy/mz.env", "commit": "", "encoding": "sniffed", "line_offset": 1}}
    f = {"RuleID": "github-pat", "Match": "GITHUB_TOKEN=REDACTED", "Secret": "REDACTED"}
    reps = {}
    for name, data in (("git", []), ("dir", [{**f, "File": "/repo/deploy/mz.env", "StartLine": 2}]),
                       ("encoded", [{**f, "File": "/encoded/tree/deploy/mz.env", "StartLine": 3}])):
        reps[name] = tmp_path / f"{name}.json"
        reps[name].write_text(json.dumps(data))
    o = scanners.parse_gitleaks(reps, _manifest(tmp_path, enc), require_prep=True)
    assert (o.status, o.new_findings) == ("FAIL", 1) and o.findings[0]["file"] == "deploy/mz.env"
    assert o.findings[0]["line"] == 2
    # Only the copy found it (dir mode skipped the file): still one finding, at the file's own line.
    reps["dir"].write_text("[]")
    o = scanners.parse_gitleaks(reps, _manifest(tmp_path, enc), require_prep=True)
    assert (o.status, o.new_findings) == ("FAIL", 1) and o.findings[0]["line"] == 2
    assert "sniffed" not in (o.detail or "")


def test_the_readme_says_git_mode_covers_introduction_and_dir_mode_the_tree():
    t = " ".join((HARNESS / "README.md").read_text(encoding="utf-8").split())
    assert "starts like a binary" in t and "MZ_BUILD=1" in t
    assert "Git mode reads the patch of every commit in the range whatever the file's first bytes" in t


# ---------------------------------------------------------------- the proofs through the pinned Gitleaks


def _gitleaks_image() -> str:
    return (HARNESS / "images" / "gitleaks" / "Dockerfile").read_text().split("FROM", 1)[1].split()[0]


def _docker_ok() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _docker_ok(), reason="no Docker (the pinned Gitleaks image)")
def test_s1_s2_proof_every_planted_secret_is_found_through_the_gate(tmp_path):
    from test_400_fxr10_s import gate_pr04
    r, base = _repo(tmp_path)
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    # The reviewer saw dir mode find only the files that do not start like a binary.
    assert counts["encoded"] >= len(SNIFFED), counts
    assert (o.status, o.reason) == ("FAIL", "secrets_found")
    assert {f["file"] for f in o.findings} == set(SNIFFED) | set(PLAIN), sorted(f["file"] for f in o.findings)
    assert o.new_findings == len(SNIFFED) + len(PLAIN)                # each counted once
    # s2.sh: the same files added in the pull request's own commits are found by git mode as well.
    r2 = tmp_path / "r2"
    shutil.copytree(r, r2)
    git(r2, "checkout", "-q", "-b", "pr2", base + "~0")
    git(r2, "rm", "-q", "-r", "deploy", "src")
    git(r2, "commit", "-qm", "rm")
    base2 = git(r2, "rev-parse", "HEAD").strip()
    git(r2, "checkout", "-q", base, "--", "deploy", "src")
    git(r2, "commit", "-qm", "add again")
    counts2, o2 = gate_pr04(r2, f"{base2}..HEAD", tmp_path / "t2")
    assert counts2["git"] >= len(SNIFFED) + len(PLAIN), counts2
    assert o2.new_findings == len(SNIFFED) + len(PLAIN)
