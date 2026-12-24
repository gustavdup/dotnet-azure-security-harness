"""4.0.0-beta.5, review 10 group S: no file the gate's content scanners should read is skipped for its
encoding (FR10-1), and no committed .gitattributes at any depth hides content from them or shrinks
the coverage inventory (FR10-2, FR10-6).

The reviewer's proofs (rv10 t1/b2.sh, t1/run.sh cases A and B, the Semgrep UTF-16 run) are the
regression tests here: the Gitleaks ones run the gate's exact steps through the pinned image when
Docker is there; the Semgrep one is the T2 plant utf16-sqli (validate/plants/gate.py)."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import agentpaths, scanners, scanprep
from harnesslib import fullscan

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
WF = ROOT / ".github" / "workflows"
sys.path.insert(0, str(Path(__file__).resolve().parent))

# A GitHub token shape Gitleaks' rules catch, built at run time (this file holds no secret).
TOKEN = "ghp_" + "Zq8Lr2Xv9TnB4wKp7YhD3sFj6Gm1Hc5Ae0Uy"


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def new_repo(tmp_path: Path, name: str = "r") -> tuple[Path, str]:
    r = tmp_path / name
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "README.md").write_text("hi\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    base = git(r, "rev-parse", "HEAD").strip()
    git(r, "checkout", "-q", "-b", "pr")
    return r, base


def commit(r: Path, msg: str = "c") -> str:
    git(r, "add", "-A")
    git(r, "commit", "-qm", msg)
    return git(r, "rev-parse", "HEAD").strip()


def secret_cs() -> str:
    return f'class S {{ const string T = "{TOKEN}"; }}\n'


# ---------------------------------------------------------------- FR10-1: which bytes are text


@pytest.mark.parametrize("enc,bom", [("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff"),
                                     ("utf-32-le", b"\xff\xfe\x00\x00"), ("utf-32-be", b"\x00\x00\xfe\xff")])
def test_bom_marked_utf16_and_utf32_are_read_as_text_whatever_the_name(enc, bom):
    data = bom + secret_cs().encode(enc)
    for name in ("src/S.cs", "data/blob.bin", "noext"):
        kind, utf8 = scanprep.classify(data, name)
        assert kind == enc and utf8.decode() == secret_cs(), (name, kind)


@pytest.mark.parametrize("enc", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_bom_less_utf16_in_a_source_file_is_read_as_text(enc):
    # rv10 t1/b2.sh: iconv -t UTF-16LE writes no byte order mark.
    kind, utf8 = scanprep.classify(secret_cs().encode(enc), "src/S.cs")
    assert kind == enc and TOKEN in utf8.decode()


def test_plain_text_utf8_bom_and_code_pages_are_left_as_they_are():
    for data in (secret_cs().encode(), b"\xef\xbb\xbf" + secret_cs().encode(), "// caf\xe9\n".encode("cp1252"), b""):
        assert scanprep.classify(data, "src/S.cs") == ("text", None)


def test_utf8_with_nul_bytes_is_scanned_without_them():
    kind, utf8 = scanprep.classify(secret_cs().encode() + b"\0\n", "src/S.cs")
    assert kind == "utf-8-nul" and b"\0" not in utf8 and TOKEN.encode() in utf8


def test_binary_is_binary_and_undecodable_source_is_unreadable():
    junk = bytes(range(256)) * 20
    assert scanprep.classify(junk, "img/logo.png") == ("binary", None)
    assert scanprep.classify(junk, "lib/Thing.dll") == ("binary", None)
    assert scanprep.classify(junk, "src/Thing.cs") == ("unreadable", None)
    assert scanprep.classify(junk, "appsettings.json") == ("unreadable", None)


@pytest.mark.parametrize("name", ["certs/test.cer", "certs/test.crt", "keys/test.key", "keys/id.pub", "certs/test.pem"])
def test_der_certificates_and_keys_are_binary_never_unscannable(name):
    der = bytes([0x30, 0x82, 0x03, 0x0A, 0x30, 0x82, 0x01, 0xF2, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x00]) + bytes(range(256)) * 3
    assert scanprep.classify(der, name) == ("binary", None)


def test_a_binary_with_a_source_name_is_not_read_as_utf16_by_chance():
    # A key blob is mostly not NUL: never rewritten (PR-04-KEYS reads .snk bytes after scan-prep).
    blob = bytes([7, 2, 0, 0, 0, 36, 0, 0]) + b"RSA2" + bytes((i * 37) % 251 + 1 for i in range(600))
    assert scanprep.classify(blob, "keys/app.snk")[0] == "binary"


# ---------------------------------------------------------------- FR10-1 / FR10-2: scan-prep on a checkout


def test_prepare_neutralises_attributes_rewrites_the_tree_and_copies_range_blobs(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src/app").mkdir(parents=True)
    # rv10 t1/run.sh case B: a nested attributes file writes a UTF-8 blob as UTF-16 at checkout.
    (r / "src/app/.gitattributes").write_text("*.cs -diff working-tree-encoding=UTF-16\n")
    commit(r, "attrs")
    (r / "src/app/Settings.cs").write_bytes(secret_cs().encode("utf-16"))
    c_b = commit(r, "wte")
    (r / "src/app/Settings.cs").unlink()
    git(r, "checkout", "-q", "--", "src/app/Settings.cs")
    assert b"\0" in (r / "src/app/Settings.cs").read_bytes()          # as actions/checkout writes it
    # rv10 t1/b2.sh: a UTF-16 file committed as such (no attributes).
    (r / "lib").mkdir()
    (r / "lib/S.cs").write_bytes(secret_cs().encode("utf-16-le"))
    c_u = commit(r, "utf16")
    # A UTF-16 blob added and removed in the range: only history holds it.
    (r / "lib/Gone.cs").write_bytes(b"\xff\xfe" + secret_cs().encode("utf-16-le"))
    c_g = commit(r, "gone")
    (r / "lib/Gone.cs").unlink()
    commit(r, "rm")
    enc = tmp_path / "encoded"
    m = scanprep.prepare(r, f"{base}..HEAD", enc)
    attrs = Path(git(r, "rev-parse", "--absolute-git-dir").strip()) / "info" / "attributes"
    assert attrs.read_text() == scanprep.NEUTRAL_ATTRIBUTES and "!diff" in attrs.read_text()
    assert (r / "src/app/Settings.cs").read_text() == secret_cs()       # the blob's own UTF-8
    assert (r / "lib/S.cs").read_text() == secret_cs()                  # transcoded in place
    assert {t["path"] for t in m["transcoded"]} == {"lib/S.cs"}
    copies = {v["path"]: v for v in m["encoded"].values()}
    assert set(copies) == {"lib/S.cs", "lib/Gone.cs"}
    assert copies["lib/S.cs"]["commit"] == c_u and copies["lib/Gone.cs"]["commit"] == c_g
    for rel, v in m["encoded"].items():
        assert (enc / rel).read_bytes() == scanprep.COPY_PREFIX + secret_cs().encode() and rel.endswith("/" + v["path"])
    assert c_b and m["blocking_unreadable"] == []


def test_nested_minus_diff_is_unset_for_git_log(tmp_path):
    # rv10 t1/run.sh case A: git log -p prints no patch for a path a nested .gitattributes marks -diff.
    r, base = new_repo(tmp_path)
    (r / "src/app").mkdir(parents=True)
    (r / "src/app/.gitattributes").write_text("*.cs -diff\n")
    (r / "src/app/Settings.cs").write_text(secret_cs())
    commit(r, "add")
    (r / "src/app/Settings.cs").write_text("class S { }\n")
    commit(r, "remove")
    assert TOKEN not in git(r, "log", "-p", f"{base}..HEAD")
    scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert TOKEN in git(r, "log", "-p", f"{base}..HEAD")
    # binary (the macro) at any depth too
    (r / "src/app/.gitattributes").write_text("*.cs binary\n")
    commit(r, "macro")
    assert TOKEN in git(r, "log", "-p", f"{base}..HEAD")


def test_unreadable_blocks_in_the_range_only_on_a_pull_request_and_everywhere_on_a_full_scan(tmp_path):
    r, base = new_repo(tmp_path)
    junk = bytes(range(256)) * 4
    (r / "Old.cs").write_bytes(junk)
    git(r, "add", "-A"); git(r, "commit", "-qm", "old on the branch before the range")
    mid = git(r, "rev-parse", "HEAD").strip()
    (r / "New.json").write_bytes(junk)
    commit(r, "new")
    m = scanprep.prepare(r, f"{mid}..HEAD", tmp_path / "e1")
    assert m["unreadable"] == ["New.json", "Old.cs"] and m["blocking_unreadable"] == ["New.json"]
    m = scanprep.prepare(r, "--all", tmp_path / "e2", scope_all=True)
    assert m["blocking_unreadable"] == ["New.json", "Old.cs"]
    m = scanprep.prepare(r)                      # no range (the Semgrep job on a push): everywhere
    assert m["blocking_unreadable"] == ["New.json", "Old.cs"]


def test_local_mode_changes_nothing_in_the_repo(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "S.cs").write_bytes(secret_cs().encode("utf-16"))
    commit(r, "u")
    before = (r / "S.cs").read_bytes()
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc", copies_out=tmp_path / "copies",
                         attributes_out=tmp_path / "attrs")
    assert (r / "S.cs").read_bytes() == before
    assert not (Path(git(r, "rev-parse", "--absolute-git-dir").strip()) / "info" / "attributes").exists()
    assert (tmp_path / "copies/S.cs").read_text() == secret_cs() and m["copies"]
    assert (tmp_path / "attrs").read_text() == scanprep.NEUTRAL_ATTRIBUTES


def test_cli_writes_the_manifest(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "S.cs").write_bytes(secret_cs().encode("utf-16"))
    commit(r, "u")
    out = tmp_path / "prep.json"
    p = subprocess.run([sys.executable, "-m", "harnesslib", "scan-prep", "--dir", str(r), "--range", f"{base}..HEAD",
                        "--encoded-out", str(tmp_path / "enc"), "--manifest", str(out)],
                       capture_output=True, text=True, env={"PYTHONPATH": str(HARNESS / "lib"), "PATH": "/usr/bin:/bin"})
    assert p.returncode == 0, p.stderr
    assert scanprep.load_manifest(out)["transcoded"][0]["path"] == "S.cs" and "scanned as UTF-8" in p.stdout


# ---------------------------------------------------------------- FR10-1: the result is never PASS unread


def _report(tmp_path: Path, name: str, findings: list) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(findings))
    return p


def _manifest(tmp_path: Path, **kw) -> Path:
    m = {"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [], "blocking_unreadable": [],
         "range": None, "encoded": {}, "copies": ""}
    m.update(kw)
    p = tmp_path / "prep.json"
    p.write_text(json.dumps(m))
    return p


def test_parse_gitleaks_without_the_manifest_is_error(tmp_path):
    reps = {"git": _report(tmp_path, "g.json", []), "dir": _report(tmp_path, "d.json", [])}
    o = scanners.parse_gitleaks(reps, None, require_prep=True)
    assert (o.status, o.reason) == ("ERROR", "scan_prep_missing")
    (tmp_path / "bad.json").write_text('{"version": 1}')
    assert scanners.parse_gitleaks(reps, tmp_path / "bad.json").reason == "scan_prep_missing"
    assert scanners.parse_gitleaks(reps, _manifest(tmp_path)).status == "PASS"


def test_parse_gitleaks_names_a_file_no_scanner_can_read(tmp_path):
    reps = {"git": _report(tmp_path, "g.json", []), "dir": _report(tmp_path, "d.json", [])}
    o = scanners.parse_gitleaks(reps, _manifest(tmp_path, blocking_unreadable=["src/X.cs"]))
    assert (o.status, o.reason) == ("ERROR", "file_not_scannable") and "src/X.cs" in o.detail
    assert o.findings[0]["file"] == "src/X.cs"


def test_encoded_findings_map_to_the_repo_path_and_commit_and_count_once(tmp_path):
    enc = {"0123456789abcdef/src/S.cs": {"path": "src/S.cs", "commit": "c" * 40, "encoding": "utf-16-le"}}
    f = {"RuleID": "github-pat", "Match": "REDACTED", "Secret": "REDACTED", "StartLine": 1}
    reps = {"git": _report(tmp_path, "g.json", []),
            "dir": _report(tmp_path, "d.json", [{**f, "File": "/repo/src/S.cs"}]),
            "encoded": _report(tmp_path, "e.json", [{**f, "File": "/encoded/0123456789abcdef/src/S.cs"}])}
    o = scanners.parse_gitleaks(reps, _manifest(tmp_path, encoded=enc))
    assert (o.status, o.reason, o.new_findings) == ("FAIL", "secrets_found", 1)
    assert o.findings[0]["file"] == "src/S.cs"
    only_history = {"git": reps["git"], "dir": _report(tmp_path, "d2.json", []), "encoded": reps["encoded"]}
    o = scanners.parse_gitleaks(only_history, _manifest(tmp_path, encoded=enc))
    assert o.status == "FAIL" and "commit cccccccccccc" in o.findings[0]["message"]


def test_parse_semgrep_without_the_manifest_is_error_for_every_check(tmp_path):
    rep = tmp_path / "s.json"
    rep.write_text(json.dumps({"results": [], "errors": [], "paths": {"scanned": ["a.cs"]}}))
    outs = scanners.parse_semgrep(rep, True, set(), set(), prep=None, require_prep=True)
    assert {c: (o.status, o.reason) for c, o in outs.items()} == {c: ("ERROR", "scan_prep_missing") for c in scanners.SEMGREP_CHECKS}
    outs = scanners.parse_semgrep(rep, True, set(), set(), prep=_manifest(tmp_path, blocking_unreadable=["x.cs"]))
    assert {o.reason for o in outs.values()} == {"file_not_scannable"}
    outs = scanners.parse_semgrep(rep, True, set(), set(), prep=_manifest(tmp_path))
    assert {o.status for o in outs.values()} == {"PASS"}


def test_the_cli_parsers_require_the_manifest(tmp_path, monkeypatch):
    import harnesslib.__main__ as M
    res = tmp_path / "res"
    monkeypatch.setattr(M, "RESULTS", res, raising=False)
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(res))
    g = _report(tmp_path, "g.json", [])
    p = subprocess.run([sys.executable, "-m", "harnesslib", "parse-gitleaks", "--report", f"git={g}"], capture_output=True,
                       text=True, env={"PYTHONPATH": str(HARNESS / "lib"), "PATH": "/usr/bin:/bin", "HARNESS_RESULTS_DIR": str(res),
                                       "HARNESS_HOME": str(HARNESS), "HARNESS_REPO_ROOT": str(tmp_path)})
    text = (res / "PR-04.result").read_text()
    assert "STATUS=ERROR" in text and "REASON=scan_prep_missing" in text, p.stdout + p.stderr


def test_full_scan_secrets_reads_the_encoded_report_and_needs_the_manifest(tmp_path):
    r, _ = new_repo(tmp_path)
    hist = _report(tmp_path, "h.json", [])
    f = {"RuleID": "github-pat", "Secret": TOKEN, "Match": TOKEN, "StartLine": 1, "Fingerprint": "x",
         "File": "/encoded/0123456789abcdef/src/S.cs"}
    encr = _report(tmp_path, "e.json", [f])
    enc = {"0123456789abcdef/src/S.cs": {"path": "src/S.cs", "commit": "c" * 40, "encoding": "utf-16-le"}}
    out = tmp_path / "secrets.json"

    def run(*extra):
        ns = fullscan.argparse.Namespace(history=str(hist), head=None, repo=str(r), baseline=None, out=str(out),
                                         prep=None, encoded=None)
        for k, v in extra:
            setattr(ns, k, v)
        rc = fullscan.cmd_secrets(ns)
        return rc, json.loads(out.read_text())

    rc, data = run()
    assert rc == 3 and "manifest" in data["error"]
    rc, data = run(("prep", str(_manifest(tmp_path, encoded=enc, blocking_unreadable=["B.cs"]))), ("encoded", str(encr)))
    assert rc == 0 and data["groups"][0]["file"] == "src/S.cs" and data["not_scannable"] == ["B.cs"]
    assert "no scanner can read" in fullscan.headline(data, [], [])


# ---------------------------------------------------------------- the workflows run it, in the right order


def _step(text: str, start: str, end: str) -> str:
    i = text.index(start)
    return text[i:text.index(end, i)]


def test_pr_gate_secrets_job_prepares_then_strips_then_scans_three_ways():
    t = (WF / "pr-gate.yml").read_text()
    s = _step(t, "- name: Gitleaks, new commits (git mode) and the tree (dir mode)", "- name: Key container files")
    prep, strip = s.index("harnesslib scan-prep"), s.index("find . -name .gitleaksignore")
    assert prep < strip < s.index("git /repo") < s.index("dir /repo") < s.index("dir /encoded")
    assert '--range "$LOG_OPTS"' in s and "--encoded-out" in s
    assert re.search(r"parse-gitleaks --prep \S+ --report \S+git\.json\S* \\\s+--report \S+dir\.json\S* --report \S+encoded\.json", s)


def test_pr_gate_semgrep_job_prepares_before_the_ignore_file():
    t = (WF / "pr-gate.yml").read_text()
    s = _step(t, "  semgrep:\n", "- name: Results digest")
    assert s.index("harnesslib scan-prep") < s.index("semgrep-ignorefile") < s.index("semgrep scan")
    assert 'range=(--range "$PR_BASE..HEAD")' in s and re.search(r"parse-semgrep --report \S+ --prep ", s)


def test_full_scan_jobs_prepare_and_read_the_manifest():
    t = (WF / "full-scan.yml").read_text()
    s = _step(t, "- name: Gitleaks over every commit", "- name: Delete the unredacted reports")
    assert s.index("scan-prep") < s.index("find . -name .gitleaksignore") < s.index("git /repo") < s.index("dir /encoded")
    assert "--all-refs --scope-all" in s and "--prep" in s and '--encoded "$raw/encoded.json"' in s
    s = _step(t, "  semgrep:\n", "  dotnet:\n")
    assert s.index("scan-prep") < s.index("semgrep-ignorefile") and re.search(r"parse-semgrep --report \S+ --prep ", s)


def test_self_improve_secret_alert_scan_neutralises_attributes_as_the_gate():
    t = (WF / "self-improve.yml").read_text()
    s = _step(t, "name: Gitleaks over the alerts' commits", "name: Match the alerts")
    assert s.index("scan-prep") < s.index("git /repo")


def test_run_local_prepares_copies_and_passes_the_manifest():
    t = (HARNESS / "validate" / "run-local.sh").read_text()
    assert "scan-prep" in t and "--copies-out" in t and "/.git/info/attributes" in t
    assert 'parse-gitleaks --prep "$TOOLS/prep.json"' in t and 'parse-semgrep --report "$TOOLS/semgrep.json" --prep "$TOOLS/prep.json"' in t
    assert subprocess.run(["bash", "-n", str(HARNESS / "validate" / "run-local.sh")]).returncode == 0


def test_readme_no_longer_says_the_dir_scan_covers_the_tree_unqualified():
    t = (HARNESS / "README.md").read_text()
    assert "UTF-16" in t and "scan-prep" in t


# ---------------------------------------------------------------- FR10-2, FR10-6: nested attributes


@pytest.mark.parametrize("path", [".gitattributes", "src/app/.gitattributes", "fixture-app/test/.gitattributes",
                                  "tests/.gitattributes", ".git/info/attributes", "sub/.git/config"])
def test_every_gitattributes_and_git_folder_is_agent_locked(path):
    assert agentpaths.is_locked(path), path
    for cat in ("new-gate", "missing-test", "harness-fix", "dependency-fix", ""):
        assert not agentpaths.allowed(cat, path, harness_repo=True, plan_paths=("**",)), (cat, path)


def test_the_agent_hook_copy_and_claude_deny_rules_lock_nested_attributes():
    import importlib.util
    spec = importlib.util.spec_from_file_location("hg", HARNESS / "selfimprove/hooks/harness-guard.py")
    hg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hg)
    assert hg.locked("src/app/.gitattributes") and hg.locked(".git/info/attributes")
    deny = json.loads((HARNESS / "selfimprove/hooks/claude-settings.json").read_text())["permissions"]["deny"]
    assert "Write(**/.gitattributes)" in deny and "Write(**/.git/**)" in deny


def test_repo_baseline_probes_a_nested_gitattributes():
    sys.path.insert(0, str(HARNESS / "github" / "repo-baseline"))
    from repobaseline import selfimprove as rb
    assert "src/App/.gitattributes" in rb.AGENT_LOCKED_PROBES


def test_fr10_6_a_nested_linguist_marker_does_not_shrink_the_coverage_inventory(tmp_path):
    import test_400_d1_coverage as D
    hx = tmp_path / "hx" / "harness"
    (hx / "config").mkdir(parents=True)
    shutil.copy(D.CAPS, hx / "config" / D.cov.CAPABILITIES_FILE)
    D._w(hx, "rules/extra.yml", "rules:\n  - id: r1\n    languages: [csharp]\n    pattern: x\n")
    D._w(tmp_path / "hx", ".github/workflows/sec-gate.yml", D.GATE_WF)
    D._w(tmp_path / "hx", ".github/workflows/code-scan.yml", D.SCAN_WF)
    repo = D.product(tmp_path)
    D.lang_files(repo, ".rb", 3, folder="tools")
    want = D.ids(D.gaps(repo, hx))
    assert want == ["coverage:language:ruby:code-scanning"]
    D._w(repo, "tools/.gitattributes", "** linguist-generated\n*.rb linguist-vendored\n")
    D._w(repo, "src/.gitattributes", "/tools/** linguist-generated\n")
    assert D.ids(D.gaps(repo, hx)) == want
    # Only the root file (agent-locked, CODEOWNERS-reviewed) is read.
    D._w(repo, ".gitattributes", "tools/** linguist-generated\n")
    assert D.gaps(repo, hx).gaps == []


# ---------------------------------------------------------------- the reviewer's proofs, with the pinned Gitleaks


def _gitleaks_pin() -> str:
    return (HARNESS / "images" / "gitleaks" / "Dockerfile").read_text().split("FROM", 1)[1].split()[0]


def _gitleaks_image() -> str:
    """The image the selftest job pulled (HARNESS_TEST_GITLEAKS_REF, the ghcr.io mirror; FIX11-6) when it has the
    pinned digest, else the pin. Run with --pull never: a test never pulls, from Docker Hub or anywhere."""
    pin, ref = _gitleaks_pin(), os.environ.get("HARNESS_TEST_GITLEAKS_REF", "").strip()
    if ref and "@" in ref and ref.rsplit("@", 1)[1] == pin.rsplit("@", 1)[1]:
        return ref
    return pin


def _docker_ok() -> bool:
    """Docker runs and the Gitleaks image is already here (pulled by the job, or by a person): no pull."""
    if not shutil.which("docker"):
        return False
    try:
        if subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode != 0:
            return False
        return subprocess.run(["docker", "image", "inspect", _gitleaks_image()], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def gate_pr04(r: Path, log_opts: str, tmp_path: Path) -> tuple[dict, scanners.Outcome]:
    """The pr-gate secrets job's steps (scan-prep, strip ignore files, git, dir and encoded scans), then parse."""
    rt = tmp_path / "rt"
    gl, no, enc = rt / "gitleaks", rt / "noignore", rt / "encoded"
    for d in (gl, no):
        d.mkdir(parents=True, exist_ok=True)
    m = scanprep.prepare(r, log_opts, enc)
    (gl / "prep.json").write_text(json.dumps(m))
    img, cfg = _gitleaks_image(), "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
    common = ["--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/noignore", "--report-format", "json", "--redact",
              "--exit-code", "0", "--no-banner"]
    mounts = ["-v", f"{HARNESS}:/harness:ro", "-v", f"{gl}:/out", "-v", f"{no}:/noignore:ro"]
    def run(*a):
        p = subprocess.run(["docker", "run", "--rm", "--pull", "never", *a], capture_output=True, text=True, timeout=600)
        assert p.returncode == 0, f"gitleaks did not run (exit {p.returncode}): {p.stderr[-400:]}"
        return p
    run("-v", f"{r}:/repo", *mounts, img, "git", "/repo", "--config", cfg, f"--log-opts={log_opts}", *common,
        "--report-path", "/out/git.json")
    run("-v", f"{r}:/repo", *mounts, img, "dir", "/repo", "--config", cfg, *common, "--report-path", "/out/dir.json")
    run("-v", f"{enc}:/encoded:ro", *mounts, img, "dir", "/encoded", "--config", cfg, *common, "--report-path", "/out/encoded.json")
    counts = {k: len(json.loads((gl / f"{k}.json").read_text())) for k in ("git", "dir", "encoded")}
    o = scanners.parse_gitleaks({k: gl / f"{k}.json" for k in ("git", "dir", "encoded")}, gl / "prep.json", require_prep=True)
    return counts, o


docker = pytest.mark.skipif(not _docker_ok(), reason="no Docker (the pinned Gitleaks image)")


@docker
def test_proof_b2_utf16le_secret_at_head_blocks(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/S.cs").write_bytes(secret_cs().encode("utf-16-le"))       # no byte order mark
    commit(r, "add")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["dir"] >= 1 and counts["encoded"] >= 1, counts      # the reviewer saw git=0 dir=0
    assert (o.status, o.reason) == ("FAIL", "secrets_found") and o.findings[0]["file"] == "src/S.cs"


@docker
def test_proof_run_a_nested_minus_diff_secret_added_then_removed_blocks(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src/app").mkdir(parents=True)
    (r / "src/app/.gitattributes").write_text("*.cs -diff\n")
    (r / "src/app/Settings.cs").write_text(secret_cs())
    commit(r, "add")
    (r / "src/app/Settings.cs").write_text("class S { }\n")
    commit(r, "remove")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["git"] == 1, counts                                 # the reviewer saw git=0
    assert (o.status, o.reason) == ("FAIL", "secrets_found")


@docker
def test_proof_run_b_working_tree_encoding_utf16_secret_blocks(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src/app").mkdir(parents=True)
    (r / "src/app/.gitattributes").write_text("*.cs -diff working-tree-encoding=UTF-16\n")
    commit(r, "attrs")
    (r / "src/app/Settings.cs").write_bytes(secret_cs().encode("utf-16"))
    commit(r, "add")
    (r / "src/app/Settings.cs").unlink()
    git(r, "checkout", "-q", "--", "src/app/Settings.cs")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["git"] == 1 and counts["dir"] == 1, counts          # the reviewer saw git=0 dir=0
    assert (o.status, o.reason) == ("FAIL", "secrets_found")


@docker
def test_proof_clean_utf16_files_pass(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "db").mkdir()
    (r / "db/q.sql").write_bytes("SELECT 1;\n".encode("utf-16"))
    (r / "logo.png").write_bytes(bytes(range(256)) * 8)
    commit(r, "add")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert o.status == "PASS" and "db/q.sql" in o.detail, (counts, o)


# ---------------------------------------------------------------- review of #307 (I1 to I3, minors)


def _src_cafe() -> str:
    return f'class S{{const string T="{TOKEN}";}} // café\n'


@pytest.mark.parametrize("name", ["src/Gen.tt", "src/web.PublishSettings", "src/credentials", "src/k.pem", "src/build.cake"])
def test_rv_a1_bom_less_utf16_with_a_non_ascii_letter_is_text_whatever_the_name(name):
    # atk.sh a1: outside the text extensions, BOM-less UTF-16 with one non-ASCII letter was binary.
    kind, utf8 = scanprep.classify(_src_cafe().encode("utf-16-le"), name)
    assert kind == "utf-16-le" and TOKEN in utf8.decode(), (name, kind)


@pytest.mark.parametrize("name", ["src/Gen.tt", "src/S.cs", "noext"])
def test_rv_b1_bom_utf16_with_an_odd_trailing_byte_is_read_with_replacement(name):
    # atk.sh b1/b2: a BOM file that fails a strict decode was binary outside the text extensions.
    data = b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/"
    kind, utf8 = scanprep.classify(data, name)
    assert kind == "utf-16-le" and TOKEN in utf8.decode(), (name, kind)


def test_rv_c1_bom_utf16_with_a_lone_surrogate_is_read_with_replacement():
    data = b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/\x00/\x00\x00\xd8\n\x00"
    kind, utf8 = scanprep.classify(data, "src/build.cake")
    assert kind == "utf-16-le" and TOKEN in utf8.decode()


def _cjk_preamble_cs() -> bytes:
    # atk2.sh e1': 8400 bytes of CJK in UTF-16LE hold no NUL, then the secret line does.
    return ("中" * 4200 + "\n").encode("utf-16-le")[:8400] + secret_cs().encode("utf-16-le")


def test_rv_e1_bom_less_utf16_with_a_nul_free_preamble_is_text():
    data = _cjk_preamble_cs()
    assert b"\0" not in data[:8000]
    kind, utf8 = scanprep.classify(data, "src/S.cs")
    assert kind == "utf-16-le" and TOKEN in utf8.decode()


def test_rv_e1_history_blob_with_a_nul_free_preamble_gets_a_copy(tmp_path):
    # I3: the history step skipped a blob with no NUL in its first 8000 bytes.
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/S.cs").write_bytes(_cjk_preamble_cs())
    c = commit(r, "add")
    git(r, "rm", "-q", "src/S.cs")
    commit(r, "rm")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    hits = [(rel, i) for rel, i in m["encoded"].items() if i["path"] == "src/S.cs"]
    assert hits and hits[0][1]["commit"] == c
    assert TOKEN in (tmp_path / "enc" / hits[0][0]).read_text()


@pytest.mark.parametrize("enc", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_rv_bom_less_wide_text_with_non_ascii_is_found_in_any_name(enc):
    kind, utf8 = scanprep.classify(_src_cafe().encode(enc), "data/blob.bin")
    assert kind == enc and TOKEN in utf8.decode()


def test_rv_binary_with_16_bit_numbers_is_still_binary():
    # Little-endian 16-bit numbers below 256 put a NUL on every odd byte, like UTF-16 ASCII, but
    # decode to control characters: never taken for text.
    table = b"".join(i.to_bytes(2, "little") for i in list(range(1, 256)) * 8)
    assert scanprep.classify(table, "data/table.bin") == ("binary", None)
    assert scanprep.classify(table, "src/Table.cs") == ("unreadable", None)


def test_rv_evil_merge_adds_an_unreadable_file_and_it_blocks(tmp_path):
    # atk2.sh f: git log --raw printed no entries for a merge commit, so its own files were out of range.
    r, base0 = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/a.txt").write_text("a\n")
    commit(r, "a")
    git(r, "checkout", "-q", "main")
    (r / "b.txt").write_text("b\n")
    base = commit(r, "b")
    (r / "c.cs").write_bytes(bytes(range(256)) * 4)                # unreadable, but the base's own
    base = commit(r, "c")
    git(r, "checkout", "-q", "pr")
    git(r, "merge", "-q", "--no-commit", "main")
    (r / "src/S.cs").write_bytes(b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/")
    (r / "src/U.cs").write_bytes(b"T=\"x\"; // \x00 caf\xe9\n")
    merge = commit(r, "merge main")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert "src/U.cs" in m["blocking_unreadable"]
    assert "c.cs" not in m["blocking_unreadable"]                  # from the merged side, not the merge
    assert any(i["path"] == "src/S.cs" and i["commit"] == merge for i in m["encoded"].values())
    assert all(i["path"] not in ("b.txt", "c.cs") for i in m["encoded"].values())


def test_rv_range_blobs_keeps_a_merge_s_own_blobs_only(tmp_path):
    r, _ = new_repo(tmp_path)
    git(r, "checkout", "-q", "main")
    (r / "side.txt").write_text("side\n")
    base = commit(r, "side")
    git(r, "checkout", "-q", "pr")
    (r / "mine.txt").write_text("mine\n")
    commit(r, "mine")
    git(r, "merge", "-q", "--no-commit", "main")
    (r / "evil.txt").write_text("evil\n")
    merge = commit(r, "merge")
    got = {(p, c) for _, p, c in scanprep.range_blobs(r, f"{base}..HEAD")}
    assert ("evil.txt", merge) in got
    assert not any(p == "side.txt" for p, _ in got)


def test_rv_non_text_names_are_copied_not_rewritten_in_the_tree(tmp_path):
    # PR-04-KEYS reads the tree after scan-prep: a file with no text name keeps its bytes.
    r, base = new_repo(tmp_path)
    data = b"\xff\xfe" + _src_cafe().encode("utf-16-le")
    (r / "cert.pfx").write_bytes(data)
    commit(r, "add")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert (r / "cert.pfx").read_bytes() == data
    assert m["encoded"]["tree/cert.pfx"] == {"path": "cert.pfx", "commit": "", "encoding": "utf-16-le", "line_offset": 1}
    assert TOKEN in (tmp_path / "enc/tree/cert.pfx").read_text()
    mapped = scanprep.map_encoded([{"File": "/encoded/tree/cert.pfx", "RuleID": "x"}], m)
    assert mapped[0]["File"] == "/repo/cert.pfx"


def test_rv_j_a_file_name_cannot_inject_a_workflow_command(tmp_path, capsys):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    name = "src/a\n::error title=PWNED::x\n%0A.cs"
    (r / name).write_bytes(b"\xff\xfe" + _src_cafe().encode("utf-16-le"))
    (r / "src/b\n::warning::y.cs").write_bytes(bytes(range(256)) * 4)
    commit(r, "add")

    class A:
        dir, range, encoded_out, scope_all, copies_out, attributes_out, all_refs = str(r), f"{base}..HEAD", str(tmp_path / "e"), False, None, None, False
        manifest = str(tmp_path / "m.json")
    scanprep.cmd_scan_prep(A())
    out = capsys.readouterr().out
    for line in out.splitlines():
        assert not line.startswith("::") or line.startswith("::error title=file not scannable::src/b%0A::warning::y.cs: ")
    assert "PWNED" in out and "::error title=PWNED" not in out.replace("%0A", "\n").splitlines()[0]
    assert "%250A" in out                                           # the name's own % is escaped
    assert scanprep.safe_name("a\r\nb%") == "a%0D%0Ab%25"


def test_rv_unreadable_advice_offers_a_rename_for_a_binary():
    assert "save it as UTF-8" in scanprep.UNREADABLE_ADVICE and "not a text or source extension" in scanprep.UNREADABLE_ADVICE
    hints = (HARNESS / "config" / "fix-hints.yml").read_text()
    assert "give it a name that is not a text or source extension" in hints


def test_rv_h_ebcdic_is_a_known_limit_documented():
    # atk.sh h: EBCDIC (cp037) holds no NUL and no ASCII letters; no scanner reads it and scan-prep
    # does not detect it. The README says so.
    data = secret_cs().encode("cp037")
    assert scanprep.classify(data, "src/S.cs") == ("text", None)
    assert "EBCDIC" in (HARNESS / "README.md").read_text()


@docker
@pytest.mark.parametrize("case", ["a1", "b1", "c1", "e1", "f"])
def test_rv_proofs_block_through_the_gate(tmp_path, case):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    if case == "a1":
        (r / "src/Gen.tt").write_bytes(_src_cafe().encode("utf-16-le"))
        commit(r, "add")
    elif case == "b1":
        (r / "src/Gen.tt").write_bytes(b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/")
        commit(r, "add")
    elif case == "c1":
        (r / "src/build.cake").write_bytes(b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/\x00/\x00\x00\xd8\n\x00")
        commit(r, "add")
    elif case == "e1":
        (r / "src/S.cs").write_bytes(_cjk_preamble_cs())
        commit(r, "add")
        git(r, "rm", "-q", "src/S.cs")
        commit(r, "rm")
    else:
        git(r, "checkout", "-q", "main")
        (r / "b.txt").write_text("b\n")
        base = commit(r, "b")
        git(r, "checkout", "-q", "pr")
        git(r, "merge", "-q", "--no-commit", "main")
        (r / "src/S.cs").write_bytes(b"\xff\xfe" + _src_cafe().encode("utf-16-le") + b"/")
        commit(r, "merge")
        git(r, "rm", "-q", "src/S.cs")
        commit(r, "rm")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert (o.status, o.reason) == ("FAIL", "secrets_found"), (case, counts, o)


@pytest.mark.parametrize("where,attrs", [
    ("src/.gitattributes", "*.cs diff=nodiff"),                       # atk3.sh i3[...]
    ("src/.gitattributes", "*.cs -text eol=crlf ident"),
    ("src/.gitattributes", "*.cs filter=nosuch"),
    ("src/.gitattributes", "*.cs export-ignore linguist-generated -merge whitespace=-trailing-space encoding=UTF-16 delta"),
    ("src/.gitattributes", "*.cs diff=cs -diff"),
    (".gitattributes", "[attr]hide -diff -text\n*.cs hide"),           # atk2.sh i1
    ("src/.gitattributes", "*.cs binary"),                            # atk2.sh i2
])
def test_rv_attribute_tricks_add_then_remove_leave_the_patch_readable(tmp_path, where, attrs):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / where).write_text(attrs + "\n")
    (r / "src/S.cs").write_text(secret_cs())
    commit(r, "add")
    (r / "src/S.cs").write_text("class S { }\n")
    commit(r, "remove")
    scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert TOKEN in git(r, "log", "-p", f"{base}..HEAD")


def test_rv_i4_attributes_file_deleted_with_the_secret_leaves_the_patch_readable(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/.gitattributes").write_text("*.cs -diff\n")
    (r / "src/S.cs").write_text(secret_cs())
    commit(r, "add")
    git(r, "rm", "-q", "src/S.cs", "src/.gitattributes")
    commit(r, "rm")
    scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert TOKEN in git(r, "log", "-p", f"{base}..HEAD")


def test_rv_i5_root_working_tree_encoding_is_written_again_as_utf8(tmp_path):
    r, base = new_repo(tmp_path)
    (r / ".gitattributes").write_text("*.cs working-tree-encoding=UTF-16LE -diff\n*.cs -text\n")
    commit(r, "attrs")
    (r / "src").mkdir()
    (r / "src/S.cs").write_bytes(secret_cs().encode("utf-16-le"))
    commit(r, "add")
    (r / "src/S.cs").unlink()
    git(r, "checkout", "-q", "--", "src/S.cs")                         # as actions/checkout writes it
    assert TOKEN.encode() not in (r / "src/S.cs").read_bytes()
    scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert TOKEN in (r / "src/S.cs").read_text()


def test_rv_m8_evil_merge_plain_utf8_secret_gets_a_copy(tmp_path):
    # Gitleaks git mode reads no patch for a merge commit: a plain file only a merge has is copied.
    r, _ = new_repo(tmp_path)
    git(r, "checkout", "-q", "main")
    (r / "b.txt").write_text("b\n")
    base = commit(r, "b")
    git(r, "checkout", "-q", "pr")
    (r / "mine.txt").write_text("mine\n")
    commit(r, "mine")
    git(r, "merge", "-q", "--no-commit", "main")
    (r / "src").mkdir()
    (r / "src/S.cs").write_text(secret_cs())
    merge = commit(r, "merge")
    git(r, "rm", "-q", "src/S.cs")
    commit(r, "rm")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    hits = [(rel, i) for rel, i in m["encoded"].items() if i["path"] == "src/S.cs"]
    assert hits == [(hits[0][0], {"path": "src/S.cs", "commit": merge, "encoding": "merge", "line_offset": 1})]
    assert TOKEN in (tmp_path / "enc" / hits[0][0]).read_text()
    assert not any(i["path"] in ("mine.txt", "b.txt") for i in m["encoded"].values())


def test_rv_result_line_cannot_carry_a_workflow_command():
    src = (HARNESS / "lib/harnesslib/__main__.py").read_text()
    assert "{scanprep.safe_name(r.detail[:200])}" in src


def test_rv_a_non_text_utf16_file_in_the_range_counts_once(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "cert.pfx").write_bytes(b"\xff\xfe" + secret_cs().encode("utf-16-le"))
    c = commit(r, "add")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    rels = sorted(m["encoded"])
    assert len(rels) == 2 and "tree/cert.pfx" in rels
    mp = _manifest(tmp_path, **{k: m[k] for k in ("transcoded", "encoded")})
    finding = lambda f, commit="": {"File": f, "RuleID": "github-pat", "StartLine": 1, "Secret": "REDACTED",
                                    "Fingerprint": f"{commit}:{f}:github-pat:1", "Commit": commit, "Match": "REDACTED"}
    enc = _report(tmp_path, "encoded", [finding("/encoded/" + rels[0]), finding("/encoded/" + rels[1])])
    git_r, dir_r = _report(tmp_path, "git", []), _report(tmp_path, "dir", [])
    o = scanners.parse_gitleaks({"git": git_r, "dir": dir_r, "encoded": enc}, mp, require_prep=True)
    assert o.status == "FAIL" and len(o.findings) == 1, o.findings


@docker
def test_rv_m8_evil_merge_plain_secret_blocks_through_the_gate(tmp_path):
    r, _ = new_repo(tmp_path)
    git(r, "checkout", "-q", "main")
    (r / "b.txt").write_text("b\n")
    base = commit(r, "b")
    git(r, "checkout", "-q", "pr")
    (r / "mine.txt").write_text("mine\n")
    commit(r, "mine")
    git(r, "merge", "-q", "--no-ff", "--no-commit", "main")
    (r / "src").mkdir()
    (r / "src/S.cs").write_text(secret_cs())
    commit(r, "merge")
    git(r, "rm", "-q", "src/S.cs")
    commit(r, "rm")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["git"] == 0 and counts["encoded"] == 1, counts       # git mode alone misses it
    assert (o.status, o.reason) == ("FAIL", "secrets_found")


def test_rv_a_binary_that_reads_as_cjk_is_binary_outside_source_names():
    # A real PDF with NULs on one side decoded to CJK only: binary unless the name is a source file.
    data = b"%PDF-1.4\r\n" + ("中文" * 400 + "\u00e9" * 50).encode("utf-16-le")
    assert scanprep.classify(data, "art/bullet.pdf") == ("binary", None)
    assert scanprep.classify(data, "src/S.cs")[0] == "utf-16-le"


# ---------------------------------------------------------------- recheck of #307: NUL-stripped copies of binaries
# The recheck's residual misses (n1', n2, n3, n7): each one left as "binary" and so never scanned. A
# binary with NUL bytes now gets a copy without them in the encoded folder (as the pre-commit hook
# scans staged binaries); real binaries give no finding.


def _u16pad(ch: str, n: int) -> bytes:
    return (ch * n + "\n").encode("utf-16-le")


def _secret_line() -> bytes:
    return f'T="{TOKEN}";\n'.encode("utf-16-le")


def _recheck_cases() -> dict[str, tuple[str, bytes]]:
    """case -> (path, bytes), as atk4.sh / atk5.sh build them."""
    return {
        "n1'-ri-pem": ("src/k.pem", _u16pad("日", 200) + _secret_line()),
        "n1'-ri-log": ("src/notes.log", _u16pad("日", 200) + _secret_line()),
        "n1'-ri-credentials": ("src/credentials", _u16pad("日", 200) + _secret_line()),
        "n2-tt-controls": ("src/Gen.tt", b"\xff\xfe" + _secret_line() + _u16pad("\x01", 8)),
        "n3-pem-both-sides": ("src/k.pem", _secret_line() + _u16pad("Ā", 12) + _u16pad("é", 1)),
        "mz-pem": ("src/k.pem", "MZ".encode("utf-16-le") + _u16pad("日", 200) + _secret_line()),
        "mz-cs": ("src/S.cs", ("MZ\n" + secret_cs()).encode("utf-16-le")),
        # Signatures Gitleaks' type sniffing finds past the start, where they land in a copy: DICM at
        # 128, ustar at 257, CD001 at 32769 (review of #316).
        "sig-pem-dicm": ("src/k.pem", _u16pad("日", 63) + "DICM".encode("utf-16-le") + _u16pad("日", 200) + _secret_line()),
        "sig-cs-tar-dicm": ("src/S.cs", ("a" * 127 + "DICM" + "a" * 126 + "ustar\n" + secret_cs()).encode("utf-16-le")),
    }


def _n7_bytes() -> bytes:
    return f'T="{TOKEN}"; // '.encode() + b"\x00 caf\xe9\n"


def test_recheck_cases_are_binary_or_transcoded_as_before():
    # The fix is in prepare(), not classify(): these are still what they were.
    for case, (path, data) in _recheck_cases().items():
        kind = scanprep.classify(data, path)[0]
        assert kind == ("utf-16-le" if path.endswith(".cs") else "binary"), (case, kind)
    assert scanprep.classify(_n7_bytes(), "src/x.dat")[0] == "binary"


@pytest.mark.parametrize("case", sorted(_recheck_cases()))
def test_recheck_tree_binary_gets_a_nul_stripped_copy(tmp_path, case):
    path, data = _recheck_cases()[case]
    r, base = new_repo(tmp_path)
    (r / path).parent.mkdir(parents=True, exist_ok=True)
    (r / path).write_bytes(data)
    c = commit(r, "add")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    copies = {rel: i for rel, i in m["encoded"].items() if i["path"] == path}
    assert copies and all(TOKEN.encode() in (tmp_path / "enc" / rel).read_bytes() for rel in copies), (case, copies)
    if not path.endswith(".cs"):
        assert {i["encoding"] for i in copies.values()} == {"nul-stripped"}
        assert copies[f"tree/{path}"]["commit"] == "" and {i["commit"] for i in copies.values()} == {"", c}
    if not path.endswith(".cs"):
        assert (r / path).read_bytes() == data                       # the file itself is left as it is
    assert m["blocking_unreadable"] == [] and m["too_large"] == []


def test_recheck_n7_binary_added_then_deleted_gets_a_copy(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/x.dat").write_bytes(_n7_bytes())
    c = commit(r, "add")
    git(r, "rm", "-q", "src/x.dat")
    commit(r, "rm")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    [(rel, info)] = list(m["encoded"].items())
    assert info == {"path": "src/x.dat", "commit": c, "encoding": "nul-stripped", "line_offset": 1}
    assert (tmp_path / "enc" / rel).read_bytes() == scanprep.COPY_PREFIX + _n7_bytes().replace(b"\0", b"")


def test_a_binary_without_nul_bytes_gets_no_copy_and_local_mode_copies_to_encoded(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "a.dat").write_bytes(bytes(range(1, 256)) * 4)              # no NUL: git mode reads it itself
    (r / "b.dat").write_bytes(_n7_bytes())
    commit(r, "add")
    before = git(r, "status", "--porcelain")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc", copies_out=tmp_path / "co", attributes_out=tmp_path / "attr")
    assert sorted(i["path"] for i in m["encoded"].values() if i["encoding"] != "sniffed") == ["b.dat", "b.dat"]
    # SEC11-2: a.dat starts with a control byte, so its tree copy is scanned too (dir mode may sniff it).
    assert [i["path"] for i in m["encoded"].values() if i["encoding"] == "sniffed"] == ["a.dat"]
    assert not (tmp_path / "co" / "b.dat").exists() and git(r, "status", "--porcelain") == before


def test_encoded_copy_line_numbers_are_mapped_back():
    m = {"encoded": {"tree/k.pem": {"path": "k.pem", "commit": "", "encoding": "nul-stripped", "line_offset": 1},
                     "old/x.cs": {"path": "x.cs", "commit": "c1", "encoding": "utf-16-le"}}}
    out = scanprep.map_encoded([{"File": "/encoded/tree/k.pem", "StartLine": 3, "EndLine": 4},
                                {"File": "/encoded/old/x.cs", "StartLine": 3}], m)
    assert [(f["File"], f["StartLine"]) for f in out] == [("/repo/k.pem", 2), ("/repo/x.cs", 3)]
    assert out[0]["EndLine"] == 3


def test_nul_stripped_copies_stay_out_of_the_pass_note_and_print_one_line(tmp_path, capsys):
    r, base = new_repo(tmp_path)
    for n in range(3):
        (r / f"img{n}.png").write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4)
    (r / "db").mkdir()
    (r / "db/q.sql").write_bytes("SELECT 1;\n".encode("utf-16"))
    commit(r, "add")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert sum(i["encoding"] == "nul-stripped" for i in m["encoded"].values()) == 6
    note = scanners._prep_note(m)
    assert "db/q.sql" in note and "img0.png" not in note
    from types import SimpleNamespace
    a = SimpleNamespace(dir=str(r), range=f"{base}..HEAD", all_refs=False, encoded_out=str(tmp_path / "enc2"),
                        scope_all=False, copies_out=None, attributes_out=None, manifest=str(tmp_path / "m.json"))
    assert scanprep.cmd_scan_prep(a) == 0
    out = capsys.readouterr().out
    assert "6 binary file(s) or blob(s) with NUL bytes" in out and "img0.png" not in out


def test_nul_stripped_over_the_limit_keeps_printable_runs(monkeypatch):
    monkeypatch.setattr(scanprep, "NUL_STRIP_MAX", 4096)
    noise = bytes((i * 37 + 11) % 256 for i in range(20000))        # NULs and short runs only
    data = noise + b"\0" + secret_cs().encode("utf-16-le") + noise
    out = scanprep.nul_stripped(data)
    assert out is not None and len(out) <= 4096 and TOKEN.encode() in out
    assert scanprep.nul_stripped(b"A" * 5000 + b"\0") is None        # printable text alone over the limit
    small = b"ab\0cd"
    assert scanprep.nul_stripped(small) == b"abcd"                     # under the limit: as the hook (tr -d)


def test_a_binary_too_large_to_scan_is_error_in_the_range_only(tmp_path, monkeypatch):
    monkeypatch.setattr(scanprep, "NUL_STRIP_MAX", 2048)
    r, _ = new_repo(tmp_path)
    git(r, "checkout", "-q", "main")
    (r / "old.bin").write_bytes(b"\0\xff" + b"x" * 3000)                 # before the range
    base = commit(r, "old")
    git(r, "checkout", "-q", "-B", "pr")
    (r / "big.dat").write_bytes(b"\0\xff" + b"y" * 3000)
    commit(r, "big")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert m["too_large"] == ["big.dat"] and not any(i["path"] == "big.dat" for i in m["encoded"].values())
    o, _ = scanners.scan_prep_problem(_manifest(tmp_path, too_large=m["too_large"]))
    assert (o.status, o.reason) == ("ERROR", "file_not_scannable") and "too large" in o.detail
    assert o.findings == [{"file": "big.dat", "line": None, "rule": "file-too-large", "message": scanprep.TOO_LARGE_ADVICE}]
    full = scanprep.prepare(r, "--all", tmp_path / "enc-all")
    assert full["too_large"] == ["big.dat", "old.bin"]


def _real_binaries(tmp_path: Path) -> dict[str, bytes]:
    """Real binary formats, made here (no binary is committed to this repo): png, pdf, zip, a PE with
    a .NET-style UTF-16 string heap, a pfx when openssl is there, and binaries on this machine."""
    import random
    import struct
    import zipfile
    import zlib
    rnd = random.Random(7)
    raw = bytes(rnd.randrange(256) for _ in range(30000))
    out: dict[str, bytes] = {}
    rows = b"".join(b"\0" + bytes((x * y) % 256 for x in range(64 * 3)) for y in range(64))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    out["art/logo.png"] = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
    stream = zlib.compress(raw)
    out["docs/manual.pdf"] = (b"%PDF-1.4\n1 0 obj << /Length " + str(len(stream)).encode() + b" /Filter /FlateDecode >>\n"
                              b"stream\n" + stream + b"\nendstream\nendobj\ntrailer << /Root 1 0 R >>\n%%EOF\n")
    zp = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.bin", raw)
        z.writestr("readme.txt", "hello\n" * 50)
    out["dist/bundle.zip"] = zp.read_bytes()
    us = "".join(f"\x00{s}" for s in ("Server=localhost;Database=App;Trusted_Connection=True", "Hello world",
                                         "Password", "The value must not be empty", "api/v1/token"))
    out["lib/App.dll"] = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\0" * 44 + b"PE\0\0"
                          + raw[:4000] + b"#Strings\0" + b"Main\0System.Runtime\0" + b"#US\0" + us.encode("utf-16-le")
                          + raw[4000:9000])
    if shutil.which("openssl"):
        k, c, p = tmp_path / "k.pem", tmp_path / "c.pem", tmp_path / "x.pfx"
        ok = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(k), "-out", str(c),
                             "-subj", "/CN=fixture", "-days", "1"], capture_output=True).returncode == 0
        ok = ok and subprocess.run(["openssl", "pkcs12", "-export", "-inkey", str(k), "-in", str(c), "-out", str(p),
                                    "-passout", "pass:fixture"], capture_output=True).returncode == 0
        if ok:
            out["certs/site.pfx"] = p.read_bytes()
    exe = Path(sys.executable).resolve()
    if exe.stat().st_size <= scanprep.NUL_STRIP_MAX:
        out["tools/python-exe"] = exe.read_bytes()
    import pip  # noqa: F401  (pip ships real Windows launchers, PE files, with distlib)
    for f in sorted((Path(pip.__file__).parent / "_vendor/distlib").glob("*.exe"))[:3]:
        out[f"tools/{f.name}"] = f.read_bytes()
    return {name: data for name, data in out.items() if b"\0" in data}


def test_real_binaries_get_nul_stripped_copies(tmp_path):
    bins = _real_binaries(tmp_path)
    assert {"art/logo.png", "docs/manual.pdf", "dist/bundle.zip", "lib/App.dll"} <= set(bins)
    r, base = new_repo(tmp_path)
    for name, data in bins.items():
        (r / name).parent.mkdir(parents=True, exist_ok=True)
        (r / name).write_bytes(data)
        assert scanprep.classify(data, name)[0] == "binary", name
    commit(r, "add")
    m = scanprep.prepare(r, f"{base}..HEAD", tmp_path / "enc")
    assert {i["path"] for i in m["encoded"].values() if i["encoding"] == "nul-stripped"} == set(bins)
    assert all((r / n).read_bytes() == d for n, d in bins.items())


@docker
@pytest.mark.parametrize("case", sorted(_recheck_cases()) + ["n7"])
def test_recheck_cases_block_through_the_gate(tmp_path, case):
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    if case == "n7":
        (r / "src/x.dat").write_bytes(_n7_bytes())
        commit(r, "add")
        git(r, "rm", "-q", "src/x.dat")
        commit(r, "rm")
    else:
        path, data = _recheck_cases()[case]
        (r / path).write_bytes(data)
        commit(r, "add")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert (o.status, o.reason) == ("FAIL", "secrets_found") and len(o.findings) == 1, (case, counts, o)


@docker
def test_a_binary_at_head_with_a_plain_secret_counts_once_through_the_gate(tmp_path):
    # Tree copy, blob copy and whatever dir mode reads from the file itself: one finding.
    r, base = new_repo(tmp_path)
    (r / "src").mkdir()
    (r / "src/x.dat").write_bytes(_n7_bytes())
    commit(r, "add")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["encoded"] == 2, counts
    assert (o.status, o.reason) == ("FAIL", "secrets_found") and len(o.findings) == 1, (counts, o.findings)
    assert o.findings[0]["file"] == "src/x.dat"


@docker
def test_real_binaries_give_no_finding_through_the_gate(tmp_path):
    # No false positive: every copy is scanned (the empty first line keeps Gitleaks from skipping
    # it as a binary signature) and none gives a finding.
    bins = _real_binaries(tmp_path)
    r, base = new_repo(tmp_path)
    for name, data in bins.items():
        (r / name).parent.mkdir(parents=True, exist_ok=True)
        (r / name).write_bytes(data)
    commit(r, "add")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    # A .pfx is a PR-04 finding by its name alone (Gitleaks' pkcs12-file and the harness's key
    # container rule), as before: once per rule, never again for its copies. Nothing else is found.
    pfx = {("certs/site.pfx", "pkcs12-file"), ("certs/site.pfx", "abp-key-container-file")} if "certs/site.pfx" in bins else set()
    assert sorted((f["file"], f["rule"]) for f in o.findings) == sorted(pfx), (counts, o.findings)
    assert o.status == ("FAIL" if pfx else "PASS")


@docker
def test_a_pfx_added_then_deleted_is_found_once_by_its_name(tmp_path):
    bins = _real_binaries(tmp_path)
    if "certs/site.pfx" not in bins:
        pytest.skip("no openssl")
    r, base = new_repo(tmp_path)
    (r / "certs").mkdir()
    (r / "certs/site.pfx").write_bytes(bins["certs/site.pfx"])
    commit(r, "add")
    git(r, "rm", "-q", "certs/site.pfx")
    commit(r, "rm")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert sorted(f["rule"] for f in o.findings) == ["abp-key-container-file", "pkcs12-file"], (counts, o.findings)


def test_a_file_name_finding_counts_once_across_the_scans_and_copies(tmp_path):
    m = {"transcoded": [], "encoded": {
        "tree/certs/site.pfx": {"path": "certs/site.pfx", "commit": "", "encoding": "nul-stripped", "line_offset": 1},
        "abcd/certs/site.pfx": {"path": "certs/site.pfx", "commit": "c1", "encoding": "nul-stripped", "line_offset": 1}}}
    mp = _manifest(tmp_path, **m)
    name = lambda f, match: {"File": f, "RuleID": "pkcs12-file", "StartLine": 0, "EndLine": 0, "Match": match,
                             "Secret": "REDACTED", "Commit": ""}
    dir_r = _report(tmp_path, "dir", [name("/repo/certs/site.pfx", "REDACTEDfREDACTEDi")])
    enc = _report(tmp_path, "encoded", [name("/encoded/tree/certs/site.pfx", "x"), name("/encoded/abcd/certs/site.pfx", "y")])
    o = scanners.parse_gitleaks({"git": _report(tmp_path, "git", []), "dir": dir_r, "encoded": enc}, mp, require_prep=True)
    assert [(f["file"], f["rule"], f["line"]) for f in o.findings] == [("certs/site.pfx", "pkcs12-file", 0)]
    mapped = scanprep.map_encoded([name("/encoded/abcd/certs/site.pfx", "y")], m)
    assert mapped[0]["Match"] == "file detected: /repo/certs/site.pfx" and mapped[0]["StartLine"] == 0
