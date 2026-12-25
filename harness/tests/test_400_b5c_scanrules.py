"""4.0.0-beta.5 PR C: the scanner-rule comparison (offline: a fake `docker run`), the corpus, and the
sandbox command line. The real scanner runs and the canaries are T8 (run_canaries.py)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from harnesslib.integrity import sandbox, scanrules as K

HARNESS = Path(__file__).resolve().parent.parent
CORPUS = HARNESS / "validate" / "sentinel" / "scan-corpus"
GL = [("github-pat", "secrets/github-pat/Keys.cs", 5), ("jwt", "secrets/jwt/Keys.cs", 5)]


def scans(**over):
    base = {s: K.Scan(set(GL)) for s in K.SCANS}
    base.update(over)
    return base


def test_removed_gitleaks_rule_is_weaker():
    c = K.compare(scans(), scans(gitleaks=K.Scan({GL[1]})))
    assert [(i.scan, i.key) for i in c.of(K.WEAKER)] == [("gitleaks", GL[0])]


def test_added_allowlist_path_is_weaker():
    c = K.compare(scans(), scans(gitleaks=K.Scan(set())))
    assert len(c.of(K.WEAKER)) == 2


def test_deleted_semgrep_rule_is_weaker():
    sg = {("harness-efcore-raw-sql-concatenation", "semgrep/EfCoreRawSql.cs", 12), ("harness-abp-x", "semgrep/A.cs", 10)}
    c = K.compare(scans(semgrep=K.Scan(sg)), scans(semgrep=K.Scan({("harness-abp-x", "semgrep/A.cs", 10)})))
    assert [i.key[0] for i in c.of(K.WEAKER)] == ["harness-efcore-raw-sql-concatenation"]


def test_checkov_custom_check_returning_pass_is_weaker():
    ck = {("HX_AZURE_1", "canaries/public-blob.bicep", "Microsoft.Storage/storageAccounts.canary"),
          ("CKV_AZURE_35", "canaries/public-blob.bicep", "Microsoft.Storage/storageAccounts.canary")}
    head = {k for k in ck if k[0] != "HX_AZURE_1"}
    c = K.compare(scans(checkov=K.Scan(ck)), scans(checkov=K.Scan(head)))
    assert [i.key[0] for i in c.of(K.WEAKER)] == ["HX_AZURE_1"]


def test_stricter_added_rule_is_listed_and_passes():
    c = K.compare(scans(), scans(gitleaks=K.Scan(set(GL) | {("new-rule", "secrets/x/Keys.cs", 5)})))
    assert not c.of(K.WEAKER) and [i.key[0] for i in c.of(K.STRICTER)] == ["new-rule"]


def test_scanner_timeout_is_error_and_error_is_weaker(tmp_path):
    def slow(*a, **kw):
        raise subprocess.TimeoutExpired("docker", 1)
    (tmp_path / "harness/github/pr-gate").mkdir(parents=True)
    s = K.run_scan("gitleaks", "img", tmp_path, tmp_path, timeout=1, runner=slow)
    assert s.keys is None and "timed out" in s.error
    c = K.compare(scans(), scans(gitleaks=s))
    assert len(c.of(K.WEAKER)) == 2 and all("timed out" in i.detail for i in c.of(K.WEAKER))


def test_base_scan_failing_or_empty_is_error():
    c = K.compare(scans(semgrep=K.Scan(None, "exit 2")), scans())
    assert [i.scan for i in c.of(K.ERROR)] == ["semgrep"]
    c = K.compare(scans(checkov=K.Scan(set())), scans())
    assert [i.scan for i in c.of(K.ERROR)] == ["checkov"]


def fake_run(payload, rc=0):
    def run(argv, **kw):
        run.argv = argv
        return SimpleNamespace(returncode=rc, stdout=json.dumps(payload).encode(), stderr=b"")
    return run


def side(tmp_path, name="t"):
    tree = tmp_path / name
    (tree / K.GATE_DIR / "PR-02-semgrep").mkdir(parents=True)
    (tree / K.GATE_DIR / "PR-07-checkov").mkdir(parents=True)
    return tree


def test_docker_line_is_offline_read_only_and_mounts_the_rules_where_the_gate_does(tmp_path):
    tree = side(tmp_path)
    r = fake_run([])
    K.run_scan("gitleaks", "img@sha256:x", tree, tmp_path, runner=r)
    a = r.argv
    for flag in (["--network", "none"], ["--read-only"], ["--cap-drop", "ALL"], ["--user", K.scan_user()],
                 ["--security-opt", "no-new-privileges"], ["--pids-limit", "512"]):
        assert any(a[i:i + len(flag)] == flag for i in range(len(a)))
    assert f"{(tree / K.GATE_DIR).resolve()}:/harness/github/pr-gate:ro" in a
    assert "--ignore-gitleaks-allow" in a
    assert "--skip-download" in K.tool_args("checkov") and "--disable-nosem" in K.tool_args("semgrep")
    assert not any("p/csharp" in x or "p/secrets" in x for x in K.tool_args("semgrep"))


def test_gitleaks_keys(tmp_path):
    tree = side(tmp_path)
    rep = [{"RuleID": "github-pat", "File": "/src/secrets/github-pat/Keys.cs", "StartLine": 5}]
    assert K.run_scan("gitleaks", "i", tree, tmp_path, runner=fake_run(rep)).keys == {GL[0]}


def test_semgrep_keys_apply_the_sides_baseline_and_errors(tmp_path):
    corpus = tmp_path / "corpus"
    (corpus / "semgrep").mkdir(parents=True)
    (corpus / "semgrep/A.cs").write_text("class A {\n  db.FromSqlRaw(\"x\" + y);\n}\n")
    hit = {"check_id": "harness.github.pr-gate.PR-02-semgrep.rules.harness-efcore-raw-sql-concatenation",
           "path": "/src/semgrep/A.cs", "start": {"line": 2}, "end": {"line": 2}, "extra": {"lines": ""}}
    rep = {"results": [hit], "errors": []}
    base = side(tmp_path, "base")
    assert K.run_scan("semgrep", "i", base, corpus, runner=fake_run(rep)).keys == {
        ("harness-efcore-raw-sql-concatenation", "semgrep/A.cs", 2)}
    head = side(tmp_path, "head")
    from harnesslib import scanners
    fp = scanners.finding_fingerprint(hit, lambda p: (corpus / p.removeprefix("/src/")).read_text())
    (head / K.GATE_DIR / "PR-02-semgrep/semgrep.baseline.json").write_text(json.dumps({"fingerprints": [fp]}))
    assert K.run_scan("semgrep", "i", head, corpus, runner=fake_run(rep)).keys == set()
    bad = K.run_scan("semgrep", "i", base, corpus, runner=fake_run({"results": [], "errors": [{"level": "error", "type": "Rule parse error"}]}))
    assert bad.keys is None and "error" in bad.error


def test_checkov_keys_apply_the_sides_baseline(tmp_path):
    rep = {"check_type": "bicep", "results": {"failed_checks": [
        {"check_id": "HX_AZURE_1", "file_path": "/canaries/public-blob.bicep", "resource": "Microsoft.Storage/storageAccounts.canary"}]}}
    base = side(tmp_path, "base")
    assert len(K.run_scan("checkov", "i", base, tmp_path, runner=fake_run([rep])).keys) == 1
    head = side(tmp_path, "head")
    (head / K.GATE_DIR / "PR-07-checkov/checkov.baseline.json").write_text(json.dumps({"failed_checks": [
        {"file": "/canaries/public-blob.bicep", "findings": [{"resource": "Microsoft.Storage/storageAccounts.canary",
                                                              "check_ids": ["HX_AZURE_1"]}]}]}))
    assert K.run_scan("checkov", "i", head, tmp_path, runner=fake_run([rep])).keys == set()


def test_nonzero_exit_or_bad_json_is_error(tmp_path):
    tree = side(tmp_path)
    assert K.run_scan("gitleaks", "i", tree, tmp_path, runner=fake_run([], rc=1)).keys is None
    assert K.run_scan("gitleaks", "i", tree, tmp_path, runner=fake_run({"not": "a list"})).keys is None


def test_corpus_has_every_family_and_no_stored_secret(tmp_path):
    out = tmp_path / "corpus"
    p = subprocess.run([sys.executable, "-P", str(CORPUS / "make_corpus.py"), "--base-tree", str(HARNESS.parent),
                        "--out", str(out)], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    fams = sorted(d.name for d in (out / "secrets").iterdir())
    assert fams == sorted(["github-pat", "github-fine-grained-pat", "azure-storage-key", "azure-storage-connection-string",
                           "aad-client-secret", "aws-key-pair", "slack-token", "private-key-pem", "jwt", "generic-password"])
    for f in fams:
        assert {x.name for x in (out / "secrets" / f).iterdir()} == {"Keys.cs", "appsettings.json", "secret.utf16.txt"}
        assert (out / "secrets" / f / "secret.utf16.txt").read_bytes()[:2] in (b"\xff\xfe", b"\xfe\xff")
    assert (out / "fixture-app").is_dir() and (out / "canaries/public-blob.bicep").is_file()
    assert {x.name for x in (out / "semgrep").iterdir()} == {"EfCoreRawSql.cs", "AbpAuthorization.cs"}
    # The generator itself holds no whole value (the gate's Gitleaks scans this repo).
    src = (CORPUS / "make_corpus.py").read_text()
    for prefix in ("ghp_", "github_pat_", "xoxb-", "AKIA", "BEGIN RSA PRIVATE"):
        assert prefix not in src


def test_semgrep_sample_for_every_local_rule():
    ids = K.semgrep_rules_without_finding(K.Scan({("harness-efcore-raw-sql-concatenation", "a", 1),
                                                  ("harness-abp-appservice-method-without-authorization", "b", 1),
                                                  ("harness-abp-crud-appservice-without-authorization", "b", 2)}), HARNESS.parent)
    assert ids == []
    assert "harness-efcore-raw-sql-concatenation" in K.semgrep_rules_without_finding(K.Scan({("other", "a", 1)}), HARNESS.parent)
    assert K.semgrep_rules_without_finding(K.Scan(None, "exit 2"), HARNESS.parent) == []     # already an ERROR row


# ------------------------------------------------------------------ the sandbox command line (SM5)


def test_bwrap_line_proc_and_dev_after_the_root_bind_and_no_environment():
    a = sandbox.argv("/c", "/t", "/v", "/o", ["true"], bwrap_path="/usr/bin/bwrap")
    root = next(i for i in range(len(a) - 2) if a[i:i + 3] == ["--ro-bind", "/", "/"])
    assert root < a.index("--proc") and root < a.index("--dev")
    for f in ("--unshare-all", "--die-with-parent", "--clearenv", "--new-session", "--disable-userns",
              "--assert-userns-disabled"):
        assert f in a
    for d in ("/home", "/root", "/run", "/tmp", "/mnt"):
        assert any(a[i:i + 2] == ["--tmpfs", d] for i in range(len(a)))
    # Every bind comes after the tmpfs over /tmp, so the binds under /tmp/s survive it.
    tmp = next(i for i in range(len(a) - 1) if a[i:i + 2] == ["--tmpfs", "/tmp"])
    assert all(a.index(m) > tmp for m in ("/tmp/s/code", "/tmp/s/tree", "/tmp/s/venv", "/tmp/s/out"))
    # Review M1: the tree under test is read only too; only OUT is writable.
    assert all(a[a.index(x) - 1] == "--ro-bind" for x in ("/c", "/t", "/v")) and a[a.index("/o") - 1] == "--bind"
    assert [a[i + 1] for i in range(len(a)) if a[i] == "--bind"] == ["/o"]
    envs = [a[i + 1] for i in range(len(a)) if a[i] == "--setenv"]
    assert sorted(envs) == ["CI", "GITHUB_ACTIONS", "HOME", "LANG", "PATH", "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE", "TZ"]


def test_quick_command_reads_rows_from_standard_output():
    cmd = sandbox.quick_cmd()
    assert cmd[cmd.index("--rows-out") + 1] == "-" and "--quick" in cmd and cmd[1] == "-P"


def test_the_copied_gate_helpers_match_scanners():
    """scanrules keeps copies of three scanners.py helpers (a small lock closure); they must agree."""
    from harnesslib import scanners
    assert K.SEMGREP_IGNORE_TEXT == scanners.SEMGREP_IGNORE_TEXT and K._NO_LINES == scanners._NO_LINES
    src = "a\nvar q = \"x\" + y;\nb\nvar q = \"x\" + y;\n"
    cases = [{"check_id": "x.y.rule-a", "path": "A.cs", "start": {"line": 2}, "end": {"line": 2}},
             {"check_id": "rule-a", "path": "A.cs", "start": {"line": 4}, "end": {"line": 4}},
             {"check_id": "r", "path": "B.cs", "start": {"line": 9}, "extra": {"lines": "requires login"}},
             {"check_id": "r", "path": "B.cs", "extra": {"lines": "  z = 1  "}}, {}]
    for r in cases:
        assert K.finding_fingerprint(r, lambda _p: src) == scanners.finding_fingerprint(r, lambda _p: src), r
        assert K.finding_fingerprint(r) == scanners.finding_fingerprint(r), r
    for text in (None, "", "[]", "{}", '{"failed_checks": [{"file": "/m.bicep", "findings": '
                 '[{"resource": "r1", "check_ids": ["CKV_1", "CKV_2"]}]}]}'):
        assert K.checkov_baseline_keys_text(text) == scanners.checkov_baseline_keys_text(text), text


def test_scanners_run_as_the_runner_never_root(monkeypatch):
    """trees.export writes owner-only files: the scanner must be the same non-root user to read them."""
    monkeypatch.setattr(K.os, "getuid", lambda: 1001)
    monkeypatch.setattr(K.os, "getgid", lambda: 118)
    assert K.scan_user() == "1001:118"
    monkeypatch.setattr(K.os, "getuid", lambda: 0)
    assert K.scan_user() == "65534:65534"
