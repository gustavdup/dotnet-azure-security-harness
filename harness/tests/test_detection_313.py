"""3.1.3: .snk key files, one key file list, PR-02-HX, the Semgrep backlog baseline file."""
import json
import re
import struct
import tomllib
from pathlib import Path

import yaml

from harnesslib import __main__ as M
from harnesslib import policy as Pol
from harnesslib import scanners as S
from test_fix330_H_analysers import clean_manifest  # noqa: E402

HARNESS = Path(__file__).resolve().parent.parent


def _rsa_blob(btype: int, magic: bytes, bits: int = 1024) -> bytes:
    # BLOBHEADER (bType, bVersion, reserved, aiKeyAlg CALG_RSA_SIGN) + RSAPUBKEY (magic, bitlen, pubexp)
    head = struct.pack("<BBHI", btype, 2, 0, 0x2400) + magic + struct.pack("<II", bits, 65537)
    body = bytes(bits // 8) if magic == b"RSA1" else bytes(bits // 8 + 5 * bits // 16)
    return head + body


def test_snk_with_a_private_key_is_key_material_and_a_public_one_is_not():
    private = _rsa_blob(0x07, b"RSA2")                                    # sn -k key.snk
    public = struct.pack("<III", 0x2400, 0x8004, 148) + _rsa_blob(0x06, b"RSA1")   # sn -p key.snk public.snk
    assert S.snk_kind(private) == "private"
    assert S.snk_kind(public) == "public" and S.snk_kind(_rsa_blob(0x06, b"RSA1")) == "public"
    assert S.snk_kind(b"") == "private" and S.snk_kind(b"junk" * 10) == "private"     # fail closed
    files = {"src/App/key.snk": private, "src/App/public.snk": public, "src/a.cs": b"x"}
    o = S.scan_key_files(list(files), lambda f: "", [".pfx"], "PRIVATE KEY-----", [], files.get)
    assert o.status == "FAIL" and [f["file"] for f in o.findings] == ["src/App/key.snk"]
    assert o.findings[0]["rule"] == "snk-private-key"
    # The allowlist still applies (a reviewed exception, PR-04-KEYS only).
    assert S.scan_key_files(list(files), lambda f: "", [".pfx"], "x", ["src/App/key.snk"], files.get).status == "PASS"


def test_one_key_file_list_for_pr04_keys_and_the_gitleaks_rule():
    guard = yaml.safe_load((HARNESS / "config" / "guard.yml").read_text())
    exts = guard["key_file_extensions"]
    assert set(exts) >= {".pfx", ".p12", ".jks", ".keystore", ".key", ".publishsettings"}
    assert guard["content_checked_key_extensions"] == [".pem", ".snk"]
    toml = tomllib.loads((HARNESS / "github" / "pr-gate" / "PR-04-gitleaks" / "gitleaks.toml").read_text())
    rule = next(r for r in toml["rules"] if r["id"] == "abp-key-container-file")
    m = re.fullmatch(r"\(\?i\)\\\.\(([a-z0-9|]+)\)\$", rule["path"])
    assert m, rule["path"]
    assert sorted("." + x for x in m.group(1).split("|")) == sorted(exts)
    for f in ("config/rollout.yml", "templates/settings/rollout.yml"):
        assert "guard.yml key_file_extensions" in (HARNESS / f).read_text()
    for name in ("a.jks", "b.keystore", "c.KEY"):
        assert S.scan_key_files([name], lambda f: "", exts, "x", []).status == "FAIL"


def _report(tmp_path, results):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"results": results, "errors": [], "paths": {"scanned": ["src/a.cs"]}}))
    return p


def _hit(rule, line=1):
    return {"check_id": f"x.{rule}", "path": "src/R.cs", "start": {"line": line}, "extra": {"lines": f"code {line}", "message": "m"}}


def test_harness_semgrep_rules_report_to_pr02_hx(tmp_path):
    rep = _report(tmp_path, [_hit("harness-efcore-raw-sql-concatenation"), _hit("csharp-sqli", 2),
                             _hit("harness-abp-appservice-method-without-authorization", 3)])
    out = S.parse_semgrep(rep, True, set(), set())
    assert set(out) == {"PR-02", "PR-02-HX", "PR-05"}
    assert out["PR-02-HX"].new_findings == 1 and out["PR-02-HX"].findings[0]["rule"] == "harness-efcore-raw-sql-concatenation"
    assert out["PR-02"].new_findings == 1 and out["PR-05"].new_findings == 1
    # 3.2.0: the PR-02-HX finding carries the harness rule's message (the comment's "what is wrong"
    # cell showed only the rule id); a community PR-02 finding still carries the rule id only.
    assert out["PR-02-HX"].findings[0]["message"] == "harness-efcore-raw-sql-concatenation: m"
    assert out["PR-02"].findings[0]["message"] == "csharp-sqli"
    reg = Pol.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.owners("pr-gate")["PR-02-HX"] == "semgrep"
    rollout = Pol.load_rollout(HARNESS / "config" / "rollout.yml")
    assert rollout.gate("PR-02-HX").kind == "block" and rollout.gate("PR-02").kind != "block"
    tpl = Pol.load_rollout(HARNESS / "templates" / "settings" / "rollout.yml")
    assert tpl.gate("PR-02-HX").kind == "block"
    # Every harness-* rule file that is not ABP says so in its metadata.
    for f in (HARNESS / "github" / "pr-gate" / "PR-02-semgrep" / "rules").glob("*.yml"):
        for r in yaml.safe_load(f.read_text())["rules"]:
            assert S.semgrep_check(r["id"]) == r["metadata"]["harness_check"] == "PR-02-HX"
    wf = (HARNESS.parent / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert "--check PR-02 --check PR-02-HX --check PR-05" in wf and "start PR-02-HX" in wf


def test_semgrep_baseline_command_and_the_full_scan_file(tmp_path, monkeypatch):
    rep = _report(tmp_path, [_hit("csharp-sqli", 1), _hit("csharp-sqli", 2)])
    out = tmp_path / "b" / "semgrep.baseline.json"
    assert M.main(["semgrep-baseline", "--report", str(rep), "--out", str(out)]) == 0
    fps = json.loads(out.read_text())["fingerprints"]
    assert len(fps) == 2 and fps == sorted(fps)
    # A full scan with that baseline: both are backlog.
    o = S.parse_semgrep(rep, False, set(fps), set())["PR-02"]
    assert (o.new_findings, o.backlog_findings) == (0, 2)
    # parse-semgrep on a full scan leaves the same file in the findings folder (the run archive).
    monkeypatch.setattr(M, "RESULTS", tmp_path / "res")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    monkeypatch.setattr(M, "REPO", tmp_path)
    monkeypatch.setattr(M, "_guard", lambda: {})
    monkeypatch.setattr(M, "_app", lambda: type("A", (), {"anonymous_allowlist_file": ""})())
    assert M.main(["parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(rep)]) == 0
    assert json.loads((tmp_path / "findings" / "semgrep.baseline.json").read_text())["fingerprints"] == fps
    (tmp_path / "findings" / "semgrep.baseline.json").unlink()
    assert M.main(["parse-semgrep", "--prep", str(clean_manifest(tmp_path)), "--report", str(rep), "--diff-aware"]) == 0
    assert not (tmp_path / "findings" / "semgrep.baseline.json").exists()      # a PR scan is not the backlog
