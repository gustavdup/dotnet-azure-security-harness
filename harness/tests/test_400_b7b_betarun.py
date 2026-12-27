"""4.0.0-beta.7, the beta group, PR B: the beta run (harnesslib.betarun).

count: J7 (0 when no beta check is registered) and J8 (the harness repo runs the tree's beta checks, a product
repo its pinned harness's only on the beta channel). run: one container per check with no network, no token,
the tree read only; a crash, a timeout or a missing file is a notice; findings only warn, the new ones are in a
file the pull request changed; nothing is written where the gate's results go; always exit 0. The Docker test at
the end runs the real `docker run` line with the pinned Gitleaks image the self-test jobs already pull."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from harnesslib import betarun as B
from harnesslib import policy as P
from harnesslib import versions as V

HARNESS = Path(__file__).resolve().parents[1]


def _home(tmp_path: Path, betas: dict | None = None) -> Path:
    """A harness folder with the shipped checks.yml and image pins, plus beta fragments {id: runner}."""
    home = tmp_path / "home"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / "checks.yml", home / "config" / "checks.yml")
    shutil.copytree(HARNESS / "images", home / "images")
    for cid, runner in (betas or {}).items():
        d = home / "beta" / "checks.d"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{cid}.yml").write_text(f'id: {cid}\nname: "{cid}"\nowner: "[Security owner]"\nstage: beta\nmode: full\n'
                                      f"added: 2026-12-27\nissue: 1\nrunner: {runner}\n")
    return home


def _module(home: Path, cid: str) -> None:
    d = home / "beta" / "lib" / B.MODULE_PACKAGE
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{B.module_name(cid)}.py").write_text("print('a beta module')\n")


def _repo(tmp_path: Path) -> tuple[Path, str]:
    r = tmp_path / "repo"
    r.mkdir()
    g = ["git", "-C", str(r), "-c", "user.email=t@example.com", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    (r / "old.cs").write_text("class A {}\n")
    subprocess.run(g + ["add", "."], check=True)
    subprocess.run(g + ["commit", "-qm", "base"], check=True)
    (r / "New.cs").write_text("class B {}\n")
    subprocess.run(g + ["add", "."], check=True)
    subprocess.run(g + ["commit", "-qm", "head"], check=True)
    return r, "HEAD^1"


class FakeDocker:
    """Stands in for subprocess.run: records each argv and writes the report the runner's tool would write."""

    def __init__(self, reports: dict | None = None, rc: int = 0, raise_timeout: bool = False):
        self.calls, self.reports, self.rc, self.raise_timeout = [], reports or {}, rc, raise_timeout

    def __call__(self, argv, capture_output=True, timeout=None, **kw):
        if argv[:3] == ["docker", "rm", "-f"]:
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        self.calls.append(argv)
        if self.raise_timeout:
            raise subprocess.TimeoutExpired(argv, timeout)
        out = Path(next(v.split(":")[0] for v in argv if v.endswith(":/out")))
        ep = argv[argv.index("--entrypoint") + 1]
        rep = self.reports.get(ep)
        stdout = b""
        if ep == "python3" and rep is not None:
            (out / "findings.json").write_text(json.dumps(rep))
        elif ep == "semgrep" and rep is not None:
            (out / "semgrep.json").write_text(json.dumps(rep))
        elif ep == "checkov" and rep is not None:
            stdout = json.dumps(rep).encode()
        return subprocess.CompletedProcess(argv, self.rc, stdout, b"")


# ---------------------------------------------------------------- count (J7, J8)


def test_count_is_zero_with_no_beta_check(tmp_path):
    home = _home(tmp_path)
    assert B.count(home, central=True) == (0, "none: no beta check is registered")
    assert B.count(home, central=False, channel="beta")[0] == 0


def test_the_shipped_harness_has_no_beta_check_so_every_repo_counts_zero():
    # This pull request ships the run, never a beta check (plan PR B).
    assert not (HARNESS / "beta").exists()
    assert B.count(HARNESS, central=True)[0] == 0 and B.count(HARNESS, central=False, channel="beta")[0] == 0


def test_count_harness_repo_runs_the_trees_beta_checks(tmp_path):
    home = _home(tmp_path, {"BETA-A": "module", "BETA-B": "semgrep"})
    n, why = B.count(home, central=True)
    assert n == 2 and "BETA-A, BETA-B" in why


def test_count_product_repo_only_on_the_beta_channel(tmp_path):
    home = _home(tmp_path, {"BETA-A": "module"})
    assert B.count(home, central=False, channel="stable") == (
        0, "none: 1 beta check(s) in the harness, but this repo is on the stable channel")
    assert B.count(home, central=False, channel="beta")[0] == 1


def test_count_reads_the_channel_from_the_repos_updates_yml(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-A": "module"})
    repo = tmp_path / "app"
    (repo / ".harness").mkdir(parents=True)
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(repo))
    monkeypatch.setenv("HARNESS_SETTINGS_DIR", ".harness")
    monkeypatch.setenv("HARNESS_CENTRAL", "0")
    assert B.count()[0] == 0                       # no updates.yml: the harness default, stable
    (repo / ".harness" / "updates.yml").write_text("harness_channel: beta\n")
    assert B.count()[0] == 1
    (repo / ".harness" / "updates.yml").write_text("harness_channel: [not, a, channel]\n")
    assert B.count()[0] == 0                       # unreadable: stable, the stricter channel


def test_count_on_a_bad_registry_is_zero_with_the_reason(tmp_path):
    home = _home(tmp_path, {"BETA-A": "module"})
    (home / "beta" / "checks.d" / "BETA-A.yml").write_text("id: BETA-A\nowner: x\nstage: core\n")
    n, why = B.count(home, central=True)
    assert n == 0 and "cannot be read" in why


def test_count_cli_writes_a_number_and_never_fails(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-A": "module"})
    out = tmp_path / "gh-output"
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    assert B.main(["count", "--github-output", str(out)]) == 0
    assert out.read_text() == "count=1\n"
    monkeypatch.setattr(B, "count", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    out.write_text("")
    assert B.main(["count", "--github-output", str(out)]) == 0
    assert out.read_text() == "count=0\n"


# ---------------------------------------------------------------- the container line


def test_docker_line_has_no_network_no_environment_and_a_read_only_tree(tmp_path):
    argv = B.docker_argv("img@sha256:" + "0" * 64, tmp_path / "repo", tmp_path / "beta", tmp_path / "out", "n1",
                         "python3", ["-m", "x"], ("PYTHONPATH=/beta/lib",))
    s = " ".join(argv)
    for want in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--pids-limit 256", "--memory 2g", "--log-driver none", "--pull never", "--rm", "--entrypoint python3"):
        assert want in s, want
    assert f"{(tmp_path / 'repo').resolve()}:/repo:ro" in argv and f"{(tmp_path / 'beta').resolve()}:/beta:ro" in argv
    assert f"{(tmp_path / 'out').resolve()}:/out" in argv
    envs = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert envs == ["HOME=/tmp", "PYTHONPATH=/beta/lib"]
    assert "--env-file" not in argv and "--privileged" not in argv and not any("docker.sock" in a for a in argv)
    assert argv[argv.index("--user") + 1] != "0:0"
    assert argv.index("img@sha256:" + "0" * 64) == len(argv) - 3


def test_plans_for_each_runner_and_what_is_missing(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module", "BETA-S": "semgrep", "BETA-C": "checkov"})
    reg = P.load_registry(home / "config" / "checks.yml")
    root = home / "beta"
    for cid, why in (("BETA-M", "lib/betachecks/beta_m.py"), ("BETA-S", "rules/semgrep/BETA-S/"),
                     ("BETA-C", "rules/checkov/BETA-C/")):
        assert why in B.plan(reg.beta[cid], root)[3]
    _module(home, "BETA-M")
    (root / "rules" / "semgrep" / "BETA-S").mkdir(parents=True)
    (root / "rules" / "semgrep" / "BETA-S" / "r.yml").write_text("rules: []\n")
    (root / "rules" / "checkov" / "BETA-C").mkdir(parents=True)
    (root / "rules" / "checkov" / "BETA-C" / "c.py").write_text('class X:\n    id = "CKV_BETA_7"\n')
    ep, args, env, why = B.plan(reg.beta["BETA-M"], root)
    assert (ep, why, env) == ("python3", "", ())
    assert args == ["-I", "-B", "/beta/lib/betachecks/beta_m.py", "--repo", "/repo", "--out", "/out/findings.json"]
    ep, args, env, why = B.plan(reg.beta["BETA-S"], root)
    assert ep == "semgrep" and "--metrics=off" in args and "/beta/rules/semgrep/BETA-S" in args and env == ()
    ep, args, env, why = B.plan(reg.beta["BETA-C"], root)
    assert ep == "checkov" and args[args.index("--check") + 1] == "CKV_BETA_7" and "--skip-download" in args


def test_each_check_runs_only_its_own_files(tmp_path):
    """S6 (review of #373 and #374): a file added for another check, or a new file next to a module check, is not
    named in this check's container line, and a module check runs one file in isolated mode."""
    home = _home(tmp_path, {"BETA-M": "module", "BETA-N": "module", "BETA-S": "semgrep", "BETA-T": "semgrep",
                            "BETA-C": "checkov", "BETA-D": "checkov"})
    reg = P.load_registry(home / "config" / "checks.yml")
    root = home / "beta"
    _module(home, "BETA-M")
    _module(home, "BETA-N")
    (root / "lib" / "betachecks" / "helper.py").write_text("X = 1\n")
    for runner, ids, name, body in (("semgrep", ("BETA-S", "BETA-T"), "r.yml", "rules: []\n"),
                                    ("checkov", ("BETA-C", "BETA-D"), "c.py", 'class X:\n    id = "CKV_{}"\n')):
        for cid in ids:
            d = root / "rules" / runner / cid
            d.mkdir(parents=True)
            (d / name).write_text(body.format(cid.replace("-", "_")))
    (root / "rules" / "semgrep" / "BETA-T" / "extra.yml").write_text("rules: []\n")
    (root / "rules" / "checkov" / "BETA-D" / "extra.py").write_text('class Y:\n    id = "CKV_BETA_C"\n')
    for cid, mine in (("BETA-M", "/beta/lib/betachecks/beta_m.py"), ("BETA-S", "/beta/rules/semgrep/BETA-S"),
                      ("BETA-C", "/beta/rules/checkov/BETA-C")):
        _ep, args, env, why = B.plan(reg.beta[cid], root)
        named = [a for a in args if a.startswith("/beta")]
        assert why == "" and named == [mine] and env == (), (cid, args)
    args = B.plan(reg.beta["BETA-C"], root)[1]
    assert args[args.index("--check") + 1] == "CKV_BETA_C"


def test_a_module_check_cannot_import_another_beta_file(tmp_path):
    """-I keeps the script's folder and PYTHONPATH off sys.path: a sibling file never runs (the host Python
    stands in for the pinned image's; the flags are the ones plan() gives)."""
    lib = tmp_path / "beta" / "lib" / "betachecks"
    lib.mkdir(parents=True)
    (lib / "helper.py").write_text("raise SystemExit('SIBLING_RAN')\n")
    (lib / "beta_m.py").write_text("try:\n    import helper\nexcept ImportError:\n    print('ISOLATED')\n")
    flags = [a for a in B.plan(type("C", (), {"runner": "module", "id": "BETA-M"})(), tmp_path / "beta")[1] if a.startswith("-")][:2]
    assert flags == ["-I", "-B"]
    env = dict(os.environ, PYTHONPATH=str(lib), PYTHONSTARTUP=str(lib / "helper.py"))
    p = subprocess.run([sys.executable, *flags, str(lib / "beta_m.py")], env=env, cwd=str(lib), capture_output=True, text=True)
    assert p.stdout.strip() == "ISOLATED" and "SIBLING_RAN" not in p.stdout + p.stderr


def test_a_linked_rule_folder_or_module_is_missing(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module", "BETA-S": "semgrep"})
    reg = P.load_registry(home / "config" / "checks.yml")
    root, elsewhere = home / "beta", tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "r.yml").write_text("rules: []\n")
    (elsewhere / "m.py").write_text("print(1)\n")
    (root / "rules" / "semgrep").mkdir(parents=True)
    (root / "rules" / "semgrep" / "BETA-S").symlink_to(elsewhere)
    (root / "lib").mkdir(parents=True)
    (root / "lib" / "betachecks").symlink_to(elsewhere)
    (elsewhere / "beta_m.py").write_text("print(1)\n")
    assert "rules/semgrep/BETA-S/" in B.plan(reg.beta["BETA-S"], root)[3]
    assert "lib/betachecks/beta_m.py" in B.plan(reg.beta["BETA-M"], root)[3]


def test_output_folders_are_removed_after_each_check(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module", "BETA-C": "checkov"})
    _module(home, "BETA-M")
    d = home / "beta" / "rules" / "checkov" / "BETA-C"
    d.mkdir(parents=True)
    (d / "c.py").write_text('class X:\n    id = "CKV_BETA_1"\n')
    repo, base = _repo(tmp_path)
    work = tmp_path / "work"
    res = B.run(repo, work, base, home, central=True,
                runner=FakeDocker({"python3": {"findings": [{"file": "New.cs", "line": 1, "message": "m"}]}, "checkov": {}}))
    assert [r.status for r in res] == ["ran", "ran"] and res[1].findings and list(work.iterdir()) == []
    res = B.run(repo, work, base, home, central=True, runner=FakeDocker(raise_timeout=True))
    assert [r.status for r in res] == ["timed_out", "timed_out"] and list(work.iterdir()) == []


def test_a_beta_check_with_no_recorded_source_is_missing(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-M": "module"})
    _module(home, "BETA-M")
    repo, base = _repo(tmp_path)
    real = P.load_registry

    def no_source(path):
        reg = real(path)
        reg.sources.pop("BETA-M", None)
        return reg
    monkeypatch.setattr(P, "load_registry", no_source)
    docker = FakeDocker()
    res = B.run(repo, tmp_path / "work", base, home, central=True, runner=docker)
    assert [(r.status, r.detail) for r in res] == [("missing", "the registry does not say where this beta check is")]
    assert docker.calls == []


def test_a_checkov_folder_is_copied_with_the_init_file_checkov_needs(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "c.py").write_text("x = 1\n")
    (src / "notes.txt").write_text("not copied\n")
    (src / "__init__.py").write_text("import os  # replaced by an empty file\n")
    root = B.checkov_root(src, tmp_path / "dest", "BETA-C")
    d = root / "rules" / "checkov" / "BETA-C"
    assert sorted(p.name for p in d.iterdir()) == ["__init__.py", "c.py"] and (d / "__init__.py").read_text() == ""


def test_image_for_takes_the_mirror_only_with_the_pinned_digest(tmp_path, monkeypatch):
    pins = V.image_pins(HARNESS / "images")
    pin = pins["SEMGREP_IMAGE"]
    monkeypatch.delenv("SEMGREP_IMAGE", raising=False)
    assert B.image_for("semgrep", HARNESS) == pin
    monkeypatch.setenv("SEMGREP_IMAGE", "ghcr.io/example-owner/h/scanners/semgrep:x@" + pin.rsplit("@", 1)[1])
    assert B.image_for("semgrep", HARNESS).startswith("ghcr.io/example-owner/")
    monkeypatch.setenv("SEMGREP_IMAGE", "ghcr.io/example-owner/other:x@sha256:" + "1" * 64)
    assert B.image_for("semgrep", HARNESS) == pin
    assert B.image_for("module", HARNESS) == pins["EGRESS_PROXY_IMAGE"] and B.image_for("checkov", HARNESS) == pins["CHECKOV_IMAGE"]


def test_the_beta_job_pulls_exactly_the_runner_images():
    assert set(V.JOB_IMAGES["beta"]) == set(B.IMAGES.values())
    assert all((HARNESS / "images" / t / "Dockerfile").is_file() for t in B.IMAGES.values())


# ---------------------------------------------------------------- the run


def test_run_reads_findings_and_new_means_a_file_the_pull_request_changed(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module"})
    _module(home, "BETA-M")
    repo, base = _repo(tmp_path)
    fake = FakeDocker({"python3": {"findings": [{"file": "New.cs", "line": 1, "message": "new one"},
                                                {"file": "old.cs", "line": 1, "message": "old one"},
                                                {"file": "../etc/passwd", "line": 1, "message": "outside"},
                                                {"file": "/repo/New.cs", "line": "x", "message": "again"}]}})
    res = B.run(repo, tmp_path / "work", base, home, central=True, runner=fake)
    assert [(r.id, r.status) for r in res] == [("BETA-M", "ran")]
    assert [f["file"] for f in res[0].findings] == ["New.cs", "old.cs", "New.cs"]
    assert [(f["file"], f["line"]) for f in res[0].new] == [("New.cs", 1), ("New.cs", 0)]
    assert len(fake.calls) == 1 and "--network" in fake.calls[0]


def test_a_crash_a_timeout_and_a_missing_file_are_notices_never_a_failure(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module", "BETA-N": "module"})
    _module(home, "BETA-M")                        # BETA-N has no module file
    repo, base = _repo(tmp_path)
    res = B.run(repo, tmp_path / "w1", base, home, central=True, runner=FakeDocker({}, rc=2))
    assert [(r.id, r.status) for r in res] == [("BETA-M", "crashed"), ("BETA-N", "missing")]
    res = B.run(repo, tmp_path / "w2", base, home, central=True, runner=FakeDocker(raise_timeout=True))
    assert res[0].status == "timed_out"
    note = B.annotations(res)
    assert any(x.startswith("::notice title=Beta check BETA-M::timed_out") for x in note)


def test_the_run_budget_skips_what_is_left(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module"})
    _module(home, "BETA-M")
    repo, base = _repo(tmp_path)
    res = B.run(repo, tmp_path / "w", base, home, central=True, runner=FakeDocker({}), budget=5)
    assert [(r.id, r.status) for r in res] == [("BETA-M", "skipped")]


def test_a_product_repo_on_stable_starts_no_container(tmp_path):
    home = _home(tmp_path, {"BETA-M": "module"})
    _module(home, "BETA-M")
    repo, base = _repo(tmp_path)
    fake = FakeDocker({"python3": {"findings": []}})
    assert B.run(repo, tmp_path / "w", base, home, central=False, channel="stable", runner=fake) == []
    assert fake.calls == []


def test_semgrep_and_checkov_reports_are_read(tmp_path):
    out = tmp_path / "o"
    out.mkdir()
    (out / "semgrep.json").write_text(json.dumps({"results": [
        {"path": "/repo/src/A.cs", "start": {"line": 4}, "extra": {"message": "m"}, "check_id": "a.b.rule-1"}]}))
    assert B.parse("semgrep", out, b"") == [{"file": "src/A.cs", "line": 4, "message": "m", "rule": "rule-1"}]
    ck = [{"results": {"failed_checks": [{"file_path": "/Dockerfile", "file_line_range": [1, 1],
                                           "check_name": "n", "check_id": "CKV_BETA_1"}]}},
          {"passed": 0, "failed": 0}]
    assert B.parse("checkov", out, json.dumps(ck).encode()) == [
        {"file": "Dockerfile", "line": 1, "message": "n", "rule": "CKV_BETA_1"}]
    with pytest.raises(ValueError):
        B.parse("module", out, b"")


def test_findings_text_cannot_start_a_workflow_command_or_break_the_table():
    r = B.Result("BETA-M", "module", findings=[], new=[
        {"file": "a,b:c.cs", "line": 3, "message": "x\n::add-mask::y\r%0A|<b>`", "rule": ""}])
    lines = B.annotations([r])
    assert len(lines) == 1 and lines[0].startswith("::warning file=a%2Cb%3Ac.cs,line=3,title=Beta check BETA-M::")
    assert "\n" not in lines[0] and "\r" not in lines[0]
    md = B.summary([r])
    assert "::add-mask::" in md and "\n::add-mask" not in md and "\\|&lt;b&gt;\\`" in md and "<b>" not in md
    # S1 (review of #374): links, images, mentions and bare URLs in a finding stay text (mdsafe).
    r.new = [{"file": "a.cs", "line": 1, "rule": "",
              "message": "see [here](https://e.example/x) ![i](https://e.example/i.png) @someone https://e.example/y"}]
    md = B.summary([r])
    assert "[here](" not in md and "![i](" not in md and "@someone" not in md and "https://e" not in md
    assert "\\[here\\]" in md and "@\u200bsomeone" in md


def test_the_run_writes_nothing_where_the_gate_results_go(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-M": "module"})
    _module(home, "BETA-M")
    repo, base = _repo(tmp_path)
    results = tmp_path / "harness-out" / "results"
    results.mkdir(parents=True)
    monkeypatch.setenv("HARNESS_RESULTS_DIR", str(results))
    B.run(repo, tmp_path / "work", base, home, central=True,
          runner=FakeDocker({"python3": {"findings": [{"file": "New.cs", "line": 1, "message": "m"}]}}))
    assert list(results.iterdir()) == []


def test_run_cli_writes_the_artifact_and_summary_and_exits_zero(tmp_path, monkeypatch):
    home = _home(tmp_path, {"BETA-M": "module"})
    repo, base = _repo(tmp_path)
    monkeypatch.setenv("HARNESS_HOME", str(home))
    monkeypatch.setenv("HARNESS_CENTRAL", "1")
    summary = tmp_path / "summary.md"
    assert B.main(["run", "--repo", str(repo), "--out", str(tmp_path / "o"), "--base-ref", base,
                   "--summary", str(summary)]) == 0
    doc = json.loads((tmp_path / "o" / "beta-results.json").read_text())
    assert doc["never_a_verdict"] is True and doc["checks"][0]["status"] == "missing"
    assert summary.read_text().startswith("### Beta checks (beta): warnings only")
    monkeypatch.setattr(B, "run", lambda *a, **k: 1 / 0)
    assert B.main(["run", "--repo", str(repo), "--out", str(tmp_path / "o2")]) == 0


# ---------------------------------------------------------------- the sandbox, for real (Docker)


def _gitleaks():
    import test_400_fxr10_s as S
    return S._gitleaks_image(), S._docker_ok()


@pytest.mark.skipif(not _gitleaks()[1], reason="no Docker (the pinned Gitleaks image)")
def test_the_container_has_no_network_no_token_and_a_read_only_tree(tmp_path, monkeypatch):
    image = _gitleaks()[0]
    repo, beta, out = tmp_path / "repo", tmp_path / "beta", tmp_path / "out"
    for d in (repo, beta, out):
        d.mkdir()
    (repo / "a.txt").write_text("tree\n")
    if os.getuid() == 0:
        os.chown(out, 65534, 65534)   # the container's user (scan_user)
        os.chmod(out, 0o700)
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_fake_for_test")
    monkeypatch.setenv("GH_TOKEN", "ghs_fake_for_test")
    monkeypatch.setenv("ACTIONS_RUNTIME_TOKEN", "fake_runtime_token")
    script = ("env; "
              "if wget -q -T 5 -O /dev/null http://1.1.1.1/ 2>/dev/null; then echo NET_OPEN; else echo NET_CLOSED; fi; "
              "if nc -z -w 3 1.1.1.1 443 2>/dev/null; then echo TCP_OPEN; else echo TCP_CLOSED; fi; "
              "if echo x > /repo/new.txt 2>/dev/null; then echo REPO_WRITABLE; else echo REPO_READ_ONLY; fi; "
              "if echo x > /beta/new.txt 2>/dev/null; then echo BETA_WRITABLE; else echo BETA_READ_ONLY; fi; "
              "if echo x > /etc/x 2>/dev/null; then echo ROOT_WRITABLE; else echo ROOT_READ_ONLY; fi; "
              "echo ok > /out/r.txt && echo OUT_WRITABLE; "
              "ls /var/run/docker.sock /run/docker.sock 2>/dev/null || echo NO_SOCKET; id -u")
    argv = B.docker_argv(image, repo, beta, out, "harness-beta-test-" + os.urandom(4).hex(), "sh", ["-c", script])
    p = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-400:]
    s = p.stdout
    for want in ("NET_CLOSED", "TCP_CLOSED", "REPO_READ_ONLY", "BETA_READ_ONLY", "ROOT_READ_ONLY", "OUT_WRITABLE", "NO_SOCKET"):
        assert want in s, (want, s[-600:])
    assert "ghs_fake_for_test" not in s and "fake_runtime_token" not in s and "TOKEN" not in s
    assert s.strip().splitlines()[-1] != "0"       # never root
    assert not (repo / "new.txt").exists() and (out / "r.txt").read_text() == "ok\n"
