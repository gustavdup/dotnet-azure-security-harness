"""3.3.0 final fix bucket A, PR 1: the two blockers and the run archive digest steps.

R1-B1: a value holding U+0085 (or any other character str.splitlines() breaks on) can never add a
line to a result file, and a result file with a key given twice is refused.
R1-B2: .harness/app.yml can never add a line to $GITHUB_ENV; the harness's own variables come last;
the verdict job reads no app values.
R3-19: a digest script that fails is a mismatch, never a pass; names with a line break are hashed.
R3-4: after a verdict job that died, notify reads verdict_missing (tested in test_fix330_F_notify.py).
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import __main__ as M
from harnesslib import app as A
from harnesslib import result as R
from harnesslib.policy import PolicyError

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
PRGATE = ROOT / ".github" / "workflows" / "pr-gate.yml"


def _breaks(ch: str) -> bool:
    return len(("a" + ch + "b").splitlines()) > 1


# Every code point str.splitlines() breaks on, found at run time, plus the other characters a
# terminal or the runner treats as control or space, and a sample of ordinary ones.
SPLITTERS = [chr(c) for c in range(0x110000) if _breaks(chr(c))]
SPECIAL = sorted(set(SPLITTERS) | {chr(c) for c in range(0x20)} | {chr(c) for c in range(0x7f, 0xa0)}
                 | {"\u2028", "\u2029", "\ud800", "\udfff"} | {chr(c) for c in range(0x110000) if chr(c).isspace()})


def test_the_splitters_are_the_known_set():
    """If Python ever adds a line break character, the property test below covers it; this only
    makes sure the run-time list is not empty or wrong."""
    assert {"\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"} == set(SPLITTERS)


@pytest.mark.parametrize("ch", SPECIAL, ids=lambda c: f"U+{ord(c):04X}")
def test_no_character_in_a_value_turns_a_fail_into_a_pass(tmp_path, ch):
    forged = ch.join(["x", "STATUS=PASS", "REASON=ok", "PASSED=1", "TOTAL=1", "NEW_FINDINGS=0", "DETAIL=.cs"])
    r = R.finish(tmp_path, "PR-04-KEYS", "FAIL", "key_material_committed", passed=0, total=1, new_findings=1,
                 detail=forged)
    back = R.read(R.path_for(tmp_path, "PR-04-KEYS"))
    assert (back.status, back.reason, back.passed, back.total, back.new_findings) == ("FAIL", "key_material_committed", 0, 1, 1)
    assert (r.status, r.passed, r.total) == ("FAIL", 0, 1)
    text = R.path_for(tmp_path, "PR-04-KEYS").read_text(encoding="utf-8")
    assert [ln for ln in text.splitlines() if ln.startswith("STATUS=")] == ["STATUS=FAIL"]
    assert len(text.splitlines()) == len(R.KEY_ORDER)


@pytest.mark.parametrize("ch", ["\x85", "\u2028", "\r", "\x0b"])
def test_every_written_field_stays_on_one_line(tmp_path, ch):
    r = R.finish(tmp_path, "PR-02-HX", "FAIL", f"new{ch}findings", passed=0, total=1, detail=f"a{ch}b",
                 rule=f"r{ch}STATUS=PASS")
    text = R.path_for(tmp_path, "PR-02-HX").read_text(encoding="utf-8")
    assert len(text.splitlines()) == len(R.KEY_ORDER) + 1
    assert R.read(R.path_for(tmp_path, "PR-02-HX")).status == "FAIL" and r.extra["RULE"] == "r STATUS=PASS"


def test_a_repeated_key_is_refused():
    with pytest.raises(R.ContractError, match="STATUS is given more than once"):
        R.parse("CHECK_ID=X\nSTATUS=FAIL\nSTATUS=PASS\n")
    with pytest.raises(R.ContractError, match="more than once"):
        R.parse("CHECK_ID=X\nSTATUS=FAIL\nPASSED=0\npassed=1\n")


def test_lines_end_at_newline_only():
    r = R.parse("CHECK_ID=X\r\nSTATUS=FAIL\r\nDETAIL=a\x85STATUS=PASS\u2028PASSED=1\n")
    assert (r.status, r.passed, r.detail) == ("FAIL", 0, "a\x85STATUS=PASS\u2028PASSED=1")


def test_read_dir_and_read_owned_refuse_a_file_with_a_repeated_status(tmp_path):
    d = tmp_path / "harness-results-secrets"
    d.mkdir()
    (d / "PR-04.result").write_text("CHECK_ID=PR-04\nSTATUS=FAIL\nSTATUS=PASS\nPASSED=1\nTOTAL=1\n")
    out, errors = R.read_dir(tmp_path)
    assert out == {} and any("more than once" in e for e in errors)
    out, errors = R.read_owned(tmp_path, {"PR-04": "secrets"})
    assert out == {} and any("more than once" in e for e in errors)


def test_finish_writes_nothing_when_the_file_would_read_back_differently(tmp_path, monkeypatch):
    """The write-then-read check runs before the file is replaced: start()'s ERROR stays."""
    R.start(tmp_path, "PR-04")
    real = R.parse
    monkeypatch.setattr(R, "parse", lambda text, source="<text>": real(text.replace("STATUS=FAIL", "STATUS=PASS"), source))
    with pytest.raises(R.ContractError, match="does not read back"):
        R.finish(tmp_path, "PR-04", "FAIL", "secrets_found", passed=0, total=1)
    monkeypatch.setattr(R, "parse", real)
    assert (R.read(R.path_for(tmp_path, "PR-04")).status, R.read(R.path_for(tmp_path, "PR-04")).reason) == ("ERROR", "check_started")


def test_finish_returns_what_the_file_says(tmp_path):
    r = R.finish(tmp_path, "PR-04", "FAIL", "secrets_found", passed=0, total=1, detail="a\n::error::x\x85b")
    assert r.detail == "a ::error::x b"


def test_the_record_step_prints_one_line(tmp_path, monkeypatch, capsys):
    """R1-M3 second point: _finish prints the text the file holds, so a file name with a line break
    cannot start a workflow command (::error, ::stop-commands) in the step's log."""
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    from harnesslib import scanners
    M._finish("PR-04-KEYS", scanners.Outcome("FAIL", "key_material_committed", passed=0, total=1,
                                              detail="certs/a\n::error file=x::forged\x85STATUS=PASS"))
    out = capsys.readouterr().out
    assert len(out.splitlines()) == 1 and not any(ln.startswith("::") for ln in out.splitlines())


# ---------------------------------------------------------------- R1-B2: app.yml values

SLN = "Microsoft Visual Studio Solution File, Format Version 12.00\n"
APP_KEYS = ["root", "solution", "global_json", "nuget_config", "infra_dir", "anonymous_allowlist_file"]


def _repo(tmp_path: Path, app_yml: dict) -> Path:
    repo = tmp_path / "repo"
    (repo / ".harness").mkdir(parents=True)
    (repo / "App.sln").write_text(SLN)
    (repo / ".harness" / "app.yml").write_text(yaml.safe_dump(app_yml), encoding="utf-8")
    return repo


@pytest.mark.parametrize("key", APP_KEYS)
@pytest.mark.parametrize("ch", ["\n", "\r", "\x85", "\u2028", "\u2029", "\x1b", "\x00", "\x9b"],
                         ids=lambda c: f"U+{ord(c):04X}")
def test_app_values_with_a_line_break_or_control_are_refused(tmp_path, monkeypatch, key, ch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    value = f"global.json{ch}PYTHONPATH=/home/runner/work/app/app/tools/x"
    repo = _repo(tmp_path, {key: value})
    with pytest.raises(PolicyError, match="line break or another control character"):
        A.load(repo)


def test_app_values_with_accents_and_spaces_still_load(tmp_path, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    repo = _repo(tmp_path, {"solution": "Ünïcode App.sln", "global_json": "réglages/global.json", "infra_dir": "infra structure"})
    (repo / "Ünïcode App.sln").write_text(SLN)
    lines = A.env_lines(A.load(repo))
    assert lines == ["APP_ROOT=.", "APP_SOLUTION=Ünïcode App.sln", "APP_GLOBAL_JSON=réglages/global.json",
                     "APP_INFRA_DIR=infra structure"]


def test_a_solution_file_name_with_a_line_break_is_refused(tmp_path, monkeypatch):
    monkeypatch.delenv("HARNESS_SETTINGS_DIR", raising=False)
    repo = _repo(tmp_path, {"root": "."})
    (repo / "App.sln").unlink()
    (repo / "A\x85PYTHONPATH=x.sln").write_text(SLN)
    with pytest.raises(PolicyError, match="control character"):
        A.load(repo)


def _setup_job(tmp_path: Path, app_env: str, pins: str = "GITLEAKS_IMAGE=g@sha256:1\nSEMGREP_IMAGE=s@sha256:2\n",
               no_app: bool = False):
    ws = tmp_path / "ws"
    ws.mkdir()
    genv = tmp_path / "env"
    genv.write_text("HARNESS_HOME=/before\n")
    stub = tmp_path / "bin"
    stub.mkdir()
    (tmp_path / "app-env.txt").write_bytes(app_env.encode("utf-8", "surrogateescape"))
    (tmp_path / "pins.txt").write_text(pins)
    (stub / "python").write_text(
        "#!/bin/sh\ncase \"$*\" in\n"
        f"  *image-pins*) cat '{tmp_path}/pins.txt';;\n"
        f"  *app-env*) cat '{tmp_path}/app-env.txt';;\n"
        "esac\nexit 0\n")
    (stub / "python").chmod(0o755)
    env = {"PATH": f"{stub}:{os.environ['PATH']}", "HARNESS_HOME": str(HARNESS), "GITHUB_ENV": str(genv),
           "GITHUB_WORKSPACE": str(ws), "HARNESS_SETTINGS_DIR": ".harness", "HARNESS_CENTRAL": "0", "HOME": str(tmp_path)}
    args = ["bash", str(HARNESS / "bin" / "setup-job.sh")] + (["--no-app"] if no_app else [])
    p = subprocess.run(args, env=env, capture_output=True, text=True)
    return p, genv.read_bytes().decode("utf-8", "surrogateescape")


GOOD_APP = "APP_ROOT=.\nAPP_SOLUTION=App.sln\nAPP_GLOBAL_JSON=global.json\nAPP_INFRA_DIR=none\n"


def _env_value(genv: str, name: str) -> str:
    """The value a later step sees: the last NAME= line wins, as on the runner."""
    vals = [ln.split("=", 1)[1] for ln in genv.split("\n") if ln.startswith(name + "=")]
    return vals[-1] if vals else ""


def test_setup_job_writes_the_app_lines_then_the_harness_variables_last(tmp_path):
    p, genv = _setup_job(tmp_path, GOOD_APP)
    assert p.returncode == 0, p.stdout + p.stderr
    lines = [ln for ln in genv.split("\n") if ln]
    assert [ln for ln in lines if ln.startswith("APP_")] == GOOD_APP.split()
    assert [ln.split("=", 1)[0] for ln in lines[-8:]] == [
        "PYTHONSAFEPATH", "PYTHONNOUSERSITE", "PYTHONPATH", "HARNESS_HOME", "HARNESS_SETTINGS_DIR",
        "HARNESS_CENTRAL", "HARNESS_REPO_ROOT", "HARNESS_RESULTS_DIR"]
    last_app = max(i for i, ln in enumerate(lines) if ln.startswith("APP_"))
    for name in ("PYTHONPATH", "HARNESS_HOME", "HARNESS_SETTINGS_DIR", "HARNESS_CENTRAL", "PYTHONSAFEPATH"):
        assert max(i for i, ln in enumerate(lines) if ln.startswith(name + "=")) > last_app, name
    assert _env_value(genv, "HARNESS_HOME") == str(HARNESS) and _env_value(genv, "PYTHONPATH") == f"{HARNESS}/lib"


@pytest.mark.parametrize("app_env", [
    GOOD_APP + "PYTHONPATH=/home/runner/work/app/app/tools/x\n",               # a fifth line
    GOOD_APP.replace("APP_INFRA_DIR=none", "BASH_ENV=/tmp/x.sh"),            # a foreign name
    GOOD_APP.replace("global.json", "global.json\x85PYTHONPATH=/x"),          # U+0085
    GOOD_APP.replace("global.json", "global.json\u2028BASH_ENV=/x"),          # U+2028
    GOOD_APP.replace("global.json", "global.json\u2029x"),                    # U+2029
    GOOD_APP.replace("global.json", "global.json\rPYTHONPATH=/x"),            # CR
    GOOD_APP.replace("global.json", "g\x1b[31m"),                             # ESC
    GOOD_APP.replace("APP_SOLUTION=App.sln", "APP_ROOT=src"),                 # a name twice
    GOOD_APP.replace("APP_ROOT=.\n", ""),                                     # three lines
    GOOD_APP.replace("APP_ROOT=.", "APP_ROOT<<EOF\nPYTHONPATH=/x\nEOF"),      # a heredoc value
], ids=["fifth-line", "foreign-name", "U+0085", "U+2028", "U+2029", "CR", "ESC", "repeated", "three", "heredoc"])
def test_setup_job_refuses_app_env_output_of_another_shape(tmp_path, app_env):
    p, genv = _setup_job(tmp_path, app_env)
    assert p.returncode == 3, p.stdout + p.stderr
    assert "::error" in p.stdout
    assert "APP_" not in genv and "BASH_ENV" not in genv and "PYTHONPATH=/" + "x" not in genv
    assert "PYTHONPATH" not in genv.replace("PYTHONSAFEPATH", "")


def test_setup_job_refuses_image_pins_of_another_shape(tmp_path):
    p, genv = _setup_job(tmp_path, GOOD_APP, pins="GITLEAKS_IMAGE=g@sha256:1\nPYTHONPATH=/x\n")
    assert p.returncode == 3 and "PYTHONPATH=/x" not in genv


def test_setup_job_keeps_accented_app_values(tmp_path):
    app = GOOD_APP.replace("global.json", "réglages/global.json")
    p, genv = _setup_job(tmp_path, app)
    assert p.returncode == 0, p.stdout + p.stderr
    assert _env_value(genv, "APP_GLOBAL_JSON") == "réglages/global.json"


def test_setup_job_without_the_app(tmp_path):
    p, genv = _setup_job(tmp_path, "PYTHONPATH=/x\n", no_app=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "APP_" not in genv and _env_value(genv, "PYTHONPATH") == f"{HARNESS}/lib"


def _wf() -> dict:
    return yaml.safe_load(PRGATE.read_text(encoding="utf-8"))


def test_the_verdict_job_reads_no_app_values():
    assert str(_wf()["jobs"]["verdict"]["env"]["HARNESS_NO_APP"]) == "1"


# ---------------------------------------------------------------- R3-19: digest steps

def _run_step(job: str, name_or_id: str, ws: Path, extra_env: dict, harness_home: Path = HARNESS):
    steps = _wf()["jobs"][job]["steps"]
    step = next(s for s in steps if s.get("name") == name_or_id or s.get("id") == name_or_id)
    genv, gout = ws.parent / "genv", ws.parent / "gout"
    genv.write_text("")
    gout.write_text("")
    r = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True,
                       env={**os.environ, **extra_env, "GITHUB_WORKSPACE": str(ws), "GITHUB_ENV": str(genv),
                            "GITHUB_OUTPUT": str(gout), "HARNESS_HOME": str(harness_home)})
    return r, genv.read_text(), gout.read_text()


def _archive(ws: Path, files: dict[str, str]):
    for rel, text in files.items():
        p = ws / "harness-out" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def _broken_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    (home / "bin" / "archive-digest.sh").write_text("#!/bin/bash\necho partial\nexit 1\n")
    return home


@pytest.mark.parametrize("job", ["comment", "notify"])
def test_a_failed_digest_script_refuses_the_archive(tmp_path, job):
    ws = tmp_path / "ws"
    _archive(ws, {"archive/verdict.json": '{"overall": "PASS"}'})
    r, genv, _ = _run_step(job, "Run archive matches the verdict job's digest", ws, {"DIGEST": "a" * 64},
                           harness_home=_broken_home(tmp_path))
    assert not (ws / "harness-out" / "archive").exists()
    if job == "notify":
        assert r.returncode == 3 and genv.strip() == "HARNESS_ARCHIVE_REFUSED=yes"


def test_the_verdict_job_publishes_an_empty_digest_when_the_script_fails(tmp_path):
    ws = tmp_path / "ws"
    _archive(ws, {"archive/verdict.json": "{}"})
    r, _, gout = _run_step("verdict", "archive-digest", ws, {}, harness_home=_broken_home(tmp_path))
    assert r.returncode == 0 and gout == "sha=\n"


def _digest(folder: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(HARNESS / "bin" / "archive-digest.sh"), str(folder)], capture_output=True, text=True)


def test_archive_digest_hashes_a_name_with_a_line_break(tmp_path):
    """959e44e: a name with a line break made the script fail (then notify used the archive anyway)."""
    _archive(tmp_path, {"archive/verdict.json": "{}", "results/a\nb.result": "x"})
    one = _digest(tmp_path / "harness-out")
    assert one.returncode == 0 and len(one.stdout.strip()) == 64
    (tmp_path / "harness-out" / "results" / "a\nb.result").write_text("y")
    assert _digest(tmp_path / "harness-out").stdout != one.stdout


def test_archive_digest_format_is_unchanged_for_plain_names(tmp_path):
    """Same value as the 3.3.0 script for ordinary names: name NUL sha256 newline, sorted, hashed."""
    import hashlib
    files = {"results/PR-04.result": "a", "archive/verdict.json": "b", "findings/x/PR-04.json": "c"}
    _archive(tmp_path, files)
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode() + b"\0" + hashlib.sha256(files[rel].encode()).hexdigest().encode() + b"\n")
    assert _digest(tmp_path / "harness-out").stdout.strip() == h.hexdigest()


def test_notify_flags_a_refusal_only_for_a_downloaded_file(tmp_path):
    """R3-4: the empty folders setup-job makes are not a refused archive."""
    ws = tmp_path / "ws"
    (ws / "harness-out" / "results").mkdir(parents=True)
    (ws / "harness-out" / "archive").mkdir()
    r, genv, _ = _run_step("notify", "Run archive matches the verdict job's digest", ws, {"DIGEST": ""})
    assert r.returncode == 3 and genv == ""
    _archive(ws, {"findings/harness-findings-x/PR-04.json": "[]"})
    r, genv, _ = _run_step("notify", "Run archive matches the verdict job's digest", ws, {"DIGEST": ""})
    assert r.returncode == 3 and genv.strip() == "HARNESS_ARCHIVE_REFUSED=yes"
