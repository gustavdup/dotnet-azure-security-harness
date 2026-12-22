"""3.4.0 (G0): the setup.sh command line and the step registry (plan 2.3, 5.1).

Every command and flag parses; a bare run equals "all"; "plan X" equals "X --dry-run"; the flags
removed in 3.4.0 are refused with the replacement named; a step run alone stops with the step to
run first; steps run plan, one yes, then apply and check in order; bare teardown deletes nothing.
Runs against the stub az and gh of test_fix330_F_setup.py."""
import json
import re
import subprocess
from pathlib import Path

import pytest

import test_fix330_F_setup as S

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
QUESTIONS = json.loads((AZURE / "setup-questions.json").read_text())


def run(tmp_path, args, steps=None, cfg_over=None, yes=True):
    """setup.sh in a sandbox; steps: {file name: text} written over steps/ in the sandbox tree."""
    script, cfg, stub, bin_ = S._sandbox(tmp_path, S.SELECTED, ("branch:main",), cfg_over=cfg_over)
    for name, text in (steps or {}).items():
        (script.parent / "steps" / name).write_text(text)
    env = {"PATH": f"{bin_}:/usr/bin:/bin", "HOME": str(tmp_path), "STUB_DIR": str(stub), "STUB_SUB": S.SUB,
           "STUB_TENANT": S.TENANT, "STUB_REPO": S.REPO, "LANG": "C"}
    cmd = ["bash", str(script), "--config", str(cfg)] + (["--yes"] if yes else []) + args
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    calls = [json.loads(x) for x in (stub / "calls.jsonl").read_text().splitlines()] if (stub / "calls.jsonl").exists() else []
    return p, calls


def writes(calls):
    """az calls that change something."""
    verbs = ("create", "delete", "update", "set", "assign", "put", "add", "remove")
    return [c for c in calls if c["tool"] == "az" and any(v in c["argv"][:4] for v in verbs)
            and c["argv"][:2] != ["account", "show"]]


@pytest.mark.parametrize("args, replacement", [
    (["--only", "dashboard"], "setup.sh github-dashboards"),
    (["--only", "missed-run-rules"], "setup.sh github-alerts"),
    (["--teardown"], "setup.sh teardown github|harness|all"),
    (["--add-repo", "o/r"], "setup.sh add-repo o/r"),
    (["--adopt"], "decision D5"),
])
def test_removed_flags_are_refused_with_the_replacement_named(tmp_path, args, replacement):
    p, calls = run(tmp_path, args)
    assert p.returncode == 2, p.stderr
    assert "removed in 3.4.0" in p.stderr and replacement in p.stderr
    assert calls == []


@pytest.mark.parametrize("args, err", [
    (["nonsense"], "unknown command: nonsense"),
    (["core", "extra"], "core takes no argument"),
    (["teardown", "everything"], "teardown takes github, harness or all"),
    (["add-repo", "not-a-repo"], "add-repo takes OWNER/REPO"),
    (["access", "x"], "access takes snapshot or check"),
    (["--rule", "Bad Name"], "--rule takes NAME"),
    (["--snapshot"], "--snapshot takes FILE"),
    (["--wat"], "unknown option: --wat"),
])
def test_bad_arguments_stop_with_status_2(tmp_path, args, err):
    p, calls = run(tmp_path, args)
    assert p.returncode == 2 and err in p.stderr, (p.returncode, p.stderr)
    assert writes(calls) == []


def test_every_new_flag_parses(tmp_path):
    p, _ = run(tmp_path, ["teardown", "--advanced", "--overwrite-drift",
                          "--lower-retention", "--remove-stale-rules", "--keep-github", "--confirm-group", "rg-harness"])
    assert p.returncode == 0, p.stderr


def _normal(text, tmp_path):
    return text.replace(str(tmp_path), "TMP")


def test_bare_run_equals_all(tmp_path):
    order = QUESTIONS["run_order"]
    a, _ = run(tmp_path / "a", ["--dry-run"], steps=fake_steps(order))
    b, _ = run(tmp_path / "b", ["all", "--dry-run"], steps=fake_steps(order))
    assert a.returncode == b.returncode == 0, a.stderr + b.stderr
    assert "Dry run: nothing changed." in a.stdout
    assert _normal(a.stdout, tmp_path / "a") == _normal(b.stdout, tmp_path / "b")


def test_plan_equals_dry_run(tmp_path):
    order = QUESTIONS["run_order"]
    a, ca = run(tmp_path / "a", ["plan"], steps=fake_steps(order))
    b, _ = run(tmp_path / "b", ["--dry-run"], steps=fake_steps(order))
    assert a.returncode == 0, a.stderr
    assert _normal(a.stdout, tmp_path / "a") == _normal(b.stdout, tmp_path / "b")
    assert writes(ca) == []


def test_bare_teardown_deletes_nothing(tmp_path):
    p, calls = run(tmp_path, ["teardown"])
    assert p.returncode == 0, p.stderr
    assert "teardown deletes nothing without a target" in p.stdout
    for t in ("teardown github", "teardown harness", "teardown all"):
        assert t in p.stdout
    assert writes(calls) == []


def _unbuilt():
    built = set()
    for f in (AZURE / "steps").glob("*.sh"):
        built |= set(re.findall(r"^step_([a-z_]+)_apply\(\)", f.read_text(), re.M))
    return [s["id"] for s in QUESTIONS["steps"] if s["kind"] == "step" and s["id"].replace("-", "_") not in built
            ]


def test_an_unbuilt_step_stops_and_changes_nothing(tmp_path):
    """Every step is built in 3.4.0, so the sandbox makes one unbuilt: its file defines no apply."""
    assert _unbuilt() == [], _unbuilt()
    p, calls = run(tmp_path, ["notify"], steps={"notify.sh": 'step_notify_plan() { say "PLAN notify"; }\n'})
    assert p.returncode == 1 and "has no implementation of step" in p.stderr, p.stderr
    assert writes(calls) == []


# A fake step set: each function logs its name, so the order is visible.
FAKE = """
step_{f}_plan() {{ say "PLAN {id}"; }}
step_{f}_apply() {{ say "APPLY {id}"; }}
step_{f}_check() {{ say "CHECK {id}"; }}
"""


def fake_steps(ids, installed=None):
    out = {}
    for s in ids:
        text = FAKE.format(f=s.replace("-", "_"), id=s)
        if installed is not None:
            text += f"step_{s.replace('-', '_')}_installed() {{ {'true' if s in installed else 'false'}; }}\n"
        out[f"{s}.sh"] = text
    return out


def test_a_step_run_alone_stops_with_the_step_to_run_first(tmp_path):
    p, _ = run(tmp_path, ["notify"], steps=fake_steps(["core", "notify"], installed=set()))
    assert p.returncode == 1, p.stdout + p.stderr
    assert "notify needs step core first: harness/azure/setup.sh core" in p.stdout
    assert "APPLY" not in p.stdout


def test_a_step_runs_when_its_needs_are_installed(tmp_path):
    p, _ = run(tmp_path, ["notify"], steps=fake_steps(["core", "notify"], installed={"core"}))
    assert p.returncode == 0, p.stdout + p.stderr
    out = p.stdout
    assert out.index("PLAN notify") < out.index("APPLY notify") < out.index("CHECK notify")
    assert "APPLY core" not in out


def test_all_runs_every_step_in_run_order_after_one_plan(tmp_path):
    order = QUESTIONS["run_order"]
    p, _ = run(tmp_path, [], steps=fake_steps(order))
    assert p.returncode == 0, p.stdout + p.stderr
    plans = [m for m in re.findall(r"^PLAN (\S+)", p.stdout, re.M)]
    applies = [m for m in re.findall(r"^APPLY (\S+)", p.stdout, re.M)]
    assert plans == applies == order
    assert p.stdout.rindex("PLAN ") < p.stdout.index("APPLY ")


def test_all_skips_the_azure_and_entra_steps_with_estate_parts_none(tmp_path):
    order = QUESTIONS["run_order"]
    p, _ = run(tmp_path, ["--dry-run"], steps=fake_steps(order), cfg_over={"ESTATE_PARTS": "none"})
    assert p.returncode == 0, p.stderr
    plans = re.findall(r"^PLAN (\S+)", p.stdout, re.M)
    assert plans == [s for s in order if s not in ("estate-alerts", "estate-dashboard")]   # estate-logs stays (W-4 needs it)
    assert "APPLY" not in p.stdout and "Dry run: nothing changed." in p.stdout


def test_a_refused_line_stops_before_any_apply(tmp_path):
    steps = fake_steps(["core"])
    steps["core.sh"] += 'step_core_plan() { say "PLAN core"; refuse "something is wrong"; }\n'
    p, _ = run(tmp_path, ["core"], steps=steps)
    assert p.returncode == 1 and "REFUSED:" in p.stdout and "something is wrong" in p.stdout
    assert "APPLY core" not in p.stdout
    p, _ = run(tmp_path / "dry", ["plan", "core"], steps=steps)
    assert p.returncode == 3 and "REFUSED:" in p.stdout, "a refused dry run exits 3"


def test_step_files_define_functions_only():
    """A step file is sourced on every run: no command may run at source time."""
    for f in (AZURE / "steps").glob("*.sh"):
        for line in f.read_text().splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("}") or line.startswith((" ", "\t")):
                continue
            assert re.match(r"^[a-z_][a-z0-9_]*\(\) \{|^[A-Z_][A-Z0-9_]*=", s), f"{f.name}: {s}"


def test_every_step_and_command_has_its_file():
    for s in QUESTIONS["steps"]:
        name = "status" if s["id"] in ("doctor", "access") else s["id"]
        assert (AZURE / "steps" / f"{name}.sh").exists(), name


def test_pending_folder_is_gone_at_release():
    """plan 5.2: G10 deletes harness/tests/azure_split_pending before VERSION says 3.4.0."""
    version = (ROOT / "harness" / "VERSION").read_text().strip()
    major, minor = (int(x) for x in version.split(".")[:2])
    if (major, minor) < (3, 4):
        pytest.skip(f"VERSION {version}: the 3.4.0 build is in progress")
    assert not (Path(__file__).parent / "azure_split_pending").exists()


def test_tags_per_part(tmp_path):
    """lib/names.sh tags_cli: every part carries harness-part; estate is the team's."""
    script = f"""
set -euo pipefail
HARNESS_VERSION=3.4.0; STEM=harness-x
die() {{ echo "die: $*"; exit 1; }}
. "{AZURE}/lib/names.sh"
for p in core github estate; do echo "$p: $(tags_cli $p)"; done
"""
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    lines = dict(l.split(": ", 1) for l in p.stdout.strip().splitlines())
    for part in ("core", "github", "estate"):
        assert f"harness-part={part}" in lines[part] and "harness-install=harness-x" in lines[part]
    assert "managed-by=harness-setup" in lines["core"] and "harness-version=3.4.0" in lines["github"]
    assert "managed-by=team" in lines["estate"] and "harness-starter=3.4.0" in lines["estate"]
    assert "harness-version" not in lines["estate"]


def test_a_failing_apply_stops_the_run(tmp_path):
    """set -e holds inside a step: a failed command in apply stops setup (no "a && b || c" in dispatch)."""
    steps = fake_steps(["core"])
    steps["core.sh"] += 'step_core_apply() { say "APPLY core"; false; say "AFTER"; }\n'
    p, _ = run(tmp_path, ["core"], steps=steps)
    assert p.returncode != 0 and "APPLY core" in p.stdout
    assert "AFTER" not in p.stdout and "has no implementation of step" not in p.stderr


def test_all_with_some_steps_unbuilt_stops_and_lists_them(tmp_path):
    """No fallback to the 3.3.1 flow: all needs every step of run_order built."""
    steps = fake_steps(["core"])
    steps["notify.sh"] = 'step_notify_plan() { say "PLAN notify"; }\n'   # no apply: not built
    p, calls = run(tmp_path, ["--dry-run"], steps=steps)
    assert p.returncode == 1 and "has no implementation of step" in p.stderr and "notify" in p.stderr, p.stderr
    assert writes(calls) == [] and "PLAN" not in p.stdout


def test_a_need_without_a_deployment_and_no_installed_function_stops(tmp_path):
    """estate-logs has no deployment: a step that needs it cannot run until step_estate_logs_installed exists."""
    steps = fake_steps(["estate-alerts", "estate-logs"])   # the fake estate-logs defines no _installed
    p, _ = run(tmp_path, ["estate-alerts", "--dry-run"], steps=steps)
    assert p.returncode == 1 and "no deployment and no step_estate_logs_installed" in p.stderr, p.stdout + p.stderr


def test_a_need_defaults_to_its_deployment_record(tmp_path):
    """notify needs core: without step_core_installed the core deployment record decides (stub: not found)."""
    steps = fake_steps(["notify"])
    p, calls = run(tmp_path, ["notify", "--dry-run"], steps=steps)
    shows = [c for c in calls if c["tool"] == "az" and c["argv"][:3] == ["deployment", "group", "show"] and "harness-core" in c["argv"]]
    assert shows, "the core deployment record was not read"


def test_estate_parts_none_skips_only_alerts_and_dashboard(tmp_path):
    order = QUESTIONS["run_order"]
    p, _ = run(tmp_path, ["--dry-run"], steps=fake_steps(order), cfg_over={"ESTATE_PARTS": "none"})
    assert "skipped: estate-alerts, estate-dashboard (ESTATE_PARTS=none)" in p.stdout
    assert "PLAN estate-logs" in p.stdout


def test_fortigate_question_is_part_of_the_first_install(tmp_path):
    order = QUESTIONS["run_order"]
    p, _ = run(tmp_path, [], steps=fake_steps(order), cfg_over={"USES_FORTIGATE": "yes", "FORTIOS_VERSION": "7.4.5",
                                                                  "FORTIGATE_OWNER": "Network team"})
    assert p.returncode == 0, p.stderr
    assert "Next (FortiGate): harness/azure/setup.sh estate-vpn" in p.stdout


def test_tags_json_fails_loudly(tmp_path):
    for setup in ("STEM=harness-x", ""):
        script = f"""
set -euo pipefail
HARNESS_VERSION=3.4.0; {setup}
say() {{ printf '%s\\n' "$*"; }}; die() {{ echo "die: $*" >&2; exit 1; }}
. "{AZURE}/lib/names.sh"
tags_json {"bogus" if setup else "core"}
"""
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert p.returncode != 0 and "{}" not in p.stdout, (setup, p.stdout, p.stderr)


def test_plan_takes_a_command_and_its_target(tmp_path):
    p, _ = run(tmp_path, ["plan", "add-repo", "o/r"])
    assert p.returncode != 2, p.stderr


def test_a_secret_in_the_answers_file_stops(tmp_path):
    p, _ = run(tmp_path, ["teardown"], cfg_over={"TEAMS_WEBHOOK_URL": "x"})
    assert p.returncode == 0   # teardown without a target reads no file
    p, _ = run(tmp_path / "b", ["core", "--dry-run"], steps=fake_steps(["core"]), cfg_over={"TEAMS_WEBHOOK_URL": "x"})
    assert p.returncode == 1 and "TEAMS_WEBHOOK_URL must never be in" in p.stderr


def test_step_scoped_flags_are_refused_elsewhere(tmp_path):
    for argv in (["all", "--rule", "w1-x"], ["core", "--replace"], ["status", "--confirm-group", "rg-harness"],
                 ["core", "--snapshot", "s.json"], ["core", "--keep-github"]):
        p, _ = run(tmp_path / argv[1].strip("-"), argv)
        assert p.returncode == 2 and "applies only to" in p.stderr, (argv, p.stderr)


def test_step_scoped_flags_parse_on_their_command(tmp_path):
    for argv in (["estate-alerts", "--rule", "w1-x"], ["estate-dashboard", "--replace"], ["status", "--snapshot", str(tmp_path / "s.json")]):   # absolute: status writes it (G5)
        p, _ = run(tmp_path / argv[1].strip("-"), argv)
        assert p.returncode != 2, (argv, p.stderr)
