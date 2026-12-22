"""3.4.0 Part B: the scheduled jobs split by scope (plan section 8). The per-repo jobs are named by
what they do (repo-nightly.yml, repo-watch.yml; D18 reversed on 21 Dec, nothing deployed yet) and lose every estate check and Azure read; the
three estate jobs run only in the harness repo (estate-github.yml, estate-azure.yml,
estate-watch.yml), and only estate-azure.yml's checks job holds the read-only Azure identity (D20).
The step scripts are run as scripts where they decide something (no substring checks on `if:`)."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"
TPL = ROOT / "harness" / "templates"
BASH = shutil.which("bash")

ESTATE = ("estate-github.yml", "estate-azure.yml", "estate-watch.yml")
REPO_JOBS = ("repo-nightly.yml", "repo-watch.yml")
CRON = {"estate-github.yml": "53 0 * * *", "estate-azure.yml": "23 1 * * *", "estate-watch.yml": "47 */4 * * *"}
SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _load(name: str) -> dict:
    return yaml.safe_load((WF / name).read_text(encoding="utf-8"))   # anchors resolved


def _on(wf: dict) -> dict:
    return wf.get("on", wf.get(True))   # PyYAML reads the bare key `on` as True


def _steps(name: str, job: str) -> list[dict]:
    return _load(name)["jobs"][job]["steps"]


def _step(name: str, job: str, *, sid: str = None, prefix: str = None) -> dict:
    return next(s for s in _steps(name, job)
                if (sid and s.get("id") == sid) or (prefix and str(s.get("name", "")).startswith(prefix)))


def _all_steps(name: str):
    for jid, job in _load(name)["jobs"].items():
        for s in job.get("steps") or []:
            yield jid, s


# --------------------------------------------------------------------------- triggers and layout


@pytest.mark.parametrize("name", ESTATE)
def test_estate_workflows_run_on_their_schedule_and_by_hand_only(name):
    on = _on(_load(name))
    assert set(on) == {"schedule", "workflow_dispatch"}, f"{name}: a product repo must not be able to call it"
    assert [c["cron"] for c in on["schedule"]] == [CRON[name]]


def test_estate_schedules_are_off_the_hour_and_off_the_repo_jobs():
    minutes = {n: CRON[n].split()[0] for n in ESTATE}
    assert all(m not in ("0", "00") for m in minutes.values())
    repo_watch = _on(_load("repo-watch.yml"))["schedule"][0]["cron"].split()[0]
    caller_watch = yaml.safe_load((TPL / "caller" / "repo-watch.yml").read_text())
    assert minutes["estate-watch.yml"] not in (repo_watch, _on(caller_watch)["schedule"][0]["cron"].split()[0])
    assert _on(_load("repo-nightly.yml"))["schedule"][0]["cron"] == "23 0 * * *"   # the repo nightly keeps its time


@pytest.mark.parametrize("name", REPO_JOBS)
def test_repo_jobs_are_reusable_and_named_by_what_they_do(name):
    wf = _load(name)
    assert "workflow_call" in _on(wf)
    assert wf["name"] == {"repo-nightly.yml": "Repo nightly check (main, settings, updates)",
                          "repo-watch.yml": "Repo advisories watch (every 4 hours)"}[name]


@pytest.mark.parametrize("name", ESTATE)
def test_estate_workflows_run_the_harness_repos_own_tree_and_carry_no_image_pin(name):
    text = (WF / name).read_text(encoding="utf-8")
    assert "# harness-image" not in text and "HARNESS_IMAGE" not in text
    for jid, job in _load(name)["jobs"].items():
        setup = [s for s in job["steps"] if "setup-job.sh" in str(s.get("run", ""))]
        assert len(setup) == 1, f"{name} {jid}"
        assert 'test -f "$home/VERSION"' in setup[0]["run"] and "HARNESS_CENTRAL=1" in setup[0]["run"]


@pytest.mark.parametrize("name", ESTATE)
def test_each_workflow_reports_under_its_own_key(name):
    key = name[:-len(".yml")]
    runs = "\n".join(str(s.get("run", "")) for _, s in _all_steps(name))
    assert f"aggregate --workflow {key} " in runs
    assert f'notify.sh" {key} ' in runs
    assert f"--workflow {key}" in runs.split("heartbeat", 1)[1]
    assert _load(name)["concurrency"]["group"] == key


# --------------------------------------------------------------------------- workflow security


@pytest.mark.parametrize("name", ESTATE + REPO_JOBS)
def test_every_action_is_pinned_by_commit(name):
    for jid, s in _all_steps(name):
        if "uses" in s:
            assert SHA_PIN.match(s["uses"]), f"{name} {jid}: {s['uses']} is not pinned to a 40-hex commit"


@pytest.mark.parametrize("name", ESTATE)
def test_no_expression_inside_a_run_script(name):
    for jid, s in _all_steps(name):
        assert "${{" not in str(s.get("run", "")), f"{name} {jid} {s.get('name')}: pass it through env"


ALLOWED = {
    ("estate-github.yml", "estate"): {"contents": "read", "actions": "read", "pull-requests": "read", "checks": "read",
                                      "attestations": "read", "packages": "read", "id-token": "write"},
    ("estate-azure.yml", "estate"): {"contents": "read", "id-token": "write"},
    ("estate-azure.yml", "report"): {"contents": "read", "id-token": "write"},
    ("estate-watch.yml", "watch"): {"contents": "read", "id-token": "write"},
}


@pytest.mark.parametrize("name", ESTATE)
def test_least_privilege_per_job(name):
    wf = _load(name)
    assert wf["permissions"] == {}
    for jid, job in wf["jobs"].items():
        assert job["permissions"] == ALLOWED[(name, jid)], f"{name} {jid}"


def test_only_the_estate_azure_checks_job_holds_the_read_identity():
    """D20: AZURE_ESTATE_CLIENT_ID and the harness-estate environment appear in one job of one file."""
    for f in sorted(WF.glob("*.yml")) + sorted((TPL / "caller").glob("*.yml")):
        text = f.read_text(encoding="utf-8")
        if f.name == "estate-azure.yml" and f.parent == WF:
            continue
        assert "AZURE_ESTATE_CLIENT_ID" not in text and "harness-estate" not in text, f
    jobs = _load("estate-azure.yml")["jobs"]
    assert jobs["estate"]["environment"] == "harness-estate"
    assert jobs["report"]["environment"] == "harness-main"
    report = yaml.safe_dump(jobs["report"])
    assert "AZURE_ESTATE_CLIENT_ID" not in report and "ESTATE_DEPLOYMENTS_TOKEN" not in report
    checks = yaml.safe_dump(jobs["estate"])
    # The checks job sends nothing: no row login, no DCR, no notify, no Teams, no heartbeat.
    for word in ("vars.HARNESS_AZURE_CLIENT_ID", "AZURE_MONITOR", "notify.sh", "TEAMS_WEBHOOK_URL", "HEARTBEAT_URL", "aggregate"):
        assert word not in checks, word
    logins = [s for s in jobs["estate"]["steps"] if str(s.get("uses", "")).startswith("azure/login@")]
    assert [s["with"]["client-id"] for s in logins] == ["${{ vars.AZURE_ESTATE_CLIENT_ID }}"]


def test_the_read_identity_job_runs_only_on_the_default_branch():
    cond = _load("estate-azure.yml")["jobs"]["estate"]["if"]
    assert cond == ("github.event_name == 'schedule' || "
                    "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)")


@pytest.mark.parametrize("name", ESTATE)
def test_every_job_with_an_oidc_token_names_its_environment(name):
    for jid, job in _load(name)["jobs"].items():
        if job["permissions"].get("id-token") == "write":
            assert job.get("environment") in ("harness-main", "harness-estate"), f"{name} {jid}"


def test_estate_secrets_reach_only_the_steps_that_need_them():
    """The estate tokens go to one or two steps each, under their own name (the name harnesslib.tokens
    reads for those checks); the harness repo's own per-repo reader secrets never reach an estate job."""
    seen = {}
    for name in ESTATE + REPO_JOBS:
        for jid, s in _all_steps(name):
            for secret in ("ESTATE_GITHUB_TOKEN", "ESTATE_DEPLOYMENTS_TOKEN"):
                if f"secrets.{secret}" in yaml.safe_dump(s):
                    seen.setdefault(secret, []).append((name, jid, s.get("name")))
                    assert s["env"][secret] == f"${{{{ secrets.{secret} }}}}"
                    assert "ESTATE_READER_TOKEN" not in s["env"]
    assert sorted(seen["ESTATE_GITHUB_TOKEN"]) == [
        ("estate-github.yml", "estate", "EST-09 every estate component a product repo lists is in this repo's manifest"),
        ("estate-github.yml", "estate", "GH-ORG organisation members, owners, settings and apps")]
    assert seen["ESTATE_DEPLOYMENTS_TOKEN"] == [("estate-azure.yml", "estate", "EST-05 deployed runtime and hash (optional)")]
    for name in ESTATE:
        text = (WF / name).read_text(encoding="utf-8")
        assert "secrets.ESTATE_READER_TOKEN" not in text and "secrets.BASELINE_TOKEN" not in text, name
        for jid, job in _load(name)["jobs"].items():   # job-level env never carries a token
            assert "TOKEN" not in yaml.safe_dump(job.get("env") or {}), f"{name} {jid}"


def test_each_scheduled_workflow_pings_its_own_heartbeat():
    """One heartbeat secret per workflow: a ping from one job must not keep another's monitor green."""
    owner = {}
    for f in sorted(WF.glob("*.yml")):
        for secret in set(re.findall(r"secrets\.([A-Z_]*HEARTBEAT_URL)\b", f.read_text(encoding="utf-8"))):
            assert secret not in owner, f"{secret} is read by {owner.get(secret)} and {f.name}"
            owner[secret] = f.name
    assert owner["ESTATE_GITHUB_HEARTBEAT_URL"] == "estate-github.yml"
    assert owner["ESTATE_AZURE_HEARTBEAT_URL"] == "estate-azure.yml"
    assert owner["ESTATE_WATCH_HEARTBEAT_URL"] == "estate-watch.yml"


# --------------------------------------------------------------------------- the repo jobs shrink


def test_repo_nightly_runs_no_estate_check_and_no_azure_read():
    wf = _load("repo-nightly.yml")
    text = (WF / "repo-nightly.yml").read_text(encoding="utf-8")
    for jid, job in wf["jobs"].items():
        assert "deployments" not in (job.get("permissions") or {}), jid
    runs = "\n".join(str(s.get("run", "")) for _, s in _all_steps("repo-nightly.yml"))
    for gone in ("estate EST-04", "estate EST-05", "estate EST-08", "estate-switches", "orgaccess", "HX-RELEASE",
                 "EST-01-ESTATE", "EST-09", "AW-HEARTBEAT-ESTATE"):
        assert gone not in runs, gone
    # The Azure identity's variables are no longer handed to the checks (they only send rows).
    assert "AZURE_CLIENT_ID=" not in runs
    assert "steps.switches" not in text
    # EST-01 sweeps only scope: repo components (harnesslib decides by check id, no flag).
    est01 = _step("repo-nightly.yml", "estate", prefix="EST-01")["run"]
    assert est01 == "python -m harnesslib estate EST-01 --aw-state harness-state/repo-watch/state.json"


def test_repo_watch_matches_repo_components_and_the_estate_watch_estate_ones():
    repo = _step("repo-watch.yml", "watch", prefix="Run advisory watch")["run"]
    estate = _step("estate-watch.yml", "watch", prefix="Run the estate advisory watch")["run"]
    assert "args=(--scope repo " in repo and "--scope estate" not in repo
    assert "args=(--scope estate " in estate and "--scope repo" not in estate
    assert '--result-file "$HARNESS_RESULTS_DIR/estate-watch.result"' in estate
    est01 = _step("estate-github.yml", "estate", prefix="EST-01-ESTATE")["run"]
    assert est01 == "python -m harnesslib estate EST-01-ESTATE --aw-state harness-state/estate-watch/state.json"


def test_caller_template_no_longer_grants_deployments():
    caller = yaml.safe_load((TPL / "caller" / "repo-nightly.yml").read_text(encoding="utf-8"))
    perms = caller["jobs"]["harness"]["permissions"]
    assert "deployments" not in perms
    # Whatever the reusable workflow asks for, the template grants (a missing grant fails the call).
    asked = set()
    for job in _load("repo-nightly.yml")["jobs"].values():
        asked |= set(job.get("permissions") or {})
    assert asked <= set(perms)


# --------------------------------------------------------------------------- state never shared


def _cache_keys(name: str) -> tuple[set, set]:
    saves, restores = set(), set()
    for _, s in _all_steps(name):
        uses = str(s.get("uses", ""))
        w = s.get("with") or {}
        prefix = re.sub(r"\$\{\{.*", "", str(w.get("key", "")))
        if uses.startswith("actions/cache/save@"):
            saves.add(prefix)
        elif uses.startswith("actions/cache/restore@"):
            for rk in str(w.get("restore-keys", "")).split():
                restores.add(rk)
    return saves, restores


def test_the_estate_watch_and_the_repo_watch_never_share_a_cache_entry():
    aw_saves, aw_restores = _cache_keys("repo-watch.yml")
    ew_saves, ew_restores = _cache_keys("estate-watch.yml")
    assert ew_saves and ew_restores
    for rk in ew_restores:
        assert not any(s.startswith(rk) for s in aw_saves), f"estate-watch restores {rk}, which the repo watch saves"
        assert any(s.startswith(rk) for s in ew_saves), rk
    for rk in aw_restores:
        assert not any(s.startswith(rk) for s in ew_saves), f"repo-watch restores {rk}, which the estate watch saves"
    # The estate EST-01 reads the estate watch's state, the repo EST-01 the repo watch's.
    _, eg_restores = _cache_keys("estate-github.yml")
    assert "estate-watch-state-" in eg_restores and not any(r.startswith("repo-watch") for r in eg_restores)
    _, ne_restores = _cache_keys("repo-nightly.yml")
    assert "repo-watch-state-" in ne_restores and not any(r.startswith("estate-watch") for r in ne_restores)


@pytest.mark.parametrize("name", ESTATE)
def test_notify_and_history_state_per_workflow(name):
    key = name[:-len(".yml")]
    saves, restores = _cache_keys(name)
    assert f"harness-notify-{key}-" in saves and f"harness-notify-{key}-" in restores
    assert f"harness-history-{key}-" in saves and f"harness-history-{key}-" in restores


# --------------------------------------------------------------------------- estate-azure: one row set


def test_estate_azure_sends_one_row_set_from_the_report_job():
    jobs = _load("estate-azure.yml")["jobs"]
    assert jobs["report"]["needs"] == ["estate"] and jobs["report"]["if"] == "always()"
    up = next(s for s in jobs["estate"]["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    down = next(s for s in jobs["report"]["steps"] if str(s.get("uses", "")).startswith("actions/download-artifact@"))
    assert up["with"]["name"] == down["with"]["name"]
    assert up["with"]["path"] == "harness-out/results/"
    assert jobs["estate"]["outputs"]["results-digest"] == "${{ steps.digest.outputs.sha }}"


def _fake_python(tmp_path: Path, digest: str) -> Path:
    """A `python` that answers results-digest with a fixed value and records every finish call."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    (bin_dir / "python").write_text(
        "#!/bin/bash\n"
        f'echo "$*" >> "{log}"\n'
        'case "$3" in\n'
        f'  results-digest) echo "{digest}" ;;\n'
        "esac\n", encoding="utf-8")
    (bin_dir / "python").chmod(0o755)
    return bin_dir


def _take(tmp_path, files: dict, real_digest: str, job_digest: str):
    temp = tmp_path / "rt"
    src = temp / "estate-azure"
    src.mkdir(parents=True)
    for n, body in files.items():
        (src / n).write_text(body, encoding="utf-8")
    res = tmp_path / "res"
    res.mkdir()
    bin_dir = _fake_python(tmp_path, real_digest)
    step = _step("estate-azure.yml", "report", prefix="Azure check results (taken only")
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "RUNNER_TEMP": str(temp), "HARNESS_RESULTS_DIR": str(res),
           "DIGEST": job_digest, "ESTATE": "success"}
    p = subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], env=env, cwd=tmp_path,
                       capture_output=True, text=True)
    log = tmp_path / "calls.log"
    finishes = [ln for ln in (log.read_text().splitlines() if log.exists() else []) if ln.startswith("-m harnesslib finish")]
    return p, sorted(x.name for x in res.iterdir()), finishes


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_report_takes_the_results_that_match_the_digest(tmp_path):
    files = {"EST-04.result": "a", "EST-05.result": "b", "EST-08.result": "c"}
    p, taken, finishes = _take(tmp_path, files, "d1", "d1")
    assert p.returncode == 0, p.stderr
    assert taken == ["EST-04.result", "EST-05.result", "EST-08.result"] and finishes == []


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("files, real, job", [
    ({"EST-04.result": "a", "EST-05.result": "b", "EST-08.result": "c"}, "d1", "d2"),   # digest differs
    ({"EST-04.result": "a", "EST-05.result": "b", "EST-08.result": "c"}, "d1", ""),     # the checks job never ran
    ({"EST-04.result": "a", "EST-05.result": "b", "EST-08.result": "c", "PR-01.result": "x"}, "d1", "d1"),  # a stranger
])
def test_report_records_every_check_error_when_the_results_cannot_be_trusted(tmp_path, files, real, job):
    p, taken, finishes = _take(tmp_path, files, real, job)
    assert p.returncode == 0, p.stderr
    assert taken == []
    assert [f.split()[3] for f in finishes] == ["EST-04", "EST-05", "EST-08"]
    assert all(" ERROR estate_azure_result_missing " in f for f in finishes)


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_report_records_error_for_a_check_that_left_no_result(tmp_path):
    p, taken, finishes = _take(tmp_path, {"EST-04.result": "a", "EST-08.result": "c"}, "d1", "d1")
    assert p.returncode == 0, p.stderr
    assert taken == ["EST-04.result", "EST-08.result"]
    assert [f.split()[3] for f in finishes] == ["EST-05"]


# --------------------------------------------------------------------------- the estate watch gate


def _gate(tmp_path, name: str, **env):
    step = _step(name, "watch", sid="gate")
    out = tmp_path / f"out-{name}"
    out.write_text("", encoding="utf-8")
    full = {"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(out), **env}
    p = subprocess.run([BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]], env=full, cwd=tmp_path,
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return dict(ln.split("=", 1) for ln in out.read_text().splitlines() if "=" in ln)


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("watch, notify, az", [
    ("0", "0", "off"), ("0", "0", "success"), ("0", "2", "off"), ("2", "0", "success"),
    ("0", "0", "failure"), ("3", "0", "off"), ("1", "0", "off"), ("0", "3", "off"), ("", "", "off"),
])
def test_estate_watch_saves_state_and_pings_exactly_like_the_repo_watch(tmp_path, watch, notify, az):
    env = {"WATCH_EXIT": watch, "NOTIFY": notify, "AZ_TOKEN": az}
    assert _gate(tmp_path, "estate-watch.yml", **env) == _gate(tmp_path, "repo-watch.yml", **env)


@pytest.mark.parametrize("name, job", [("estate-github.yml", "estate"), ("estate-azure.yml", "report")])
def test_estate_nightlies_alive_and_result_match_the_repo_nightly(name, job):
    for sid_or_name in ("gate", "Result"):
        if sid_or_name == "gate":
            mine, ref = _step(name, job, sid="gate")["run"], _step("repo-nightly.yml", "estate", sid="gate")["run"]
            assert mine == ref
        else:
            mine = _step(name, job, prefix="Result")["run"]
            assert 'if [ "${VERDICT_EXIT:-3}" != "0" ] && [ "${VERDICT_EXIT:-3}" != "5" ]; then exit "${VERDICT_EXIT:-3}"; fi' in mine
            assert 'if [ "${NOTIFY:-2}" != "0" ]; then exit 2; fi' in mine


# --------------------------------------------------------------------------- settings


def _yml(p: Path) -> dict:
    return yaml.safe_load(p.read_text(encoding="utf-8"))


@pytest.mark.parametrize("path", [ROOT / "harness" / "config" / "estate.yml", TPL / "settings" / "estate.yml"])
def test_product_estate_settings_have_no_estate_sections(path):
    data = _yml(path)
    for gone in ("fortigate_diff", "deployed_runtime", "log_exports", "repos", "estate_watch_heartbeat"):
        assert gone not in data, f"{path}: {gone} lives in the harness repo's .harness/estate.yml"
    assert data["advisory_watch_heartbeat"]["workflow_file"] == "repo-watch.yml"


def test_harness_repo_estate_settings_hold_the_estate_sections():
    data = _yml(ROOT / ".harness" / "estate.yml")
    product = _yml(TPL / "settings" / "estate.yml")
    for k, v in product.items():   # the repo nightly part is the template's, unchanged
        assert data[k] == v, k
    # the harness repo's own list: product repos it compares (EST-09) and reads (EST-05), each owner/repo
    assert isinstance(data["repos"], list)
    assert all(isinstance(r, str) and re.fullmatch(r"[\w.-]+/[\w.-]+", r) for r in data["repos"]), data["repos"]
    assert data["estate_watch_heartbeat"] == {"workflow_file": "estate-watch.yml", "max_hours_since_success": 10}
    assert (WF / data["estate_watch_heartbeat"]["workflow_file"]).is_file()
    # the workspace is this install's (empty until one exists): a full workspace resource id
    exports = dict(data["log_exports"])
    assert re.fullmatch(r"(/subscriptions/[0-9a-f-]{36}/resourceGroups/[\w.-]+/providers/"
                        r"Microsoft\.OperationalInsights/workspaces/[\w-]+)?", exports.pop("workspace"))
    assert exports == {"subscription_setting": "", "entra_max_silent_days": 7, "activity_max_silent_days": 3}
    assert data["fortigate_diff"]["enabled"] is False and data["deployed_runtime"]["enabled"] is False
    assert data["fortigate_diff"]["approved_changes_dir"] == ".harness/fortigate-approved-changes"


def test_every_estate_token_step_reaches_its_check_through_tokens_pick():
    """The workflow env names and harnesslib.tokens.ORDER can never drift apart again (3.4.0 B1): for
    each step that gets an estate secret, the step's env (with a fake value per secret and the job
    token) goes through tokens.pick for the check the step runs, and pick must choose the secret,
    not the job token."""
    import sys
    sys.path.insert(0, str(ROOT / "harness" / "lib"))
    from harnesslib import tokens
    seen = set()
    for name in ESTATE:
        for jid, s in _all_steps(name):
            env = s.get("env") or {}
            secrets = {k: v for k, v in env.items() if "secrets.ESTATE_" in str(v) and "TOKEN" in str(v)}
            if not secrets:
                continue
            check = s["name"].split()[0]
            assert check in tokens.ORDER, f"{name} step {s['name']!r}: {check} has no token order"
            fake = {k: f"value-of-{k}" for k in secrets}
            fake["GH_API_TOKEN"] = "the-job-token"
            picked, tok = tokens.pick(fake, check)
            assert picked != tokens.JOB_TOKEN, f"{name} {check}: env {sorted(secrets)} is never read (order {tokens.ORDER[check]})"
            assert tok == f"value-of-{picked}"
            seen.add(check)
    assert seen == {"GH-ORG", "EST-09", "EST-05"}
