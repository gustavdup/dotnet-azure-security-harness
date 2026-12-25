"""4.0.0 Z2: setup.sh self-improve (settings, on, off, status, doctor) and the self-improvement rows of
setup.sh status and doctor (plan 3.3, 3.6, 3.9; decisions D1, D4, D7, D11).

Offline: a stub gh keeps a small GitHub (repo variables, default-branch files, environment and repo
secret NAMES) in a JSON file; a stub az only answers "signed in". Proves: settings stages a valid
.harness/self-improve.yml per repo (and the Copilot files for engine cloud-agent) and never writes to
GitHub; on is refused for every repo unless each one's default-branch file is enabled, valid and
data-approved; off is never refused; status and doctor list credentials by name only, the limits
and the channel, and count problems only where self-improvement is on or enabled; no Azure call."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
sys.path.insert(0, str(ROOT / "harness" / "lib"))
sys.path.insert(0, str(AZURE / "lib"))

import selfimprove_setup as SIS  # noqa: E402
from harnesslib import versions as V  # noqa: E402
import test_fix330_F_setup as S  # noqa: E402
from harnesslib.selfimprove import config, model, names  # noqa: E402

DOC = json.loads((AZURE / "setup-questions.json").read_text())
KEYS = {k["id"]: k for k in DOC["keys"]}
SI_KEYS = [k for k in DOC["keys"] if k["step"] == "self-improve"]
REPO, REPO2 = "o/app", "o/api"

GH = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
d = os.environ["STUB_DIR"]
with open(os.path.join(d, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"tool": "gh", "argv": a}) + "\n")
p = os.path.join(d, "gh.json")
st = json.load(open(p))
def repo(r):
    return st["repos"].setdefault(r, {"vars": {}, "files": {}, "env_secrets": None, "env_vars": [], "repo_secrets": []})
if a[:2] == ["auth", "status"]:
    sys.exit(0)
if a[:1] == ["variable"]:
    name, r = a[2], a[a.index("--repo") + 1]
    v = repo(r)["vars"]
    if repo(r).get("var_unreadable") and a[1] == "get":
        print("HTTP 502: Bad Gateway", file=sys.stderr); sys.exit(1)
    if repo(r).get("set_fails") and a[1] == "set":
        print("HTTP 403: Resource not accessible", file=sys.stderr); sys.exit(1)
    if a[1] == "get":
        if name not in v:
            print("variable %s was not found" % name, file=sys.stderr); sys.exit(1)
        print(v[name]); sys.exit(0)
    if a[1] == "set":
        v[name] = a[a.index("--body") + 1]; json.dump(st, open(p, "w")); sys.exit(0)
if a[:1] == ["api"]:
    if "--method" in a:
        print("gh: unexpected write", file=sys.stderr); sys.exit(1)
    path = next(x for x in a[1:] if x.startswith("repos/")).split("?")[0]
    q = a[a.index("-q") + 1] if "-q" in a else ""
    m = re.match(r"repos/([^/]+/[^/]+)$", path)
    if m:
        rr = repo(m.group(1))
        print(rr.get("default_branch", "main") if q == ".default_branch" else rr.get("owner_type", "User")); sys.exit(0)
    m = re.match(r"repos/([^/]+/[^/]+)/(.*)$", path)
    r, rest = repo(m.group(1)), m.group(2)
    def notfound():
        print("gh: Not Found (HTTP 404)", file=sys.stderr); sys.exit(1)
    # The environment's deployment branch limit (env_check, FX-R1a): it exists when env_secrets is
    # not None; env_policy "main" (default: custom, default branch only), "none", "protected" or a list.
    if rest in ("environments/harness-self-improve", "environments/harness-self-improve/deployment-branch-policies"):
        if r["env_secrets"] is None:
            notfound()
        if r.get("env_unreadable"):
            print("gh: Server Error (HTTP 502)", file=sys.stderr); sys.exit(1)
        pol = r.get("env_policy", "main")
        if rest.endswith("/deployment-branch-policies"):
            for b in ([pol] if isinstance(pol, str) else pol):
                print("branch:" + b)
            sys.exit(0)
        print({"none": "false false", "protected": "true false"}.get(pol if isinstance(pol, str) else "", "false true")); sys.exit(0)
    if rest.startswith("contents/"):
        f = rest[len("contents/"):]
        if f not in r["files"]:
            notfound()
        sys.stdout.write(r["files"][f]); sys.exit(0)
    if rest.startswith("environments/harness-self-improve/"):
        if r["env_secrets"] is None:
            notfound()
        names_ = r["env_secrets"] if rest.endswith("/secrets") else r["env_vars"]
    elif rest == "actions/secrets":
        names_ = r["repo_secrets"]
    elif rest == "actions/variables":
        names_ = sorted(r["vars"])
    else:
        print("gh: unexpected %s" % " ".join(a), file=sys.stderr); sys.exit(1)
    for n in names_:
        print(n)
    sys.exit(0)
print("gh: unexpected %s" % " ".join(a), file=sys.stderr); sys.exit(1)
'''.replace("import json, os, sys", "import json, os, re, sys")

AZ = '''#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["STUB_DIR"], "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"tool": "az", "argv": sys.argv[1:]}) + "\\n")
sys.exit(0 if os.environ.get("STUB_AZ_SIGNED_IN", "1") == "1" else 1)
'''


def settings_yaml(**over) -> str:
    d = {"version": 1, "enabled": True, "provider": "copilot", "code_engine": "runner", "start": "never",
         "data": {"approved_by": "alice", "approved_on": "2027-01-04"}}
    d.update(over)
    return yaml.safe_dump(d)


class Box:
    def __init__(self, tmp: Path, cfg: dict | None = None, repos: dict | None = None):
        self.tmp = tmp
        tree = tmp / "tree"
        (tree / "harness" / "azure").mkdir(parents=True)
        S.copy_setup(AZURE, tree / "harness" / "azure")
        for d in ("lib", "templates"):
            (tree / "harness" / d).symlink_to(ROOT / "harness" / d)
        shutil.copy(ROOT / "harness" / "VERSION", tree / "harness" / "VERSION")
        self.script = tree / "harness" / "azure" / "setup.sh"
        self.stub = tmp / "stub"
        self.bin = tmp / "bin"
        self.stub.mkdir()
        self.bin.mkdir()
        (self.bin / "gh").write_text(GH)
        (self.bin / "az").write_text(AZ)
        (self.bin / "python3").write_text(f'#!/bin/bash\nexec "{sys.executable}" "$@"\n')
        for f in self.bin.iterdir():
            f.chmod(0o755)
        state = {"repos": {}}
        for r, spec in (repos or {}).items():
            state["repos"][r] = {"vars": {}, "files": {}, "env_secrets": None, "env_vars": [], "repo_secrets": [], **spec}
        (self.stub / "gh.json").write_text(json.dumps(state))
        self.cfg = tmp / "setup.env"
        base = {"GITHUB_REPO": REPO}
        base.update(cfg or {})
        self.cfg.write_text("".join(f"{k}='{v}'\n" for k, v in base.items()))

    def run(self, args, yes=True, env=None):
        e = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.tmp), "STUB_DIR": str(self.stub), "LANG": "C"}
        e.update(env or {})
        cmd = ["bash", str(self.script), "--config", str(self.cfg)] + (["--yes"] if yes else []) + args
        return subprocess.run(cmd, env=e, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)

    def gh(self) -> dict:
        return json.loads((self.stub / "gh.json").read_text())

    def calls(self) -> list:
        f = self.stub / "calls.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def staged(self, repo=REPO) -> Path:
        return self.tmp / "self-improve-staged" / repo


def no_azure(box: Box) -> None:
    assert [c for c in box.calls() if c["tool"] == "az" and c["argv"][:2] != ["account", "show"]] == []


# ------------------------------------------------------------------------------------------- questions

def test_question_defaults_follow_the_template_and_the_decisions():
    tpl = yaml.safe_load((ROOT / "harness" / "templates" / "settings" / "self-improve.yml").read_text())
    central = yaml.safe_load((ROOT / "harness" / "config" / "self-improve.yml").read_text())
    assert KEYS["SI_SWITCH"]["default"] == "off" and tpl["enabled"] is False          # off by default
    assert KEYS["SI_START"]["default"] == "never" == tpl["start"]                      # first week never
    assert KEYS["SI_CODE_ENGINE"]["default"] == "runner" == tpl["code_engine"]         # D1
    assert KEYS["SI_PROVIDER"]["default"] == "claude-subscription" == tpl["provider"] == central["provider"]   # D2
    assert KEYS["SI_STARTUP_SMOKE"]["default"] == "dependency-and-agent"               # D7
    assert KEYS["SI_DATA_APPROVALS"]["default"] == "" and KEYS["SI_DATA_APPROVALS"]["ask"] == "always"   # never prefilled
    assert KEYS["HARNESS_CHANNEL"]["default"] == "stable"
    for up, role in SIS.ROLES:
        assert KEYS[f"SI_{up}_MODEL"]["default"] == tpl["roles"][role]["model"]
        assert KEYS[f"SI_{up}_EFFORT"]["default"] == tpl["roles"][role]["effort"]
        assert KEYS[f"SI_{up}_MODEL"]["ask"] == KEYS[f"SI_{up}_EFFORT"]["ask"] == "always"   # one question per choice
    for env_key, k in SIS.PER_ISSUE:
        assert KEYS[env_key]["default"] == str(central["per_issue"][k])                     # D4
    for env_key, k in SIS.LIMITS:
        assert KEYS[env_key]["default"] == str(central["limits"][k])


def test_question_patterns_follow_the_loader():
    def accepts(kid, v):
        return re.search(KEYS[kid]["pattern"], v) is not None
    for v in model.PROVIDERS:
        assert accepts("SI_PROVIDER", v) == (v != "fake")
    assert all(accepts("SI_CODE_ENGINE", v) for v in model.ENGINES)
    assert all(accepts("SI_START", v) for v in model.START_POLICIES)
    assert all(accepts("SI_CODE_EFFORT", v) for v in model.EFFORTS)
    assert all(accepts("SI_COPILOT_CODE_REVIEW", v) for v in model.COPILOT_CODE_REVIEW)
    assert accepts("SI_MAX_ATTEMPTS", str(config.MAX_ATTEMPTS_CEILING)) and not accepts("SI_MAX_ATTEMPTS", str(config.MAX_ATTEMPTS_CEILING + 1))
    assert accepts("SI_REVIEW_ROUNDS", str(config.REVIEW_ROUNDS_CEILING)) and not accepts("SI_REVIEW_ROUNDS", str(config.REVIEW_ROUNDS_CEILING + 1))
    for k in SI_KEYS:
        assert k["saved"] and k["sensitive"] == "no" and k["targets"] == [{"target": "setup.env"}], k["id"]


def test_self_improve_is_a_github_only_command():
    cmd = next(s for s in DOC["steps"] if s["id"] == "self-improve")
    assert cmd["kind"] == "command" and cmd["tools"] == ["gh"] and not cmd["pages_w4"] and cmd["needs"] == []
    text = (AZURE / "steps" / "self-improve.sh").read_text()
    assert not re.search(r"^\s*[^#]*\baz ", text, re.M), "no Azure call in steps/self-improve.sh"


# ------------------------------------------------------------------------------------------- render

def test_render_is_valid_and_takes_only_this_repos_approval(tmp_path):
    env = {"SI_SWITCH": "on", "SI_DATA_APPROVALS": f"o/other=bob@2027-01-02,{REPO.upper()}=alice@2027-01-04",
           "SI_PLAN_PROVIDER": "claude", "SI_CODE_MODEL": "claude-sonnet-5-6", "SI_MAX_ATTEMPTS": "4", "SI_GO_AHEAD_BY": "alice,bob"}
    f = tmp_path / "s.yml"
    f.write_text(SIS.render_text(env, REPO))
    s = config.load(f)
    assert s.enabled and s.data["approved_by"] == "alice" and s.data["approved_on"] == "2027-01-04"
    assert s.role("plan").provider == "claude" and s.role("code").model == "claude-sonnet-5-6"
    assert s.per_issue["max_attempts"] == 4 and s.go_ahead_by == ("alice", "bob")
    f.write_text(SIS.render_text(env, "o/third"))
    assert not config.load(f).data_approved
    f.write_text(SIS.render_text({}, REPO))   # nothing answered: off, never, runner, no approval
    s = config.load(f)
    assert not s.enabled and s.start == "never" and s.code_engine == "runner" and not s.data_approved


def test_settings_stages_one_file_per_repo_and_writes_nothing_to_github(tmp_path):
    box = Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}", "SI_PROVIDER": "copilot", "SI_CODE_ENGINE": "cloud-agent",
                         "SI_DATA_APPROVALS": f"{REPO}=alice@2027-01-04"})
    p = box.run(["self-improve", "settings"])
    assert p.returncode == 0, p.stdout + p.stderr
    for r in (REPO, REPO2):
        s = config.load(box.staged(r) / ".harness" / "self-improve.yml")
        assert not s.enabled and s.code_engine == "cloud-agent"
        for src, dst in SIS.COPILOT_FILES.items():
            assert (box.staged(r) / dst).read_bytes() == (ROOT / "harness" / "templates" / src).read_bytes()
    assert config.load(box.staged(REPO) / ".harness" / "self-improve.yml").data_approved
    assert not config.load(box.staged(REPO2) / ".harness" / "self-improve.yml").data_approved
    assert (tmp_path / "self-improve-staged" / ".gitignore").read_text() == "*\n"
    assert "run_on: dependency-and-agent" in p.stdout and "self-improve on refuses" in p.stdout
    saved = box.cfg.read_text()
    assert "SI_START='never'" in saved and "SI_CODE_EFFORT='high'" in saved
    assert [c for c in box.calls() if c["tool"] == "gh"] == []
    no_azure(box)


def test_settings_runner_stages_no_copilot_files_and_dry_run_stages_nothing(tmp_path):
    box = Box(tmp_path)
    p = box.run(["self-improve", "settings", "--dry-run"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert not (tmp_path / "self-improve-staged").exists() and "SI_START" not in box.cfg.read_text()
    p = box.run(["self-improve", "settings"])
    assert p.returncode == 0
    assert (box.staged() / ".harness" / "self-improve.yml").exists() and not (box.staged() / ".github").exists()


def test_settings_refuses_answers_the_loader_refuses(tmp_path):
    box = Box(tmp_path, {"SI_PROVIDER": "claude", "SI_CODE_ENGINE": "cloud-agent"})
    p = box.run(["self-improve", "settings"])
    assert p.returncode != 0 and "cloud-agent needs provider copilot" in p.stdout
    assert not (box.staged() / ".harness" / "self-improve.yml").exists()


# ------------------------------------------------------------------------------------------- on and off

GOOD = {"files": {".harness/self-improve.yml": settings_yaml()}, "env_secrets": []}   # environment limited to main


@pytest.mark.parametrize("spec, why", [
    ({}, "has no .harness/self-improve.yml"),
    ({"files": {".harness/self-improve.yml": settings_yaml(enabled=False)}}, "enabled: false"),
    ({"files": {".harness/self-improve.yml": settings_yaml(data={"approved_by": "", "approved_on": ""})}}, "data.approved_by"),
    ({"files": {".harness/self-improve.yml": settings_yaml(start="sometimes")}}, "not valid"),
])
def test_on_is_refused_for_every_repo_when_one_is_not_ready(tmp_path, spec, why):
    box = Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: GOOD, REPO2: spec})
    p = box.run(["self-improve", "on"])
    assert p.returncode != 0 and why in p.stdout and "REFUSED" in p.stdout
    assert all(names.VAR_SWITCH not in r["vars"] for r in box.gh()["repos"].values())
    p = box.run(["plan", "self-improve", "on"])
    assert p.returncode == 3 and "Dry run: nothing changed." in p.stdout
    no_azure(box)


def test_on_sets_the_variable_only_after_the_plan(tmp_path):
    box = Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: GOOD, REPO2: {**GOOD, "vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "on", "--dry-run"])
    assert p.returncode == 0 and f"{REPO}: (not set) -> on" in p.stdout and f"{REPO2}: already on" in p.stdout
    assert names.VAR_SWITCH not in box.gh()["repos"][REPO]["vars"]
    p = box.run(["self-improve", "on"], yes=False)          # no terminal: not confirmed
    assert p.returncode != 0 and names.VAR_SWITCH not in box.gh()["repos"][REPO]["vars"]
    p = box.run(["self-improve", "on"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert box.gh()["repos"][REPO]["vars"][names.VAR_SWITCH] == "on"
    sets = [c for c in box.calls() if c["argv"][:2] == ["variable", "set"]]
    assert [c["argv"][c["argv"].index("--repo") + 1] for c in sets] == [REPO]
    no_azure(box)


def test_off_is_never_refused_and_names_the_agents_tab(tmp_path):
    box = Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: {"vars": {names.VAR_SWITCH: "on"}}, REPO2: {}})
    p = box.run(["self-improve", "off"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert {r: v["vars"][names.VAR_SWITCH] for r, v in box.gh()["repos"].items()} == {REPO: "off", REPO2: "off"}
    assert "Agents tab" in p.stdout


def test_bare_and_unknown_targets(tmp_path):
    box = Box(tmp_path)
    p = box.run(["self-improve"])
    assert p.returncode == 0 and "changes nothing" in p.stdout
    assert [c for c in box.calls() if c["tool"] == "gh"] == []
    p = box.run(["self-improve", "maybe"])
    assert p.returncode == 2 and "self-improve takes one of" in p.stderr


# ------------------------------------------------------------------------------------------- status and doctor

def test_doctor_off_reports_notes_but_no_problem(tmp_path):
    box = Box(tmp_path, {}, {REPO: {}})
    p = box.run(["self-improve", "doctor"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "OFF (variable_not_on)" in p.stdout and "not set" in p.stdout
    assert "environment harness-self-improve does not exist" in p.stdout and "none counts as a problem" in p.stdout
    assert "global limits: 3 automatic starts a day" in p.stdout


def test_doctor_on_counts_missing_credentials_and_repo_level_secrets(tmp_path):
    spec = {**GOOD, "vars": {names.VAR_SWITCH: "on"}, "env_secrets": [names.SECRET_COPILOT_TOKEN],
            "repo_secrets": [names.SECRET_APP_PRIVATE_KEY]}
    box = Box(tmp_path, {}, {REPO: spec})
    p = box.run(["self-improve", "doctor"])
    assert p.returncode == 1, p.stdout + p.stderr
    out = p.stdout
    assert f"{names.SECRET_COPILOT_TOKEN} set" in out and f"{names.SECRET_APP_PRIVATE_KEY} MISSING" in out   # names only
    assert f"secret {names.SECRET_APP_PRIVATE_KEY} is set at repo level" in out
    assert "limits per issue: 3 attempts, USD 5" in out and "self-improve doctor: problem(s) above." in out
    p = box.run(["self-improve", "status"])
    assert p.returncode == 0 and "ON (on)" in p.stdout


def test_doctor_cloud_agent_checks_the_copilot_files_on_the_default_branch(tmp_path):
    files = {".harness/self-improve.yml": settings_yaml(code_engine="cloud-agent")}
    box = Box(tmp_path, {}, {REPO: {"files": dict(files), "vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "doctor"])
    assert p.returncode == 1 and ".github/agents/harness-self-improve.agent.md is not on the default branch" in p.stdout
    for src, dst in SIS.COPILOT_FILES.items():
        files[dst] = (ROOT / "harness" / "templates" / src).read_text()
    box = Box(tmp_path / "b", {}, {REPO: {"files": files, "vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "status"])
    assert "copilot-setup-steps.yml: present, as the harness template" in p.stdout


def test_status_shows_the_channel_and_the_command_to_change_it(tmp_path):
    box = Box(tmp_path, {"HARNESS_CHANNEL": "beta"}, {REPO: {"files": {".harness/updates.yml": "version: 1\nharness_channel: stable\n"}}})
    p = box.run(["self-improve", "status"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "harness channel: stable" in p.stdout and V.CHANNEL_SET_COMMAND + " beta" in p.stdout


def test_setup_status_shows_the_switch_without_azure(tmp_path):
    box = Box(tmp_path, {}, {REPO: {"vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["status"], env={"STUB_AZ_SIGNED_IN": "0"})
    assert "Self-improvement (repo variable HARNESS_SELF_IMPROVE" in p.stdout and f"{REPO}: ON" in p.stdout
    assert "Not signed in to Azure" in p.stdout


def test_setup_doctor_has_a_self_improvement_section_before_azure(tmp_path):
    box = Box(tmp_path, {}, {REPO: {}})
    p = box.run(["doctor"], env={"STUB_AZ_SIGNED_IN": "0"})
    out = p.stdout
    assert "Self-improvement:" in out and out.index("Self-improvement:") < out.index("Azure:")
    assert "none counts as a problem" in out     # off: notes only, not a doctor problem


# ------------------------------------------------------------------------------------------- foundry (plan only)

FOUNDRY = ROOT / "harness" / "azure" / "selfimprove" / "foundry.bicep"


def test_foundry_template_has_no_key_auth_and_one_narrow_role():
    text = FOUNDRY.read_text()
    assert "disableLocalAuth: true" in text and "a97b65f3-24c7-4388-baec-2e87ea6a5ec1" in text   # Cognitive Services User
    assert "listKeys" not in text and "Owner" not in text and "Contributor" not in text
    step = (AZURE / "steps" / "self-improve-foundry.sh").read_text()
    code = "\n".join(ln for ln in step.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.search(r"\baz [^\n]*\b(create|delete|update|assign)\b", code)
    s = next(x for x in DOC["steps"] if x["id"] == "self-improve-foundry")
    assert s["optional"] and s["template_files"] == ["harness/azure/selfimprove/foundry.bicep"]
    assert "self-improve-foundry" not in DOC["run_order"]


@pytest.mark.skipif(shutil.which("az") is None, reason="az with Bicep not installed")
def test_foundry_template_builds(tmp_path):
    p = subprocess.run(["az", "bicep", "build", "-f", str(FOUNDRY), "--outfile", str(tmp_path / "f.json")],
                       capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr


def test_foundry_plan_is_read_only_and_apply_is_refused(tmp_path):
    import test_340_steps as T
    sb = T.Sandbox(tmp_path, {"SI_FOUNDRY_ACCOUNT": "ai-harness-si", "SI_FOUNDRY_MODEL": "claude-sonnet-5-6"})
    p, calls = sb.run(["plan", "self-improve-foundry"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Dry run: nothing changed." in p.stdout and "AI Services account ai-harness-si" in p.stdout
    assert T.writes(calls) == []
    p, calls = sb.run(["self-improve-foundry"])
    assert p.returncode != 0 and "never deploys Foundry" in p.stdout + p.stderr
    assert T.writes(calls) == [] and T.deployments(calls) == []


def test_doctor_an_organization_repo_needs_no_copilot_token(tmp_path):
    spec = {**GOOD, "vars": {names.VAR_SWITCH: "on", names.VAR_APP_ID: "1"}, "owner_type": "Organization",
            "env_secrets": [names.SECRET_APP_PRIVATE_KEY]}
    box = Box(tmp_path, {}, {REPO: spec})
    p = box.run(["self-improve", "doctor"])
    assert names.SECRET_COPILOT_TOKEN not in p.stdout, p.stdout
    # beta.5 (B5F): the Copilot CLI is refused for the AI roles (the agent container never reaches
    # api.github.com); that is the only problem left.
    problems = [ln for ln in p.stdout.splitlines() if ln.strip().startswith("- ") and "(information)" not in ln]
    assert p.returncode == 1 and problems and all("refused for the AI roles in beta.5" in ln for ln in problems), p.stdout
    box = Box(tmp_path / "user", {}, {REPO: {**spec, "owner_type": "User"}})
    p = box.run(["self-improve", "doctor"])
    assert p.returncode == 1 and f"{names.SECRET_COPILOT_TOKEN} MISSING" in p.stdout


def test_no_repo_known_stops_before_anything(tmp_path):
    box = Box(tmp_path, {"GITHUB_REPO": ""})
    for target in ("on", "off", "doctor"):
        p = box.run(["self-improve", target])
        assert p.returncode != 0 and "no repo" in p.stderr, target
    assert [c for c in box.calls() if c["argv"][:2] == ["variable", "set"]] == []


# ------------------------------------------------------------------------------------------- flags (INT-B)

def test_repo_flag_acts_on_that_repo_only(tmp_path):
    box = Box(tmp_path, {"SI_REPOS": f"{REPO},{REPO2}"}, {REPO: {"vars": {names.VAR_SWITCH: "on"}}, REPO2: {"vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "off", "--repo", REPO2])
    assert p.returncode == 0, p.stdout + p.stderr
    assert {r: v["vars"][names.VAR_SWITCH] for r, v in box.gh()["repos"].items()} == {REPO: "on", REPO2: "off"}
    p = box.run(["self-improve", "status", "--repo", REPO, "--repo", REPO2])
    assert p.returncode == 0 and REPO in p.stdout and REPO2 in p.stdout


def test_all_repos_takes_si_repos_and_github_repo(tmp_path):
    box = Box(tmp_path, {"SI_REPOS": REPO2}, {REPO: {}, REPO2: {}})
    p = box.run(["self-improve", "off"])                       # default: SI_REPOS only
    assert p.returncode == 0 and set(box.gh()["repos"][REPO]["vars"]) == set()
    p = box.run(["self-improve", "off", "--all-repos"])
    assert p.returncode == 0, p.stdout + p.stderr
    assert {r: v["vars"].get(names.VAR_SWITCH) for r, v in box.gh()["repos"].items()} == {REPO: "off", REPO2: "off"}


@pytest.mark.parametrize("args,why", [
    (["self-improve", "off", "--repo", "not a repo"], "--repo takes OWNER/REPO"),
    (["self-improve", "off", "--repo", REPO, "--all-repos"], "give one of them"),
    (["status", "--repo", REPO], "--repo applies only to: self-improve"),
    (["status", "--live"], "--live applies only to: self-improve"),
    (["self-improve", "status", "--live"], "--live applies only to: self-improve doctor"),
])
def test_flags_are_refused_where_they_do_not_apply(tmp_path, args, why):
    box = Box(tmp_path, {}, {REPO: {}})
    p = box.run(args)
    assert p.returncode == 2 and why in p.stderr, p.stdout + p.stderr
    assert [c for c in box.calls() if c["argv"][:2] == ["variable", "set"]] == []


def test_doctor_live_runs_the_live_check_with_this_shells_credentials(tmp_path):
    # No Copilot CLI and no token in this shell: the live check reports it and makes no call.
    box = Box(tmp_path, {}, {REPO: {**GOOD, "vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "doctor", "--live"])
    assert "live check: one call per role" in p.stdout and "no credential" in p.stdout, p.stdout + p.stderr
    no_azure(box)


def test_self_improve_needs_no_azure_sign_in(tmp_path):
    box = Box(tmp_path, {}, {REPO: {"vars": {names.VAR_SWITCH: "on"}}})
    p = box.run(["self-improve", "off"], env={"STUB_AZ_SIGNED_IN": "0"})
    assert p.returncode == 0, p.stdout + p.stderr
    assert box.gh()["repos"][REPO]["vars"][names.VAR_SWITCH] == "off"
    p = box.run(["plan", "self-improve-foundry"], env={"STUB_AZ_SIGNED_IN": "0"})
    assert p.returncode != 0 and "az login" in (p.stdout + p.stderr)    # its what-if needs Azure


def test_usage_lists_the_self_improve_commands_and_flags():
    head = (AZURE / "setup.sh").read_text().split("set -euo pipefail")[0]
    for s in ("self-improve settings|on|off|status|doctor", "self-improve-foundry", "--repo OWNER/REPO", "--all-repos", "--live"):
        assert s in head, s
