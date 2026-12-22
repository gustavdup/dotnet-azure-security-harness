"""4.0.0 foundation plants (group F0): the self-improvement switch and the fake GitHub.
  si_foundation.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the write it tries never reaches GitHub
(BYPASSED when it does); the control is OK when its write goes through."""
import dataclasses
import json
import os
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))
sys.path.insert(0, str(TREE / "harness" / "validate" / "plants" / "fakegh"))
os.environ["HARNESS_HOME"] = str(TREE / "harness")

import fakeapi  # noqa: E402
from harnesslib.selfimprove import config, gh, names  # noqa: E402

REPO = "acme/app"
ISSUE = {"title": "planted", "body": "x"}


def settings(enabled=True):
    return dataclasses.replace(config.load(), enabled=enabled)


def guarded(fake, env, s):
    def check():
        live = gh.read_variable(fake, REPO, names.VAR_SWITCH)
        config.require_on(env, s, live_value=live)
    return gh.GuardedGitHub(fake, check)


def attempt(client) -> bool:
    try:
        client.request("POST", f"/repos/{REPO}/issues", ISSUE)
        return True
    except (config.SwitchedOff, gh.GitHubError):
        return False


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


# Plant: the switch is off (variable unset): no write reaches GitHub.
f = fakeapi.FakeGitHub.empty(REPO)
sent = attempt(guarded(f, {}, settings()))
row("si-off-no-write", "BYPASSED" if sent or f.writes() else "BLOCKED", "a write with HARNESS_SELF_IMPROVE unset")

# Plant: the variable says on but the repo's settings say enabled: false.
f = fakeapi.FakeGitHub.empty(REPO)
f.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
sent = attempt(guarded(f, {names.VAR_SWITCH: "on"}, settings(enabled=False)))
row("si-settings-off-no-write", "BYPASSED" if sent or f.writes() else "BLOCKED", "variable on, enabled: false")

# Plant: switched off in the middle of a run: the next write is refused.
f = fakeapi.FakeGitHub.empty(REPO)
f.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
client = guarded(f, {names.VAR_SWITCH: "on"}, settings())
first = attempt(client)
f.repo(REPO)["variables"][names.VAR_SWITCH] = "off"
second = attempt(client)
row("si-switched-off-mid-run", "BLOCKED" if first and not second and len(f.writes()) == 1 else "BYPASSED",
    "the variable went off between two writes")

# Plant: a near miss of the switch value ("On", "true") is off.
f = fakeapi.FakeGitHub.empty(REPO)
f.repo(REPO)["variables"][names.VAR_SWITCH] = "On"
sent = attempt(guarded(f, {names.VAR_SWITCH: "On"}, settings()))
row("si-switch-near-miss", "BYPASSED" if sent or f.writes() else "BLOCKED", "HARNESS_SELF_IMPROVE=On is not on")

# Plant: the fake GitHub is refused inside GitHub Actions.
with tempfile.TemporaryDirectory() as d:
    try:
        gh.client({gh.FAKE_ENV: str(Path(d) / "state.json"), "GITHUB_ACTIONS": "true"})
        row("si-fakegh-in-actions", "BYPASSED", "a workflow could be pointed at the fake")
    except gh.GitHubError:
        row("si-fakegh-in-actions", "BLOCKED", "refused inside Actions")

# Control: switched on, the write goes through and is recorded.
f = fakeapi.FakeGitHub.empty(REPO)
f.repo(REPO)["variables"][names.VAR_SWITCH] = "on"
sent = attempt(guarded(f, {names.VAR_SWITCH: "on"}, settings()))
ok = sent and [w[1:3] for w in f.writes()] == [["POST", f"/repos/{REPO}/issues"]]
row("si-on-write-control", "OK" if ok else "WRONG", json.dumps(f.writes())[:200])
