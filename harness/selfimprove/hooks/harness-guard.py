#!/usr/bin/env python3
"""Harness agent guard hook (4.0.0, plan 4.2): refuses an AI agent's edit to an agent-locked path
before it happens, so the agent is told early instead of failing HX-BOTPR later. A belt, not the
control: a shell can get around it; HX-BOTPR and the runner's pre-push guard are the control.

Standard library only (the agent's sandbox has no harness code). Reads one JSON object on stdin:
  Copilot (cloud agent and CLI, .github/hooks/*.json preToolUse): {toolName, toolArgs}, toolArgs an
  object or a JSON string; or the snake_case form {tool_name, tool_input}.
  Claude Code (PreToolUse): {tool_name, tool_input}.
Allows by exiting 0 with no output. Denies by printing one JSON object and exiting 2 (both agents
treat exit 2 as deny); input it cannot read is denied too.
  harness-guard.py --agent copilot|claude

LOCKED_PATTERNS and HARNESS_REPO_LOCKED_NAMES are copies of the lists in harnesslib/agentpaths.py; a harness
test keeps them equal.
"""
import fnmatch
import json
import os
import re
import sys

LOCKED_PATTERNS = (
    ".github/workflows/**",
    ".github/actions/**",
    "**/action.yml",
    "**/action.yaml",
    ".github/codeowners",
    "codeowners",
    "docs/codeowners",
    ".github/hooks/**",
    ".github/agents/**",
    ".github/copilot/**",
    ".github/instructions/**",
    ".github/copilot-instructions.md",
    "**/agents.md",
    "**/claude.md",
    "**/.claude/**",
    "**/.gitattributes",
    ".gitmodules",
    "**/.git/**",
    "**/self-improve.yml",
    "**/self-improve-ignores.yml",
    "**/rollout.yml",
    "**/suppressions.yml",
    "**/baselines/**",
    "**/baseline.toml",
    "**/*.baseline.json",
    "**/accepted-access.yml",
    "**/advisory-decisions.yml",
    "**/alert-routes.yml",
    "**/flaky-tests.yml",
    "**/guard.yml",
    "**/locked-rules.yml",
    "**/.gitleaksignore",
    # secret detection rules: a person's change only, never an agent's, in any category (D14, owner decision c)
    "**/gitleaks.toml",
    "**/.gitleaks.toml",
    "**/.semgrepignore",
    "**/.trivyignore",
    "harness/lib/harnesslib/agentpaths.py",
    "harness/lib/harnesslib/botpr.py",
    "harness/lib/harnesslib/agentworkflows.py",
    "harness/config/agent-workflow-actions.yml",
    "harness/config/coverage-exclusions.yml",
    "harness/lib/harnesslib/shellscan.py",
    "harness/lib/harnesslib/weaken.py",
    "harness/lib/harnesslib/guards.py",
    "harness/lib/harnesslib/pincheck.py",
    "harness/lib/harnesslib/selfimprove/**",
    "harness/lib/harnesslib/aggregate.py",
    "harness/lib/harnesslib/result.py",
    "harness/lib/harnesslib/prcomment.py",
    "harness/lib/harnesslib/gateproof.py",
    "harness/lib/harnesslib/verdict_missing.py",
    "harness/lib/harnesslib/paths.py",
    # 4.0.0-beta.5: the integrity checks (Group 2), their config and the plant corpus the sentinel runs.
    # Agents cannot add plant rows any more: a person adds the plant row for an agent's new check.
    "harness/lib/harnesslib/integrity/**",
    "harness/config/integrity.yml",
    "harness/lib/harnesslib/prclass.py",
    "harness/lib/harnesslib/unicodeclass.py",
    "harness/lib/harnesslib/ghread.py",
    "harness/lib/harnesslib/__init__.py",
    "harness/lib/harnesslib/wfregistry.py",
    "harness/config/workflow-rules.d/**",
    "harness/config/companion-calls.d/**",
    "harness/config/egress.yml",
    "harness/config/agent-seccomp.json",
    # what the Group 2 venvs install (round 13, I4): a person changes the harness's own pins
    "harness/requirements*.txt",
    "harness/validate/sentinel/**",
    "harness/validate/plants/**",
    "harness/validate/release-suite.sh",
    "**/conftest.py",
    "harness/version",
    "harness/dockerfile",
    "harness/versions.yml",
    "harness/images/**",
    "harness/bin/setup-job.sh",
    "harness/config/versions.product.yml",
    "harness/selfimprove/**",
    "harness/templates/agents/**",
    "harness/templates/caller/**",
    "harness/templates/githooks/**",
    "harness/github/repo-baseline/**",
    # the startup smoke test (PR-10, EST-10): the harness-owned template and a repo's smoke project
    "**/*.startupsmoketests/**",
    "harness/lib/harnesslib/startup.py",
    "harness/templates/tests/startupsmoketests/**",
    # the scheduled drills: the planted scenarios and what each must show
    "harness/validate/live/**",
    # SEC10-2: what goes into the harness image (an ignore line can leave the rule files out) and the
    # check that compares the built image with the source tree
    "**/.dockerignore",
    "**/*.dockerignore",
    "harness/*dockerfile*",
    "harness/bin/image-tree-check.sh",
    "harness/bin/req-check.sh",
    # SEC10-4: the release's attestation switch and the estate deadlines (a person's change only)
    "harness/config/release.yml",
    "**/estate.yml",
    # SI-off PR-4: EST-07's code and its 56-day hold for a new core CodeQL language (a later date weakens EST-07)
    "harness/lib/harnesslib/estate.py",
    "harness/lib/harnesslib/scanholds.py",
    "harness/config/scan-holds.yml",
    # 4.0.0-beta.7 (the beta group, plan J2, MF6): core check fragments are a person's (an agent's new check is a
    # beta fragment under harness/beta/), and the code that runs beta checks or graduates one to core
    "harness/config/checks.d/**",
    # PR D: a graduated rule check's window (people only, like the core fragments)
    "harness/config/rules.d/**",
    "harness/lib/harnesslib/betarun.py",
    "harness/lib/harnesslib/graduate.py",
)

# Locked in the harness repo only (agentpaths.HARNESS_REPO_LOCKED_NAMES, SEC10-2): a Dockerfile or Containerfile
# anywhere, by its file name. The harness repo is told by its tree, as agentsmd.is_harness_repo does.
HARNESS_REPO_LOCKED_NAMES = ("dockerfile*", "containerfile*")

READ_ONLY_TOOLS = {"view", "read", "glob", "grep", "ls", "list", "search", "find", "notebookread", "webfetch",
                   "websearch", "todowrite", "task", "think", "report_progress"}
SHELL_TOOLS = {"bash", "shell", "run_in_terminal", "powershell", "terminal", "exec", "run"}
PATH_KEYS = re.compile(r"(^|_)(path|paths|file|files|file_path|filepath|filename|notebook_path|target|destination|"
                       r"source|old_path|new_path|dir|directory)$", re.I)
WRITE_IN_SHELL = re.compile(r"(>|\btee\b|\bsed\s+-i|\brm\b|\bmv\b|\bcp\b|\bln\b|\bchmod\b|\btruncate\b|"
                            r"\bgit\s+(?:mv|rm|checkout|restore|apply|am|cherry-pick|revert|reset)\b|\bpatch\b|"
                            r"\bperl\s+-[a-z]*i|\bpython3?\b|\bnode\b|\bdd\b|\binstall\b|\brsync\b)")


def norm(path, cwd):
    p = str(path or "").strip().strip("'\"")
    if not p:
        return None
    p = p.replace("\\", "/")
    if os.path.isabs(p):
        root = os.path.realpath(cwd or os.getcwd())
        full = os.path.realpath(p) if os.path.lexists(p) else os.path.normpath(p)
        if not (full + "/").startswith(root.rstrip("/") + "/"):
            return None
        p = os.path.relpath(full, root)
    p = os.path.normpath(p).replace("\\", "/")
    if p.startswith("../") or p == "..":
        return None
    return p.lower()


def _match(p, pattern):
    return fnmatch.fnmatchcase(p, pattern) or (pattern.startswith("**/") and fnmatch.fnmatchcase(p, pattern[3:]))


def is_harness_repo(root):
    root = os.path.realpath(root or os.getcwd())
    return os.path.isfile(os.path.join(root, "harness", "VERSION")) and \
        os.path.isdir(os.path.join(root, "harness", "lib", "harnesslib"))


def locked(p, harness_repo=False):
    if p is None:
        return ""
    for pat in LOCKED_PATTERNS:
        if _match(p, pat) or (pat.endswith("/**") and _match(p + "/x", pat)):
            return pat
    if harness_repo:
        name = p.rsplit("/", 1)[-1]
        for pat in HARNESS_REPO_LOCKED_NAMES:
            if fnmatch.fnmatchcase(name, pat):
                return f"{pat} (harness repo)"
    return ""


def strings(v, key=""):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from strings(x, str(k))
    elif isinstance(v, list):
        for x in v:
            yield from strings(x, key)
    elif isinstance(v, str):
        yield key, v


def decide(event):
    tool = str(event.get("toolName") or event.get("tool_name") or "")
    args = event.get("toolArgs", event.get("tool_input"))
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"command": args}
    cwd = str(event.get("cwd") or os.getcwd())
    t = tool.lower()
    if t in READ_ONLY_TOOLS:
        return ""
    found = []
    hx = is_harness_repo(cwd)
    for key, value in strings(args):
        if t in SHELL_TOOLS or key.lower() in ("command", "cmd", "script"):
            if WRITE_IN_SHELL.search(value):
                for tok in re.split(r"[\s;&|()<>=`]+", value):
                    pat = locked(norm(tok, cwd), hx) if tok and not tok.startswith("-") else ""
                    if pat:
                        found.append((tok, pat))
        elif PATH_KEYS.search(key):
            p = norm(value, cwd)
            pat = locked(p, hx) if p is not None else ""
            if pat:
                found.append((value, pat))
    if not found:
        return ""
    what, pat = found[0]
    return (f"{what[:120]} is agent-locked by the harness ({pat}). A person makes this change; leave it out of "
            "your change and say in the pull request what a person needs to do.")


def main():
    agent = sys.argv[sys.argv.index("--agent") + 1] if "--agent" in sys.argv else "copilot"
    try:
        event = json.loads(sys.stdin.read())
        if not isinstance(event, dict) or not (event.get("toolName") or event.get("tool_name")):
            raise ValueError("not an object")
        reason = decide(event)
    except Exception as exc:  # noqa: BLE001 - cannot read the call: deny (fail closed)
        reason = f"the harness guard could not read this tool call ({type(exc).__name__}), so it is refused"
    if not reason:
        return 0
    if agent == "claude":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                      "permissionDecisionReason": reason}}
    else:
        out = {"permissionDecision": "deny", "permissionDecisionReason": reason}
    print(json.dumps(out))
    print(reason, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
