"""Self-improvement baseline (4.0.0, group B1): the labels, the environment, the variables, the secret
rule and the CODEOWNERS floor for agent-locked paths.

Every name comes from harness/lib/harnesslib/selfimprove/names.py (the one list; scratchpad contract
naming-400.md section 5). That file is plain standard library, so it is loaded by path: repo-baseline
stays standard library only and never imports the rest of the harness library.

repo-baseline never sets HARNESS_SELF_IMPROVE (the master switch): `setup.sh self-improve on|off`
does. It never stores or reads a secret value: it reads secret NAMES to check that none of the
self-improvement secrets sits at repo level, where a workflow on a pull request branch could read it.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

NAMES_FILE = Path(__file__).resolve().parents[3] / "lib" / "harnesslib" / "selfimprove" / "names.py"


def _load_names():
    spec = importlib.util.spec_from_file_location("_harness_si_names", NAMES_FILE)
    if spec is None or spec.loader is None:  # pragma: no cover - the file ships with the harness
        raise ImportError(f"cannot load {NAMES_FILE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


names = _load_names()

ENVIRONMENT = names.ENVIRONMENT
VAR_SWITCH = names.VAR_SWITCH
VARIABLES = tuple(names.VARIABLES)
# Variables baseline.toml may give a value to ([harness_variables] self_improve). Never the switch.
MANAGED_VARIABLES = tuple(v for v in VARIABLES if v != VAR_SWITCH)
SECRETS = tuple(names.SECRETS)
# Any repo-level secret in the self-improvement name space counts, not only today's four.
SECRET_PREFIX = "HARNESS_SI_"
# The settings files that grant an exception or decide who may start agent work: the security owner
# alone owns them (config.SETTINGS_FILES). flaky-tests.yml: harnesslib/selfimprove/flaky.py QUARANTINE_FILE.
SETTINGS_FILES = (names.SETTINGS_FILE, names.IGNORES_FILE, "flaky-tests.yml")


def labels() -> list[dict]:
    """[{name, color, description}] every self-improvement label (names.LABELS), in contract order."""
    return [{"name": n, "color": c.lstrip("#").lower(), "description": d} for n, (c, d) in names.LABELS.items()]


def variable_on(value) -> bool:
    """The switch rule (names/config): exactly "on", after trimming, is on; anything else is off."""
    return isinstance(value, str) and value.strip() == "on"


# A value that looks like a credential. Variables are not secret and are printed by plan; a token
# pasted into baseline.toml by mistake is refused before anything is printed or sent.
_SECRETISH = re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{10,}"
                        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[abprs]-[A-Za-z0-9-]{10,})")
_VALUE_OK = re.compile(r"[A-Za-z0-9 ,._:/@\[\]-]*")


def config_problems(values) -> list[str]:
    """Problems with [harness_variables] self_improve (a table: variable name -> value)."""
    key = "harness_variables.self_improve"
    if not isinstance(values, dict):
        return [f"{key} must be a table of variable name = value"]
    errors: list[str] = []
    for name, value in values.items():
        if name == VAR_SWITCH:
            errors.append(f"{key}: {VAR_SWITCH} is the master switch; set it with `setup.sh self-improve on|off`, "
                          "never in baseline.toml")
        elif name in SECRETS or (name.startswith(SECRET_PREFIX) and name not in MANAGED_VARIABLES):
            errors.append(f"{key}: {name} is not a self-improvement variable"
                          + (" (it is a secret: an environment secret in "
                             f"'{ENVIRONMENT}', never in a file)" if name in SECRETS else ""))
        elif name not in MANAGED_VARIABLES:
            errors.append(f"{key}: unknown variable {name} (one of {', '.join(MANAGED_VARIABLES)})")
        elif not isinstance(value, str):
            errors.append(f"{key}.{name} must be text (\"\" = not managed here)")
        elif _SECRETISH.search(value):
            errors.append(f"{key}.{name} looks like a credential: variables are not secret. Remove it and "
                          f"put the credential in environment '{ENVIRONMENT}' as a secret")
        elif not _VALUE_OK.fullmatch(value):
            errors.append(f"{key}.{name}: only letters, digits, spaces and , . _ : / @ - [ ] are allowed")
    return errors


def managed_values(cfg: dict) -> dict[str, str]:
    """{variable: value} that plan writes and verify compares: the non-empty values in
    [harness_variables] self_improve. An empty value means not managed by repo-baseline (setup sets it)."""
    values = (cfg.get("harness_variables") or {}).get("self_improve") or {}
    return {n: values[n].strip() for n in MANAGED_VARIABLES if isinstance(values.get(n), str) and values[n].strip()}


def secret_hits(listing) -> list[str]:
    """Self-improvement secret names in a secrets listing ({"secrets": [{"name": ...}]})."""
    found = []
    for s in (listing or {}).get("secrets") or []:
        n = str((s or {}).get("name") or "")
        if n in SECRETS or n.upper().startswith(SECRET_PREFIX):
            found.append(n)
    return sorted(set(found))


# ---------------------------------------------------------------- CODEOWNERS floor for agent-locked paths
# harnesslib/agentpaths.py (HX-BOTPR) refuses an agent pull request that touches these; a code owner's
# review is what stops a person's pull request (or a person pushing an agent's change) from changing
# them unseen. Outside the settings folder and /.github/ (both owned already). CODEOWNERS is
# case-sensitive and the last matching line wins; the unanchored patterns match in every folder.
# (pattern, owner role): "both" = dev lead and security owner, "sec" = the security owner alone.
AGENT_LOCKED_PATTERNS: tuple[tuple[str, str], ...] = (
    ("AGENTS.md", "both"),          # instructions every coding agent reads
    ("CLAUDE.md", "both"),
    ("**/.claude/", "both"),        # Claude Code settings and hooks
    (".gitattributes", "both"),     # how git reads the tree
    (".gitmodules", "both"),
    ("action.yml", "both"),         # a local action outside .github/
    ("action.yaml", "both"),
    (".gitleaksignore", "sec"),     # scanner ignore files are suppressions
    (".semgrepignore", "sec"),
    (".trivyignore", "sec"),
)

# Paths verify probes against the default branch's CODEOWNERS (codeowners.floor): each must have a real
# owner. Agent files under /.github/ are probed too, so a CODEOWNERS that owns only the workflows folder
# does not pass. Nested probes prove the unanchored patterns.
AGENT_LOCKED_PROBES = (
    ".github/hooks/harness-guard.json",
    ".github/agents/harness-self-improve.agent.md",
    ".github/copilot-instructions.md",
    ".github/instructions/example.instructions.md",
    "AGENTS.md",
    "src/App/AGENTS.md",
    "CLAUDE.md",
    "src/App/CLAUDE.md",
    ".claude/settings.json",
    "src/App/.claude/settings.json",
    ".gitattributes",
    "src/App/.gitattributes",
    ".gitmodules",
    "action.yml",
    "tools/local-action/action.yml",
    ".gitleaksignore",
    ".semgrepignore",
    ".trivyignore",
)


def codeowners_lines(owner: str) -> str:
    """CODEOWNERS lines giving every agent-locked pattern to one owner (tests and samples)."""
    return "".join(f"{p} {owner}\n" for p, _ in AGENT_LOCKED_PATTERNS)
