"""harness/config/integrity.yml: the integrity checks and the lock's paths (beta.5, PR A).

load() refuses (ConfigError) a check with no runs_in or no mode, any unknown key at any level, a
value outside the allowed set, and a module name that is not a plain module of harnesslib.integrity.
The file is locked (agentpaths, Integrity lock, code owners); a refusal is an ERROR, never a pass.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

CONFIG_REL = "harness/config/integrity.yml"
TOP_KEYS = frozenset({"version", "checks", "budget_s", "lock_paths", "new_fragment_paths", "docs_only", "docs_never",
                      "phrases_exempt", "labels"})
CHECK_KEYS = frozenset({"runs_in", "mode", "module", "binds"})
RUNS_IN = ("all", "harness")
MODES = ("light", "full")
BINDS = ("everyone", "agent", "agent_block_person_warn", "agent_block_person_notice")
LABEL_KEYS = frozenset({"change", "loosen"})
_MODULE = re.compile(r"^[a-z][a-z0-9_]*$")


class ConfigError(Exception):
    """integrity.yml cannot be used: every integrity run is an ERROR until a person fixes it."""


@dataclass(frozen=True)
class Check:
    id: str
    runs_in: str            # all | harness
    mode: str               # light | full
    module: str             # harnesslib.integrity.<module>
    binds: str              # everyone | agent | agent_block_person_warn | agent_block_person_notice


@dataclass(frozen=True)
class Config:
    checks: tuple = ()                      # of Check, in file order
    budget_s: dict = field(default_factory=dict)
    lock_paths: tuple = ()
    new_fragment_paths: tuple = ()
    docs_only: tuple = ()
    docs_never: tuple = ()
    phrases_exempt: tuple = ()
    labels: dict = field(default_factory=dict)   # {"change": ..., "loosen": ...}

    def check(self, check_id: str) -> Check | None:
        return next((c for c in self.checks if c.id == check_id), None)

    def for_run(self, mode: str, central: bool) -> list:
        """The checks a job runs: light runs mode-light checks; full runs both. runs_in harness only
        in the harness repo (central)."""
        modes = ("light",) if mode == "light" else ("light", "full")
        return [c for c in self.checks if c.mode in modes and (c.runs_in == "all" or central)]

    @property
    def label_change(self) -> str:
        return self.labels.get("change", "harness-integrity-change")

    @property
    def label_loosen(self) -> str:
        return self.labels.get("loosen", "harness-integrity-loosen")


def default_path() -> Path:
    from .. import paths
    return paths.home() / "config" / "integrity.yml"


def _strs(doc: dict, key: str) -> tuple:
    v = doc.get(key, [])
    if v is None:
        v = []
    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
        raise ConfigError(f"integrity.yml: {key} must be a list of non-empty strings")
    return tuple(x.strip().lower() if key != "phrases_exempt" else x.strip() for x in v)


def parse(text: str) -> Config:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"integrity.yml is not valid YAML: {str(exc).splitlines()[0]}") from None
    if not isinstance(doc, dict):
        raise ConfigError("integrity.yml must be a mapping")
    unknown = set(doc) - TOP_KEYS
    if unknown:
        raise ConfigError(f"integrity.yml: unknown key(s) {', '.join(sorted(map(str, unknown)))}")
    if doc.get("version") != 1:
        raise ConfigError("integrity.yml: version must be 1")
    raw = doc.get("checks")
    if not isinstance(raw, dict) or not raw:
        raise ConfigError("integrity.yml: checks must be a non-empty mapping")
    checks = []
    for cid, spec in raw.items():
        if not isinstance(cid, str) or not re.match(r"^INT-[A-Z0-9-]+$", cid):
            raise ConfigError(f"integrity.yml: check id {cid!r} must look like INT-NAME")
        if not isinstance(spec, dict):
            raise ConfigError(f"integrity.yml: {cid} must be a mapping")
        bad = set(spec) - CHECK_KEYS
        if bad:
            raise ConfigError(f"integrity.yml: {cid} has unknown key(s) {', '.join(sorted(map(str, bad)))}")
        for key in ("runs_in", "mode", "module"):
            if key not in spec:
                raise ConfigError(f"integrity.yml: {cid} has no {key}")
        runs_in, mode, module = spec["runs_in"], spec["mode"], spec["module"]
        binds = spec.get("binds", "everyone")
        if runs_in not in RUNS_IN:
            raise ConfigError(f"integrity.yml: {cid} runs_in must be one of {', '.join(RUNS_IN)}")
        if mode not in MODES:
            raise ConfigError(f"integrity.yml: {cid} mode must be one of {', '.join(MODES)}")
        if binds not in BINDS:
            raise ConfigError(f"integrity.yml: {cid} binds must be one of {', '.join(BINDS)}")
        # The module is always harnesslib.integrity.<name>: a plain name, never a path or a dotted name
        # outside integrity/ (a harness check's code must be base code under integrity/).
        if not isinstance(module, str) or not _MODULE.match(module):
            raise ConfigError(f"integrity.yml: {cid} module must be a plain module name under harnesslib/integrity/")
        checks.append(Check(cid, runs_in, mode, module, binds))
    budget = doc.get("budget_s") or {}
    if not isinstance(budget, dict) or not all(isinstance(v, int) and v > 0 for v in budget.values()):
        raise ConfigError("integrity.yml: budget_s must map names to positive whole seconds")
    labels = doc.get("labels") or {}
    if not isinstance(labels, dict) or set(labels) - LABEL_KEYS or not all(isinstance(v, str) and v for v in labels.values()):
        raise ConfigError("integrity.yml: labels takes only change and loosen, each a label name")
    return Config(tuple(checks), dict(budget), _strs(doc, "lock_paths"), _strs(doc, "new_fragment_paths"),
                  _strs(doc, "docs_only"), _strs(doc, "docs_never"), _strs(doc, "phrases_exempt"), dict(labels))


def load(path: str | Path | None = None) -> Config:
    """The config from path (default: this harness tree's harness/config/integrity.yml)."""
    p = Path(path) if path else default_path()
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"integrity.yml cannot be read: {exc.strerror or exc}") from None
    return parse(text)


def matches(path: str, patterns) -> str:
    """The first pattern that matches the lower-cased repo path ('' when none). fnmatch, where * also
    crosses '/'; a leading **/ also matches at the top level."""
    p = str(path or "").lower()
    while p.startswith("./"):
        p = p[2:]
    for pat in patterns:
        if fnmatch.fnmatchcase(p, pat) or (pat.startswith("**/") and fnmatch.fnmatchcase(p, pat[3:])):
            return pat
    return ""
