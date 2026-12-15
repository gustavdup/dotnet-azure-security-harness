"""Paging rules: the `advisory_watch` section of alert-routes.yml (load_rules). Until 3.2.x they
were a separate paging-rules.yml; that file name is still read in 3.3.x, with a note.

A rule is a mapping of conditions that must all hold. Supported conditions:
  kev: true|false
  severity: [critical, high, ...]
  internet_facing: true|false
  confidence: high|low
  feeds: [cisa_kev, ...]
A match pages when any rule holds. Enforced in code whatever the file says: a page_when rule must
say `kev: true` (only KEV pages), and low-confidence matches never page.

notify_when: rules with the same conditions that never page. A match that holds one goes to the
teams route (ag-harness-notify on the Azure side) and is escalated when still open after
`escalate_if_open_hours` (an Azure rule). `item` names its not_wake_up entry in alert-routes.yml.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .manifest import ConfigError, load_yaml
from .models import CONFIDENCES, SEVERITIES, Match

_ALLOWED = {"name", "kev", "severity", "internet_facing", "confidence", "feeds"}
_NOTIFY_ALLOWED = _ALLOWED | {"route", "escalate_if_open_hours", "item"}
SECTION = "advisory_watch"          # the section of alert-routes.yml these rules live in
LEGACY_NAME = "paging-rules.yml"    # read in 3.3.x only, with a note


@dataclass
class Rules:
    page_when: list[dict] = field(default_factory=list)
    unknown_version_confidence: str = "high"
    infra_escalate_after: int = 2
    infra_escalation_severity: str = "high"
    notify_when: list[dict] = field(default_factory=list)


def _check_conditions(r: dict) -> None:
    sev = r.get("severity")
    if sev is not None and (not isinstance(sev, list) or any(s not in SEVERITIES for s in sev)):
        raise ConfigError(f"rule {r.get('name')}: severity must be a list of {SEVERITIES}")
    if "confidence" in r and r["confidence"] not in CONFIDENCES:
        raise ConfigError(f"rule {r.get('name')}: confidence must be high or low")


def parse_rules(data: dict) -> Rules:
    rules = data.get("page_when")
    if not isinstance(rules, list) or not rules:
        raise ConfigError("paging rules need a non-empty 'page_when' list")
    for r in rules:
        if not isinstance(r, dict):
            raise ConfigError("each page_when entry must be a mapping")
        bad = set(r) - _ALLOWED
        if bad:
            raise ConfigError(f"unknown paging rule keys: {sorted(bad)}")
        if r.get("kev") is not True:
            raise ConfigError(f"page_when {r.get('name', 'unnamed rule')}: only KEV pages; a page_when rule needs "
                              "`kev: true` (a non-KEV match goes to the teams route: use notify_when)")
        _check_conditions(r)
    notify = data.get("notify_when") or []
    if not isinstance(notify, list):
        raise ConfigError("notify_when must be a list")
    for r in notify:
        if not isinstance(r, dict):
            raise ConfigError("each notify_when entry must be a mapping")
        bad = set(r) - _NOTIFY_ALLOWED
        if bad:
            raise ConfigError(f"unknown notify_when keys: {sorted(bad)}")
        _check_conditions(r)
        if r.get("route", "teams") != "teams":
            raise ConfigError(f"notify_when {r.get('name')}: route must be teams (a page is a page_when rule)")
        hours = r.get("escalate_if_open_hours")
        if hours is not None and (isinstance(hours, bool) or not isinstance(hours, int) or hours < 1):
            raise ConfigError(f"notify_when {r.get('name')}: escalate_if_open_hours must be a positive whole number")
    uvc = data.get("unknown_version_confidence", "high")
    if uvc not in CONFIDENCES:
        raise ConfigError("unknown_version_confidence must be high or low")
    infra = data.get("infra") or {}
    after = infra.get("escalate_after_consecutive", 2)
    if not isinstance(after, int) or after < 1:
        raise ConfigError("infra.escalate_after_consecutive must be a positive integer")
    esc_sev = infra.get("escalation_severity", "high")
    if esc_sev not in SEVERITIES:
        raise ConfigError("infra.escalation_severity is not a valid severity")
    return Rules(rules, uvc, after, esc_sev, notify)


def _rule_holds(rule: dict, m: Match) -> bool:
    if "kev" in rule and bool(m.advisory.kev) != bool(rule["kev"]):
        return False
    if "severity" in rule and m.severity not in rule["severity"]:
        return False
    if "internet_facing" in rule and m.component.internet_facing != bool(rule["internet_facing"]):
        return False
    if "confidence" in rule and m.confidence != rule["confidence"]:
        return False
    if "feeds" in rule and m.advisory.feed not in rule["feeds"]:
        return False
    return True


def should_page(m: Match, rules: Rules) -> tuple[bool, str | None]:
    if m.confidence != "high":
        return False, None
    for rule in rules.page_when:
        if _rule_holds(rule, m):
            return True, rule.get("name", "unnamed rule")
    return False, None


def notify_rule(m: Match, rules: Rules) -> dict | None:
    """The first notify_when rule that holds for a high-confidence match, or None."""
    if m.confidence != "high":
        return None
    for rule in rules.notify_when:
        if _rule_holds(rule, m):
            return rule
    return None


def load_rules(path: Path, default: Path | None = None) -> tuple[Rules, list[str]]:
    """The one loader for the paging rules. `path`: an alert-routes.yml (its advisory_watch
    section), or a 3.2.x paging-rules.yml. `default`: the harness's own alert-routes.yml, used when
    `path` is an alert-routes.yml from before 3.3.0 without the section. Returns the rules and the
    notes to show (the old file name or a missing section; read for one release)."""
    path = Path(path)
    data = load_yaml(path)
    if SECTION in data:
        section = data[SECTION]
        if not isinstance(section, dict):
            raise ConfigError(f"{path.name}: {SECTION} must be a mapping")
        return parse_rules(section), []
    if "page_when" in data:
        return parse_rules(data), [
            f"{path.name}: the paging rules moved into alert-routes.yml (section {SECTION}) in 3.3.0; "
            f"{LEGACY_NAME} is read for 3.3.x only. Move its content under `{SECTION}:` and delete it"]
    legacy = path.parent / LEGACY_NAME
    if legacy.is_file():
        return parse_rules(load_yaml(legacy)), [
            f"{path.name} has no {SECTION} section, so {legacy.name} next to it was read (3.3.x only). "
            f"Move its content under `{SECTION}:` in {path.name} and delete {legacy.name}"]
    if default is not None and Path(default).resolve() != path.resolve():
        rules, _ = load_rules(Path(default))
        return rules, [
            f"{path.name} has no {SECTION} section (an alert-routes.yml from before 3.3.0): the harness's "
            f"paging rules were used. Copy the {SECTION} section from harness/templates/settings/alert-routes.yml"]
    raise ConfigError(f"{path.name}: no {SECTION} section (the paging rules, merged from {LEGACY_NAME} in 3.3.0)")
