"""Paging rules, loaded from paging-rules.yml.

A rule is a mapping of conditions that must all hold. Supported conditions:
  kev: true|false
  severity: [critical, high, ...]
  internet_facing: true|false
  confidence: high|low
  feeds: [cisa_kev, ...]
A match pages when any rule holds. Low-confidence matches never page, whatever
the rules say (this is enforced in code as well as stated in the file).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .manifest import ConfigError
from .models import CONFIDENCES, SEVERITIES, Match

_ALLOWED = {"name", "kev", "severity", "internet_facing", "confidence", "feeds"}


@dataclass
class Rules:
    page_when: list[dict] = field(default_factory=list)
    unknown_version_confidence: str = "high"
    infra_escalate_after: int = 2
    infra_escalation_severity: str = "high"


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
        sev = r.get("severity")
        if sev is not None and (not isinstance(sev, list) or any(s not in SEVERITIES for s in sev)):
            raise ConfigError(f"rule {r.get('name')}: severity must be a list of {SEVERITIES}")
        if "confidence" in r and r["confidence"] not in CONFIDENCES:
            raise ConfigError(f"rule {r.get('name')}: confidence must be high or low")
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
    return Rules(rules, uvc, after, esc_sev)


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
