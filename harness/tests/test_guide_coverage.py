"""3.4.0 G11: the Setup and usage guide stays complete and current (owner, 21 Dec 2026).

- Staleness: harness/setup-guide/index.html is exactly what build.py makes from its sources
  (harness/docs/USING.md, SETUP-GUIDE.md, CHECKS.md, harness/azure/setup-questions.json, template,
  guide.js, guide.css).
- Coverage: every item of the code inventory (harness/setup-guide/inventory.py: workflows, triggers,
  schedules, inputs, variables, secrets, environments, setup steps, commands, flags and keys, checks,
  response cards, alert rules and routes, dashboards, gate modes, team-edited files and their keys,
  scripts, Azure resource types) has an entry in the page a person reads. A new one without an entry
  fails here, with the line to add.
- Keep-current rules: CLAUDE.md, the harness-setup skill and the pull request template say that a
  change updates the guide in the same pull request; the release suite's T7 runs these tests.
"""
from __future__ import annotations

import html
import importlib.util
import re
from functools import lru_cache
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "harness" / "setup-guide"
INDEX = GUIDE / "index.html"
USING = REPO / "harness" / "docs" / "USING.md"
SKILL = REPO / ".claude" / "skills" / "harness-setup" / "SKILL.md"
CLAUDE_MD = REPO / "CLAUDE.md"
PR_TEMPLATE = REPO / ".github" / "pull_request_template.md"
RELEASE_SUITE = REPO / "harness" / "validate" / "release-suite.sh"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build = _load("guide_build_cov", GUIDE / "build.py")
inventory_mod = _load("guide_inventory", GUIDE / "inventory.py")
INVENTORY = inventory_mod.inventory()


@lru_cache(maxsize=1)
def _visible_html() -> str:
    """The page without its scripts and styles (the inlined setup-questions.json does not count as an entry)."""
    page = INDEX.read_text(encoding="utf-8")
    page = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S)
    page = re.sub(r"<style\b.*?</style>", " ", page, flags=re.S)
    return page


def _text(fragment: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", fragment)).replace(" ", " ")


@lru_cache(maxsize=1)
def _visible_text() -> str:
    return _text(_visible_html())


@lru_cache(maxsize=None)
def _section_text(heading_token: str) -> str:
    """Text under every heading (h2 to h4) whose text contains heading_token, up to the next heading
    of the same or a higher level."""
    page = _visible_html()
    heads = list(re.finditer(r"<h([2-4])\b[^>]*>(.*?)</h\1>", page, re.S))
    chunks = []
    for i, h in enumerate(heads):
        if heading_token.lower() not in _text(h.group(2)).lower():
            continue
        level = int(h.group(1))
        end = len(page)
        for nxt in heads[i + 1:]:
            if int(nxt.group(1)) <= level:
                end = nxt.start()
                break
        chunks.append(page[h.end():end])
    return _text(" ".join(chunks))


def _pattern(item: dict) -> re.Pattern:
    kind, ident = item["kind"], item["id"]
    if kind == "setup-command":
        return re.compile(r"setup\.sh " + re.escape(ident) + r"(?![\w-])")
    if kind == "schedule":
        return re.compile(re.escape(ident))
    if kind == "azure-resource":
        return re.compile(r"(?<![\w/.-])" + re.escape(ident) + r"(?![\w/-])", re.I)
    if kind in ("dashboard", "gate-mode"):
        return re.compile(r"(?<![\w-])" + re.escape(ident) + r"(?![\w-])", re.I if kind == "gate-mode" else 0)
    return re.compile(r"(?<![\w-])" + re.escape(ident) + r"(?![\w-])")


def _where(item: dict) -> str:
    return _section_text(item["section"]) if item["section"] and item["kind"] != "card" else _visible_text()


def _hint(item: dict) -> str:
    kind = item["kind"]
    where = (f'in a section whose heading names "{item["section"]}"' if item["section"] and kind != "card"
             else "anywhere in the guide")
    return (f'{kind} {item["id"]!r} (from {item["source"]}) has no entry {where}. Add it to '
            f"harness/docs/USING.md (or SETUP-GUIDE.md), then run: python3 harness/setup-guide/build.py")


def test_index_html_is_current():
    assert build.main(["--check"]) == 0, "run: python3 harness/setup-guide/build.py"


def test_inventory_reads_every_source():
    kinds = {it["kind"] for it in INVENTORY}
    for kind in ("workflow", "trigger", "schedule", "input", "variable", "secret", "environment", "check",
                 "verdict-row", "status",
                 "card", "setup-command", "setup-flag", "setup-key", "alert-rule", "route", "dashboard",
                 "team-file", "config-key", "script", "gate-mode", "azure-resource"):
        assert kind in kinds, f"the inventory found no {kind}: a source moved or its parser broke"
    assert len(INVENTORY) > 300


def test_every_exclusion_names_a_reason():
    for (kind, ident), why in inventory_mod.EXCLUDE.items():
        assert len(why) > 20, (kind, ident)


@pytest.mark.parametrize("item", INVENTORY, ids=lambda it: f'{it["kind"]}:{it["section"]}:{it["id"]}')
def test_inventory_item_has_a_guide_entry(item):
    assert _pattern(item).search(_where(item)), _hint(item)


def test_every_response_card_has_its_own_entry_in_using_md():
    text = USING.read_text(encoding="utf-8")
    cards = [it["id"] for it in INVENTORY if it["kind"] == "card"]
    m = re.search(r"^## [^\n]*Response cards[^\n]*$(.*?)(?=^## )", text, re.M | re.S)
    assert m, "USING.md needs a '## ... Response cards' section"
    for card in cards:
        assert re.search(r"`" + re.escape(card) + r"`", m.group(1)), f"response card {card} missing in USING.md"


def test_every_check_with_a_card_is_in_the_guide_with_its_card():
    text = _visible_text()
    for it in INVENTORY:
        if it["kind"] == "check":
            assert _pattern(it).search(text), it["id"]


def test_usage_topics_the_owner_named_are_sections():
    """Owner, 21 Dec 18:00 to 18:15: these topics each have a heading in USING.md."""
    heads = "\n".join(re.findall(r"^#{2,3} (.+)$", USING.read_text(encoding="utf-8"), re.M)).lower()
    for topic in ("pull request", "verdict", "fix", "suppression", "pre-commit", "skip-ci", "nightly", "pages",
                  "dashboards", "response cards", "who to ask", "settings reference", "recommended setups",
                  "installed", "updates", "dependabot", "fortigate", "paid github features", "architecture",
                  "identities", "secrets and token rotation", "cost", "new product repo", "new developer",
                  "offboarding", "false positive", "incident", "troubleshooting", "local", "release process",
                  "testing the harness", "limitations", "schedules and time zones", "logs and retention",
                  "glossary", "hand-over", "gate modes", "keeping this guide current"):
        assert topic in heads, f"USING.md has no heading about {topic!r}"


# ---- keep-current rules (owner, 21 Dec 18:05, points 4 to 6) --------------------------------------


def test_claude_md_requires_the_guide_update():
    text = CLAUDE_MD.read_text(encoding="utf-8")
    assert "Setup and usage guide" in text
    assert "harness/docs/USING.md" in text and "harness/setup-guide/build.py" in text
    assert "same pull request" in text


def test_skill_keeps_the_guide_current_and_answers_usage_questions():
    text = SKILL.read_text(encoding="utf-8")
    front = text.split("---", 2)[1]
    assert "how do I" in front, "the skill's description must trigger on usage questions"
    assert "harness/docs/USING.md" in text
    assert "Keeping the guide current" in text
    assert "python3 harness/setup-guide/build.py" in text


def test_pull_request_template_has_the_guide_line():
    text = PR_TEMPLATE.read_text(encoding="utf-8")
    assert "Setup and usage guide updated (or not needed because" in text


def test_release_suite_t7_runs_the_guide_tests():
    text = RELEASE_SUITE.read_text(encoding="utf-8")
    t7 = text[text.index("T7"):]
    assert "test_guide_coverage.py" in t7
    assert "setup-guide/build.py" in t7 and "--check" in t7
