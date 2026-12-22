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
import json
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


def test_every_check_id_appears_in_the_guide():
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


# ---- links (owner, 21 Dec: "the guides ... are linked") -----------------------------------------

README_ROOT = REPO / "README.md"
README_HARNESS = REPO / "harness" / "README.md"
CHECKS_YML = REPO / "harness" / "config" / "checks.yml"


def _top(path: Path, lines: int = 40) -> str:
    return "\n".join(path.read_text(encoding="utf-8").splitlines()[:lines])


def test_both_readmes_lead_to_the_guide_and_the_skill_near_the_top():
    for readme in (README_ROOT, README_HARNESS):
        top = _top(readme)
        for needle in ("USING.md", "setup-guide/index.html", "/harness-setup"):
            assert needle in top, f"{readme.relative_to(REPO)} does not point to {needle} in its first 40 lines"


def test_every_internal_link_in_the_page_has_a_target():
    page = INDEX.read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    hrefs = set(re.findall(r'href="#([^"]*)"', page))
    assert len(hrefs) > 60
    missing = sorted(h for h in hrefs if html.unescape(h) not in ids)
    assert not missing, f"index.html links to anchors that do not exist: {missing[:10]}"


def test_page_never_links_to_raw_operator_readme():
    """The operator reference (harness/README.md) is on the page: a link to the .md file opens raw text."""
    raw = re.findall(r'href="[^"#]*harness/README\.md[^"]*"', _visible_html())
    assert not raw, f"index.html links to raw Markdown: {raw[:5]}"


def test_page_says_how_to_start_the_skill_and_skill_names_page_anchors():
    text = _visible_text()
    assert "/harness-setup how do I" in text, "the page must say how to ask the skill a question"
    assert "claude" in text and "clone of the harness repo" in text
    skill = SKILL.read_text(encoding="utf-8")
    for prefix in ("#use-", "#setup-", "#checks-", "#ref-", "#step-", "#card-"):
        assert prefix in skill, f"the skill does not say how to link to {prefix} sections of the page"
    assert "index.html#" in skill


def test_every_check_entry_links_to_its_response_card():
    import sys
    sys.path.insert(0, str(REPO / "harness" / "lib"))
    from harnesslib import checktable
    checks = checktable.load()
    assert len([c for c in checks if c.get("card")]) >= 30, "checks.yml was not read"
    page = _visible_html()
    for card in (it["id"] for it in INVENTORY if it["kind"] == "card"):
        assert f'id="card-{card}"' in page, f"no anchor for response card {card}"
    parts = re.split(r'<a id="check-', page)
    entries = {p.split('"', 1)[0]: p for p in parts[1:]}
    assert len(entries) >= 30, "the checks reference has no check-ID anchors"
    for c in checks:
        if not c.get("card"):
            continue
        assert c["id"] in entries, f"no anchor #check-{c['id']} in the checks reference"
        entry = entries[c["id"]].split("</ul>", 1)[0]
        assert f'href="#card-{c["card"]}"' in entry, f"check {c['id']} does not link to response card {c['card']}"


def test_cards_table_links_back_to_the_checks():
    page = _visible_html()
    for card in ("secret-found", "code-finding"):
        row = page.split(f'id="card-{card}"', 1)[1].split("</tr>", 1)[0]
        assert 'href="#check-' in row, f"the {card} row does not link to its checks"


def test_setup_steps_and_usage_topics_link_both_ways():
    page = _visible_html()
    for s in build.install_steps(build.json.loads(build.QUESTIONS.read_text(encoding="utf-8"))):
        card = page.split(f'id="step-{s["id"]}"', 1)[1].split("</section>", 1)[0]
        assert re.search(r'href="#use-', card), f"step {s['id']} has no link to the usage half of the guide"
        assert re.search(r'href="#setup-', card), f"step {s['id']} has no link to its full setup section"
    setup_md = (REPO / "harness" / "docs" / "SETUP-GUIDE.md").read_text(encoding="utf-8")
    assert "](USING.md" in setup_md, "SETUP-GUIDE.md does not link to USING.md"
    using_md = USING.read_text(encoding="utf-8")
    assert "](SETUP-GUIDE.md" in using_md, "USING.md does not link to SETUP-GUIDE.md"


def test_skill_says_which_section_to_read():
    skill = SKILL.read_text(encoding="utf-8")
    assert "name the section" in skill.lower()
    for flow in ("upgrade", "add-repo", "teardown"):
        assert f"/harness-setup {flow}" in skill or f"`{flow}`" in skill, f"the skill has no flow for {flow}"


# ---- 3.4.0 G13: one setup journey, in order, GitHub and Azure both complete (owner, 21 Dec 2026) ----

JOURNEY = build.load_journey()


def test_every_journey_step_says_why_what_first_how_success_and_failure():
    for st in JOURNEY["github"] + JOURNEY["prove"]:
        for key in ("why", "needs", "do", "success", "if_fails", "see", "who", "number", "title"):
            assert st.get(key), f"journey step {st['id']} has no {key}"
        assert any(d.get("cmd") or d.get("text") for d in st["do"]), f"{st['id']}: nothing to do"
    steps = build.install_steps(build.json.loads(build.QUESTIONS.read_text(encoding="utf-8")))
    for s in steps:
        out = JOURNEY["azure"].get(s["id"]) or {}
        assert out.get("success") and out.get("if_fails"), (
            f"Azure step {s['id']} has no success or failure text in harness/setup-guide/journey.json (azure)")


def test_the_setup_journey_is_on_the_page_in_order():
    page = _visible_html()
    steps = build.install_steps(build.json.loads(build.QUESTIONS.read_text(encoding="utf-8")))
    order = (["welcome", "stage-0", "prep", "stage-1"] + [s["id"] for s in JOURNEY["github"]]
             + ["stage-2", "start", "answers-file"] + ["step-" + s["id"] for s in steps]
             + ["finish", "stage-3"] + [s["id"] for s in JOURNEY["prove"]]
             + ["daytoday", "stage-5", "step-upgrade", "step-add-repo", "step-teardown", "use-top"])
    where = []
    for anchor in order:
        i = page.find(f'id="{anchor}"')
        assert i >= 0, f"the page has no section #{anchor}"
        where.append(i)
    wrong = [order[n + 1] for n in range(len(where) - 1) if where[n + 1] < where[n]]
    assert not wrong, f"the setup journey is out of order at: {wrong}"
    # GitHub comes first: the Azure part says so
    assert "stage 1 (the GitHub part) merged" in page.split('id="start"', 1)[1].split("</section>", 1)[0]
    for st in JOURNEY["github"] + JOURNEY["prove"] + [JOURNEY["prep"]]:
        assert f'data-done="{st["id"]}"' in page, f"{st['id']} has no done box (progress)"
        assert f'data-nav="{st["id"]}"' in page, f"{st['id']} is not in the contents"


def test_welcome_is_three_doors_and_the_page_shows_where_you_are():
    page = _visible_html()
    welcome = page.split('id="welcome"', 1)[1].split("</section>", 1)[0]
    doors = re.findall(r'class="door[^"]*" href="#([^"]+)"', welcome)
    assert doors == ["stage-0", "daytoday", "use-incident-and-page-response-what-to-do-when-paged"], doors
    for needle in ('id="whereami"', 'id="journey-here"', 'data-whatsnext="1"', 'data-whatsnext="2"'):
        assert needle in page, f"the page has no {needle} (you are here, what's next)"
    js = (GUIDE / "guide.js").read_text(encoding="utf-8")
    assert "You are here" in js and "Next:" in js


def test_progress_and_the_skill_cover_the_github_part():
    progress = _load("guide_progress_cov", GUIDE / "progress.py")
    known = progress.known_steps()
    for st in JOURNEY["github"] + JOURNEY["prove"]:
        assert st["id"] in known, f"progress.py refuses journey step {st['id']}"
    skill = SKILL.read_text(encoding="utf-8")
    for needle in ("journey.json", "GitHub part (stage 1)", "Prove it works (stage 3)", "progress.py step gh-"):
        assert needle in skill, f"the skill's setup mode does not cover: {needle}"


# ---- 3.4.0 round 2 review (G16): estate repo steps, drift on every card, day-two outcomes, unique ids ----

def test_no_id_is_used_twice_on_the_page():
    page = re.sub(r"<script.*?</script>", "", _visible_html(), flags=re.S)
    ids = re.findall(r'\sid="([^"]+)"', page)
    twice = sorted({i for i in ids if ids.count(i) > 1})
    assert not twice, f"ids used twice: {twice}"


def test_the_journey_connects_the_product_repos_and_sets_up_the_estate_jobs():
    more = {st["id"]: st for st in JOURNEY["azure_more"]}
    assert set(more) == {"repos", "estate-jobs"}
    repos = json.dumps(more["repos"])
    # 3.4.0 round 4 S1: setup puts the harness repo in the daily watch list itself (no by-hand item)
    assert "add-repo OWNER/APP" in repos and "DAILY_WATCH_REPOS" not in repos
    estate = json.dumps(more["estate-jobs"])
    for needle in ("ESTATE_GITHUB_TOKEN on environment harness-main", "ESTATE_DEPLOYMENTS_TOKEN on environment harness-estate",
                   "repos:", "estate-github.yml", "ESTATE_GITHUB_HEARTBEAT_URL", "never as a repo secret"):
        assert needle in estate, needle
    page = _visible_html()
    order = ["step-" + s for s in ("core", "core-reader")] + ["repos", "estate-jobs", "finish"]
    where = [page.find(f'id="{a}"') for a in order]
    assert all(w >= 0 for w in where) and where == sorted(where), list(zip(order, where))
    for st in more.values():
        assert f'data-done="{st["id"]}"' in page and f'data-nav="{st["id"]}"' in page
    progress = _load("guide_progress_more", GUIDE / "progress.py")
    known = progress.known_steps()
    assert {"repos", "estate-jobs"} <= known


def test_every_azure_card_says_what_to_do_about_drift():
    for sid, out in JOURNEY["azure"].items():
        assert "#setup-216-drift" in out["if_fails"] and "--overwrite-drift" in out["if_fails"], sid
    for sid, out in JOURNEY["day_two"].items():
        for key in ("why", "needs", "success", "if_fails"):
            assert out.get(key), f"day-two card {sid} has no {key}"
    page = _visible_html()
    for sid in ("upgrade", "add-repo", "teardown"):
        card = page.split(f'id="step-{sid}"', 1)[1].split("</section>", 1)[0]
        assert "Success looks like" in card and "If it fails" in card, sid
        assert ("type the resource group name" in card) == (sid == "teardown"), sid
    teardown = page.split('id="step-teardown"', 1)[1].split("</section>", 1)[0]
    assert "github|harness|all" not in teardown and "TARGET is <code>github</code>" in teardown


# ---- 3.4.0 round 3 review (G17): no number clash between the page and SETUP-GUIDE, estate-jobs kind ----

def test_read_more_labels_to_setup_guide_parts_1_and_2_leave_the_number_out():
    """round 3 R3-6: the page numbers its Azure steps 2.1 to 2.12 in another order than SETUP-GUIDE part 2."""
    labels = re.findall(r"Setup guide: ([^<]+)</a>", _visible_html())
    assert labels
    assert not [x for x in labels if re.match(r"[12]\.\d+ ", x)], labels
    assert "Setup guide: Remove a part" in _visible_html()


def test_the_journeys_inline_links_name_the_section_not_a_number():
    text = json.dumps(JOURNEY)
    assert not re.findall(r"\[Setup guide \d+\.\d+\]", text)
    assert not re.findall(r"\[\d+\.\d+\]\(#setup-", text)
    assert "[Setup guide, Drift](#setup-216-drift" in text
    assert "ran in 2.11" not in text and "(2.10)" not in text and "(2.9)" not in text


def test_estate_jobs_stays_listed_for_github_plus_azure():
    """round 3 N6, verified and kept: the estate jobs need github-alerts (estate-jobs-missed) and
    core-reader (part core), both in "GitHub plus Azure", not the Azure and Entra kit; hiding the step
    there would leave estate-jobs-missed firing with no step that sets up its jobs."""
    items = {i["id"]: i for i in build.journey_order(JOURNEY, [])}
    assert items["estate-jobs"]["estate"] is False and items["estate-jobs"]["optional"] is True
