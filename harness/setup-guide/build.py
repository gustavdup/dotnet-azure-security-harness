#!/usr/bin/env python3
"""Build harness/setup-guide/index.html, the Setup and usage guide, from its sources.

Sources (edit these, never index.html):
- harness/docs/USING.md: how to use the harness, for anyone on the team (the usage source);
- harness/docs/SETUP-GUIDE.md and harness/azure/setup-questions.json: how to set it up (the setup
  sources; the JSON drives the step-by-step Azure part and its settings fields);
- harness/docs/CHECKS.md: the checks reference (generated from harness/config/checks.yml).
harness/tests/test_guide_coverage.py checks that the page is current and that every item of the code
inventory (harness/setup-guide/inventory.py) has an entry.

The page is one file because a page opened from disk cannot load a second data file with fetch.
This script inlines the questions file, the three documents (rendered from a small Markdown subset:
headings, paragraphs, lists, tables, code, links, bold), guide.css and guide.js into template.html,
pre-renders every step and every setting field (so a test can prove that no secret ever gets a
field), and pins the inline script with a sha256 hash in the Content-Security-Policy.

    python3 harness/setup-guide/build.py           write index.html
    python3 harness/setup-guide/build.py --check   exit 1 when index.html is not up to date
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
QUESTIONS = REPO / "harness" / "azure" / "setup-questions.json"
OUT = HERE / "index.html"
JOURNEY = HERE / "journey.json"  # the stages in order, the GitHub and proof steps (also read by the skill)
DOCS_DIR = REPO / "harness" / "docs"
# (prefix of the anchors, file, label in the navigation). Order = order on the page.
DOCS = (
    ("use", DOCS_DIR / "USING.md", "How to use the harness"),
    ("setup", DOCS_DIR / "SETUP-GUIDE.md", "Setup guide, full text"),
    ("checks", DOCS_DIR / "CHECKS.md", "Checks reference"),
    # The operator reference: on the page, so the guide's links into it work offline (a link to the
    # .md file would open raw text, and the anchors would do nothing).
    ("ref", REPO / "harness" / "README.md", "Operator reference"),
)
# Anchors of the page (the skill names them, so a person can jump to the right place):
#   #use-<slug>     a heading of USING.md          #setup-<slug>  a heading of SETUP-GUIDE.md
#   #checks-<slug>  a heading of CHECKS.md         #ref-<slug>    a heading or <a id> of harness/README.md
#   #step-<id>      a setup step or command card   #card-<name>   a response card (the cards table)
#   #check-<ID>     a check in the checks reference
# <slug> is GitHub's: lower case, punctuation and backticks dropped, spaces turned into hyphens.

PART_LABEL = {
    "core": "Core",
    "github": "GitHub part, upgraded with the harness",
    "estate": "Azure and Entra, yours after install",
}
SCOPE_TEXT = {"group": "the resource group", "resource group": "the resource group", "subscription": "the subscription"}
SKILL_COMMAND = "/harness-setup"
# Steps that write resources rule W-4 watches (action groups, alert rules, data collection rules,
# tables, Logic Apps, diagnostic settings): running them pages the on-call person (3.4.0 VERIFY).
# A step in setup-questions.json can say so itself with "pages": true or false.
PAGING_STEPS = {"core", "notify", "estate-logs", "github-alerts", "estate-alerts", "estate-vpn", "upgrade"}
PAGES_TEXT = (
    "Running this step pages the on-call person: alert rule W-4 sees the harness's own writes "
    "(action groups, alert rules, data collection rules, tables, Logic Apps or diagnostic settings) "
    "and pages at W-4's level in alert-routes.yml (text by default: SMS and e-mail). Tell them before you run it; "
    "the page is expected and needs no action."
)
# "Read more" links of each step card: its full section in the setup guide, then the usage topics.
# test_guide_coverage.py checks that every step has both kinds and that every anchor exists.
SEE = {
    "core": ["setup-23-step-core-results-pipeline-and-github-connection", "use-15-identities-and-permissions",
             "use-16-azure-resources"],
    "notify": ["setup-24-step-notify-who-gets-alerts", "use-what-reaches-whom",
               "use-incident-and-page-response-what-to-do-when-paged", "setup-64-rotate-the-on-call-person"],
    "estate-logs": ["setup-25-step-estate-logs-azure-and-entra-logs-into-the-workspace", "use-22-logs-and-retention"],
    "github-alerts": ["setup-26-step-github-alerts-harness-alert-rules", "use-azure-alert-rules-reference",
                      "use-alert-routes-reference"],
    "github-dashboards": ["setup-27-step-github-dashboards-the-github-dashboards", "use-6-dashboards"],
    "estate-alerts": ["setup-28-step-estate-alerts-azure-and-entra-alert-rules-starter-kit", "use-alert-routes-reference",
                      "use-azure-alert-rules-reference"],
    "estate-dashboard": ["setup-29-step-estate-dashboard-the-azure-and-entra-dashboard", "use-6-dashboards"],
    "estate-vpn": ["setup-210-step-estate-vpn-optional-vpn-sign-in-alerts", "use-13-fortigate"],
    "core-reader": ["setup-212-step-core-reader-optional-read-only-identity-for-the-estate-jobs",
                    "use-15-identities-and-permissions"],
    "upgrade": ["setup-215-upgrade-the-harness-in-azure", "use-11-how-the-harness-updates"],
    "add-repo": ["setup-217-connect-one-more-repo", "use-19-onboarding-a-new-product-repo"],
    "teardown": ["setup-219-remove-a-part", "use-21-offboarding-and-teardown"],
}
# Commands with a card of their own under "After the install": they change Azure like a step.
DAY_TWO = ("upgrade", "add-repo", "teardown")
EMAIL_CONFIRM_TEXT = (
    "After this step, every newly added e-mail receiver gets a message from Microsoft with a one-time "
    "confirmation code. They must enter it within 30 minutes, or they get no alerts. Tell them before you apply."
)


def pages(step: dict) -> bool:
    for field in ("pages_w4", "pages"):
        if field in step:
            return bool(step[field])
    return step.get("id") in PAGING_STEPS


def install_steps(data: dict) -> list[dict]:
    """The install steps (kind "step"); commands such as status or teardown are not steps."""
    steps = [s for s in data.get("steps") or [] if s.get("kind", "step") == "step"]
    return sorted(steps, key=lambda s: (s.get("number") is None, s.get("number") or 0))


ROLE_RX = re.compile(r"^(?P<role>[A-Za-z][A-Za-z ]*?) on the (?P<scope>resource group|subscription)\b")


def removable_roles(step: dict) -> list[dict]:
    """Azure roles a step needs, as {role, scope}, from strings like "Owner on the resource group"
    or "Monitoring Contributor or Owner on the subscription". Other rights (GitHub admin, an Entra
    role, a provider) have no removal command here."""
    out = []
    for r in step.get("roles") or []:
        if isinstance(r, dict):
            out.append({"role": r.get("role", ""), "scope": r.get("scope", "group")})
            continue
        m = ROLE_RX.match(str(r))
        if not m:
            continue
        scope = "group" if m.group("scope") == "resource group" else "subscription"
        for role in m.group("role").split(" or "):
            entry = {"role": role.strip(), "scope": scope}
            if entry not in out:
                out.append(entry)
    return out


def enum_of(key: dict) -> list[str]:
    """Choices when the pattern is a plain list, for example ^(none|entra-signin)$."""
    m = re.fullmatch(r"\^\(([A-Za-z0-9_|-]+)\)\$", key.get("pattern") or "")
    return m.group(1).split("|") if m else []


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def askable(key: dict) -> bool:
    return (key.get("ask") in ("always", "advanced") and key.get("sensitive") != "secret"
            and key.get("saved", True) is not False)


def role_text(r) -> str:
    if isinstance(r, str):
        return r
    text = r.get("role", "")
    scope = r.get("scope")
    if scope:
        text += " on " + SCOPE_TEXT.get(scope, scope)
    if r.get("when"):
        text += " (only when " + r["when"] + ")"
    return text


def cmdbox(text: str, label: str = "", attrs: str = "") -> str:
    lab = f'<span class="label">{esc(label)}</span>' if label else ""
    return f'<div class="cmdbox"{attrs}>{lab}{esc(text)}</div>'


def field_html(key: dict) -> str:
    kid = key["id"]
    label = key.get("question") or kid
    help_text = key.get("help") or ""
    default = key.get("default")
    extra = ' data-contact="yes" autocomplete="off"' if key.get("sensitive") == "contact" else ' autocomplete="off"'
    choices = enum_of(key)
    if choices:
        opts = "".join(
            f'<option value="{esc(v)}"{" selected" if str(v) == str(default) else ""}>{esc(v)}</option>'
            for v in choices
        )
        control = f'<select id="f-{esc(kid)}" data-key="{esc(kid)}"{extra}>{opts}</select>'
    else:
        ph = key.get("example") or ""
        val = "" if default in (None, "") else str(default)
        if val.startswith("="):
            ph, val = "empty: the same as " + val[1:], ""
        control = (
            f'<input type="text" id="f-{esc(kid)}" data-key="{esc(kid)}" value="{esc(val)}" '
            f'placeholder="{esc(ph)}" spellcheck="false"{extra}>'
        )
    help_html = f'<div class="help">{esc(help_text)}</div>' if help_text else ""
    when = f' data-when="{esc(key["when"])}"' if key.get("when") else ""
    return (
        f'<div class="field"{when}><label for="f-{esc(kid)}">{esc(label)}<span class="key">{esc(kid)}</span></label>'
        f'{control}{help_html}<div class="err" id="err-{esc(kid)}"></div></div>'
    )


def secret_html(key: dict) -> str:
    kid = key["id"]
    name = key.get("question") or kid
    label = f"<code>{esc(kid)}</code>" if name == kid else f"<strong>{esc(name)}</strong> (<code>{esc(kid)}</code>)"
    return (
        f'<div class="field secret">{label} is a secret. This page has no field for it and setup.env never holds it. '
        f'Set it in your own shell just before you run the step, without it landing in your shell history:'
        f'{cmdbox("read -rs " + kid + " && export " + kid)}{esc(key.get("help") or "")}</div>'
    )


def keys_html(keys: list[dict]) -> str:
    always = [k for k in keys if askable(k) and k.get("ask") == "always"]
    advanced = [k for k in keys if askable(k) and k.get("ask") == "advanced"]
    secrets = [k for k in keys if k.get("sensitive") == "secret"]
    parts = [field_html(k) for k in always]
    if advanced:
        parts.append(
            '<details class="more"><summary>More settings (optional, the defaults are fine for most teams)</summary>'
            + "".join(field_html(k) for k in advanced)
            + "</details>"
        )
    parts.extend(secret_html(k) for k in secrets)
    return "\n".join(parts)


def answers_of(q: dict) -> list[tuple[str, str]]:
    out = []
    for a in q.get("answers") or []:
        if isinstance(a, dict):
            out.append((str(a.get("value")), str(a.get("label") or a.get("value"))))
        else:
            out.append((str(a), str(a).capitalize()))
    return out


def question_html(q: dict) -> str:
    name = "q-" + q["id"]
    default = str(q.get("default", ""))
    mark = ' data-default="yes"'
    radios = "".join(
        f'<label><input type="radio" name="{esc(name)}" value="{esc(v)}" data-question="{esc(q["id"])}"'
        f'{mark if v == default else ""}> {esc(label)}</label>'
        for v, label in answers_of(q)
    )
    help_html = f'<div class="help">{esc(q.get("help"))}</div>' if q.get("help") else ""
    return (
        f'<div class="field"><label>{esc(q.get("question") or q["id"])}</label>'
        f'<div class="radio">{radios}</div>{help_html}</div>'
    )


def step_html(step: dict, keys: list[dict], questions: list[dict], titles: dict[str, str]) -> str:
    sid = step["id"]
    cmds = step.get("commands") or {}
    roles = step.get("roles") or []
    removable = removable_roles(step)
    needs = step.get("needs") or []
    side = step.get("side_effects") or []
    badges = f'<span class="badge">{esc(PART_LABEL.get(step.get("part"), step.get("part") or ""))}</span>'
    if step.get("optional"):
        badges += '<span class="badge">optional</span>'
    badges += f'<span class="badge state" id="state-{esc(sid)}">not started</span>'
    meta = [f"<dt>Command</dt><dd><code>{esc(sid)}</code></dd>"]
    meta.append(
        "<dt>Rights needed</dt><dd>"
        + (esc("; ".join(role_text(r) for r in roles)) if roles else "none beyond your sign-in")
        + "</dd>"
    )
    meta.append(
        "<dt>Do first</dt><dd>"
        + (esc(", ".join(titles.get(n, n) for n in needs)) if needs else "nothing")
        + "</dd>"
    )
    if step.get("tools"):
        meta.append("<dt>Tools</dt><dd>" + esc(", ".join(step["tools"])) + "</dd>")
    paging = [x for x in side if "W-4" in x]
    confirm = [x for x in side if "confirmation code" in x]
    other = [x for x in side if x not in paging and x not in confirm]
    if other:
        meta.append("<dt>Good to know</dt><dd>" + "<br>".join(esc(x) for x in other) + "</dd>")
    warn = ""
    if pages(step):
        text = " ".join(paging) or PAGES_TEXT
        warn += f'<div class="warnbox" data-pages="{esc(sid)}"><strong>Pages the on-call person.</strong> {esc(text)}</div>'
    if sid == "notify" or step.get("email_confirm") or confirm:
        text = " ".join(confirm) or EMAIL_CONFIRM_TEXT
        warn += f'<div class="warnbox" data-email-confirm="{esc(sid)}"><strong>E-mail receivers must confirm.</strong> {esc(text)}</div>'
    settings = keys_html([k for k in keys if k.get("step") == sid])
    qs = "\n".join(question_html(q) for q in questions if q.get("step") == sid)
    settings_block = f"<h3>Settings for this step</h3>{qs}{settings}" if (settings or qs) else ""

    self_parts = [
        '<p>Run these at the root of the harness repo, with <code>harness/azure/setup.env</code> saved '
        '(see <a href="#answers-file">Save your answers as setup.env</a>). The plan only reads; the apply '
        'changes Azure.</p>'
    ]
    for kind, label in (("plan", "1. See what it would do (read only)"), ("apply", "2. Apply"), ("check", "3. Check")):
        if cmds.get(kind):
            self_parts.append(cmdbox(cmds[kind], label))
    by_hand = step.get("by_hand") or []
    if by_hand:
        items = []
        for b in by_hand:
            item = f"<li>{esc(b.get('text'))}"
            if b.get("az"):
                # <KEY> placeholders are filled from the answers on the page (guide.js)
                item += f'<div class="cmdbox" data-fill="{esc(b["az"])}">{esc(b["az"])}</div>'
            items.append(item + "</li>")
        self_parts.append(
            "<h3>Or by hand, without setup.sh (portal or az)</h3>"
            "<p class=\"note\">An outline of what setup.sh does, for people who must use the portal or their own "
            "pipeline. The commands are starting points, not a full run: parameters, tags and records are left "
            "out, and setup.sh also checks what it creates. Names in angle brackets are filled in from your "
            "answers where the page knows them. Prefer setup.sh.</p>"
            f'<ol class="plain">{"".join(items)}</ol>'
        )
    claude_parts = [
        "<p>In Claude Code, at the root of this repo, type:</p>",
        cmdbox(f"{SKILL_COMMAND} {sid}"),
        '<ul class="plain">'
        "<li>Claude explains this step in plain words, then shows the read-only plan.</li>"
        "<li>It changes nothing until you answer yes in the chat, for this step only.</li>"
        "<li>It stops if the plan says REFUSED, and this page shows each action as it happens.</li></ul>",
        "<p><strong>Access to grant:</strong> Claude runs the commands as you, with your own sign-in. "
        "Your account needs: " + (esc("; ".join(role_text(r) for r in roles)) if roles else "nothing extra")
        + ". Claude Code asks before each command; allow them one at a time, do not add a permanent rule.</p>",
        "<p><strong>Afterwards:</strong> if a role was granted to you only for this setup, the admin removes it:</p>",
        (f'<div class="cmdbox" data-remove-for="{esc(sid)}" data-roles="{esc(json.dumps(removable))}"></div>'
         if removable else "<p class=\"note\">No Azure role to remove for this step.</p>"),
    ]
    return f"""<section class="card" id="step-{esc(sid)}">
  <h2><span class="num">{esc(stage_number(step))}</span> {esc(step.get("title") or sid)} {badges}</h2>
  <p class="lead">{esc(step.get("what"))}</p>
  {f'<p class="why">{esc(step["why"])}</p>' if step.get("why") else ""}
  <dl class="meta">{"".join(meta)}</dl>
  {warn}
  {settings_block}
  <div class="tabs" role="tablist" data-step="{esc(sid)}">
    <button type="button" role="tab" data-path="self" aria-controls="self-{esc(sid)}">I do it myself</button>
    <button type="button" role="tab" data-path="claude" aria-controls="claude-{esc(sid)}">Let Claude do it</button>
  </div>
  <div class="tabpanel" role="tabpanel" id="self-{esc(sid)}" data-print-label="I do it myself">{"".join(self_parts)}</div>
  <div class="tabpanel" role="tabpanel" id="claude-{esc(sid)}" data-print-label="Let Claude do it" hidden>{"".join(claude_parts)}</div>
  {outcome_html(*_AZURE_OUTCOME.get(sid, ("", "")))}
  {see_html(sid)}
  <div class="row"><label class="check"><input type="checkbox" data-done="{esc(sid)}"> This step is done</label></div>
</section>"""


_AZURE_OUTCOME: dict[str, tuple[str, str]] = {}


def see_html(sid: str) -> str:
    links = SEE.get(sid) or []
    if not links:
        return ""
    names = SEE_NAMES
    items = "".join(
        f'<li><a href="#{esc(a)}">{esc(names[a.split("-", 1)[0]])}: {esc(_anchor_title(a))}</a></li>' for a in links)
    return f'<div class="see"><strong>Read more:</strong><ul class="plain">{items}</ul></div>'


_TITLES: dict[str, str] = {}
SEE_NAMES = {"setup": "Setup guide", "use": "How to use", "ref": "Operator reference", "checks": "Checks",
             "step": "Step", "gh": "GitHub step", "prove": "Prove it"}


# ---- The setup journey (journey.json): stages 0 to 5, the GitHub and proof steps ----------------

def load_journey(path: Path = JOURNEY) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


_RICH_LINK = re.compile(r"\[([^\]]+)\]\((#[a-z0-9_-]+)\)")
_RICH_CODE = re.compile(r"`([^`]+)`")


def rich(text: str) -> str:
    """Journey text: escaped, with `code` and [text](#page-anchor) links; nothing else is markup."""
    out = esc(text or "")
    out = _RICH_CODE.sub(lambda m: f"<code>{m.group(1)}</code>", out)
    return _RICH_LINK.sub(lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>', out)


def _see_list(anchors: list[str]) -> str:
    if not anchors:
        return ""
    items = "".join(
        f'<li><a href="{esc(a)}">{esc(SEE_NAMES.get(a[1:].split("-", 1)[0], "See"))}: '
        f'{esc(_anchor_title(a[1:]))}</a></li>' for a in anchors)
    return f'<div class="see"><strong>Read more:</strong><ul class="plain">{items}</ul></div>'


def _do_html(do: list[dict]) -> str:
    out = []
    for d in do:
        if d.get("cmd"):
            out.append(f"<li>{cmdbox(d['cmd'], d.get('label', ''))}</li>")
        else:
            out.append(f"<li>{rich(d.get('text'))}</li>")
    return f'<ol class="doit">{"".join(out)}</ol>'


def outcome_html(success: str, fails: str) -> str:
    """What success looks like, and what to do when it fails."""
    out = ""
    if success:
        out += f'<div class="okbox"><strong>Success looks like:</strong> {rich(success)}</div>'
    if fails:
        out += f'<div class="failbox"><strong>If it fails:</strong> {rich(fails)}</div>'
    return out


def stage_html(stage: dict) -> str:
    return (f'<section class="card stage" id="{esc(stage["id"])}" data-stage="{esc(stage["number"])}">\n'
            f'  <h2><span class="num">{esc(stage["number"])}</span> {esc(stage["title"])}</h2>\n'
            f'  <p class="lead">{esc(stage["lead"])}</p>\n'
            f'  <p class="whatsnext" data-whatsnext="{esc(stage["number"])}"></p>\n</section>')


def journey_step_html(st: dict, kind: str, skill_arg: str) -> str:
    """A GitHub or proof step: why, what first, what to do, success, failure, the skill line, read more."""
    sid = st["id"]
    opt = '<span class="badge">optional</span>' if st.get("optional") else ""
    meta = [f"<dt>Who</dt><dd>{esc(st.get('who'))}</dd>", f"<dt>Time</dt><dd>{esc(st.get('time'))}</dd>",
            "<dt>Do first</dt><dd>" + (rich("; ".join(st.get("needs") or [])) or "nothing") + "</dd>"]
    return f"""<section class="card jstep" id="{esc(sid)}" data-journey="{esc(sid)}">
  <h2><span class="num">{esc(st["number"])}</span> {esc(st["title"])} <span class="badge">{esc(kind)}</span>{opt}<span class="badge state" id="state-{esc(sid)}">not started</span></h2>
  <p class="why"><strong>Why:</strong> {rich(st.get("why"))}</p>
  <dl class="meta">{"".join(meta)}</dl>
  <h3>Do it</h3>
  {_do_html(st.get("do") or [])}
  {outcome_html(st.get("success", ""), st.get("if_fails", ""))}
  <p class="note">With Claude Code: <code>{esc(SKILL_COMMAND)} {esc(skill_arg)}</code> explains this step, runs the read-only checks and
  asks for your yes before any change. Secrets and the webhook URL you paste yourself.</p>
  {_see_list(st.get("see") or [])}
  <div class="row"><label class="check"><input type="checkbox" data-done="{esc(sid)}"> This step is done</label></div>
</section>"""


def prep_html(prep: dict) -> str:
    items = "".join(f"<li>{rich(x)}</li>" for x in prep["items"])
    return f"""<section class="card jstep" id="{esc(prep["id"])}" data-journey="{esc(prep["id"])}">
  <h2><span class="num">0.1</span> {esc(prep["title"])} <span class="badge state" id="state-{esc(prep["id"])}">not started</span></h2>
  <p class="why"><strong>Why:</strong> {esc(prep["why"])}</p>
  <h3>Your setup</h3>
  <div class="row setupchoice" role="radiogroup" aria-label="Your setup">
    <label class="check"><input type="radio" name="setup-kind" value="github"> GitHub only</label>
    <label class="check"><input type="radio" name="setup-kind" value="azure" checked> GitHub plus Azure</label>
    <label class="check"><input type="radio" name="setup-kind" value="full"> Full (plus the Azure and Entra kit)</label>
  </div>
  <p class="note">{rich(prep.get("choice_note", ""))}</p>
  <h3>People, rights and tools</h3>
  <ul class="plain">{items}</ul>
  {outcome_html(prep.get("success", ""), prep.get("if_fails", ""))}
  {_see_list(prep.get("see") or [])}
  <div class="row"><label class="check"><input type="checkbox" data-done="{esc(prep["id"])}"> This step is done</label></div>
</section>"""


def daytoday_html(d: dict) -> str:
    items = "".join(f'<li><a href="{esc(a)}">{esc(t)}</a></li>' for t, a in d["items"])
    return f"""<section class="card" id="{esc(d["id"])}">
  <h2><span class="num">4</span> {esc(d["title"])}</h2>
  <p class="lead">The setup is done. From here on:</p>
  <ul class="plain">{items}</ul>
</section>"""


def journey_nav(items: list[dict]) -> str:
    out = []
    for st in items:
        opt = ' <span class="optional">optional</span>' if st.get("optional") else ""
        out.append(f'    <li><a href="#{esc(st["id"])}" data-nav="{esc(st["id"])}"><span class="dot">{esc(st["number"])}</span>'
                   f'{esc(st["title"])}{opt}</a></li>')
    return "\n".join(out)


def journey_order(journey: dict, steps: list[dict]) -> list[dict]:
    """Every tracked setup item in order, for "you are here": stage, number, title, anchor."""
    out = [{"id": journey["prep"]["id"], "stage": "0", "number": "0.1", "title": journey["prep"]["title"],
            "anchor": journey["prep"]["id"]}]
    for st in journey["github"]:
        out.append({"id": st["id"], "stage": "1", "number": st["number"], "title": st["title"], "anchor": st["id"],
                    "optional": bool(st.get("optional"))})
    out.append({"id": "start", "stage": "2", "number": "2.0", "title": "Azure: doctor and your answers", "anchor": "start"})
    for st in steps:
        out.append({"id": st["id"], "stage": "2", "number": stage_number(st),
                    "title": st.get("title") or st["id"], "anchor": "step-" + st["id"], "optional": bool(st.get("optional")),
                    "estate": st.get("part") == "estate"})
    for st in journey.get("azure_more") or []:   # round 2 B1: the product repos, the estate jobs
        out.append({"id": st["id"], "stage": "2", "number": st["number"], "title": st["title"], "anchor": st["id"],
                    "optional": bool(st.get("optional")), "estate": bool(st.get("estate"))})
    out.append({"id": "finish", "stage": "2", "number": FINISH_NUMBER, "title": "Azure: status, finish and tidy up", "anchor": "finish"})
    for st in journey["prove"]:
        out.append({"id": st["id"], "stage": "3", "number": st["number"], "title": st["title"], "anchor": st["id"],
                    "optional": bool(st.get("optional")), "azure": st["id"] == "prove-dash"})
    return out


FINISH_NUMBER = "2.12"   # after the Azure steps (2.1 to 2.9) and the journey's 2.10 and 2.11


_SETUP_NUM = re.compile(r"^\d+\.\d+[a-z]? ")


def _anchor_title(anchor: str) -> str:
    """The heading text of a page anchor (filled by docs_html), else the anchor itself. Round 2 G3:
    SETUP-GUIDE part 1 numbers its sections in another order than the journey's GitHub steps, so a
    "Read more" label to part 1 leaves its number out. Round 3 R3-6: part 2 too (the page's Azure
    steps 2.1 to 2.12 are another order than SETUP-GUIDE 2.1 to 2.20). Round 4 N1: every part, since the
    page's stages (3 "Prove it works", 5 "Upgrades") are not SETUP-GUIDE's parts 5 and 6."""
    title = _TITLES.get(anchor, anchor.split("-", 1)[1].replace("-", " "))
    return _SETUP_NUM.sub("", title) if anchor.startswith("setup-") else title


def command_html(cmd: dict, extra: dict | None = None) -> str:
    """A day-two command (upgrade, add-repo, teardown) as a card: what, why, rights, what first, the
    page, the commands, success and failure (journey.json day_two), and the line for Claude Code. It
    has no settings: it reads setup.env."""
    sid = cmd["id"]
    extra = extra or {}
    cmds = cmd.get("commands") or {}
    roles = cmd.get("roles") or []
    side = [x for x in cmd.get("side_effects") or [] if "W-4" not in x]
    paging = [x for x in cmd.get("side_effects") or [] if "W-4" in x]
    meta = [f"<dt>Command</dt><dd><code>{esc(sid)}</code></dd>",
            "<dt>Rights needed</dt><dd>" + (esc("; ".join(role_text(r) for r in roles)) if roles else "none beyond your sign-in") + "</dd>",
            "<dt>Reads</dt><dd><code>harness/azure/setup.env</code> of the install "
            '(<a href="#use-keep-setup-env">keep this file</a>)</dd>']
    if extra.get("needs"):
        meta.append("<dt>Do first</dt><dd>" + rich("; ".join(extra["needs"])) + "</dd>")
    if side:
        meta.append("<dt>Good to know</dt><dd>" + "<br>".join(esc(x) for x in side) + "</dd>")
    why = f'<p class="why"><strong>Why:</strong> {rich(extra["why"])}</p>' if extra.get("why") else ""
    warn = ""
    if cmd.get("pages_w4"):
        warn = (f'<div class="warnbox" data-pages="{esc(sid)}"><strong>Pages the on-call person.</strong> '
                f'{esc(" ".join(paging) or PAGES_TEXT)}</div>')
    boxes = "".join(cmdbox(cmds[k], label) for k, label in (
        ("plan", "1. See what it would do (read only)"), ("apply", "2. Apply"), ("check", "3. Check")) if cmds.get(k))
    arg = {"add-repo": " OWNER/REPO", "teardown": " TARGET"}.get(sid, "")
    target = ('<p class="note">TARGET is <code>github</code>, <code>harness</code> or <code>all</code>.</p>'
              if sid == "teardown" else "")
    typed = " For a teardown you type the resource group name in the chat yourself." if sid == "teardown" else ""
    return f"""<section class="card" id="step-{esc(sid)}">
  <h2><span class="num">&#8635;</span> {esc(cmd.get("title") or sid)} <span class="badge">after the install</span></h2>
  <p class="lead">{esc(cmd.get("what"))}</p>
  {why}
  <dl class="meta">{"".join(meta)}</dl>
  {warn}
  <h3>I do it myself</h3>
  <p>At the root of the harness repo, with the install's <code>harness/azure/setup.env</code> in place:</p>
  {target}
  {boxes}
  {outcome_html(extra.get("success", ""), extra.get("if_fails", ""))}
  <h3>Let Claude do it</h3>
  <p>In Claude Code, at the root of this repo, type:</p>
  {cmdbox(SKILL_COMMAND + " " + sid + arg)}
  <p class="note">Claude explains it, shows the plan and asks for your yes before it changes anything.{typed}</p>
  {see_html(sid)}
</section>"""


def day_two_nav(cmds: list[dict]) -> str:
    return "\n".join(
        f'    <li><a href="#step-{esc(c["id"])}" data-nav="step-{esc(c["id"])}"><span class="dot">&#8635;</span>'
        f'{esc(c.get("title") or c["id"])}</a></li>' for c in cmds)


def stage_number(step: dict) -> str:
    """An Azure step's number in the journey: stage 2, so step 1 is 2.1; an optional step keeps its mark."""
    n = str(step.get("number", ""))
    return "2." + n if n.isdigit() else n


def nav_html(steps: list[dict]) -> str:
    out = []
    for s in steps:
        opt = ' <span class="optional">optional</span>' if s.get("optional") else ""
        out.append(
            f'    <li><a href="#step-{esc(s["id"])}" data-nav="{esc(s["id"])}"><span class="dot">'
            f'{esc(stage_number(s))}</span>{esc(s.get("title") or s["id"])}{opt}</a></li>'
        )
    return "\n".join(out)


# ---- Markdown documents (USING.md, SETUP-GUIDE.md, CHECKS.md) ----------------------------------
# A small subset, enough for the harness docs: ATX headings, paragraphs, - * and 1. lists (nested by
# indent), | tables |, ``` fences, `code`, **bold**, [text](link) and <sub>. Everything else is text
# and is escaped, so a document can never add a tag, a script or a remote load to the page.

LIST_RX = re.compile(r"^(?P<indent> *)(?P<mark>[-*]|\d+\.) (?P<text>.*)$")
HEADING_RX = re.compile(r"^(#{1,6}) +(.*?)\s*#*\s*$")
LINK_RX = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
# A link or a code span, whichever starts first: a link's text may hold `code`, and code may hold [x](y).
TOKEN_RX = re.compile(r"\[(?P<text>[^\]]+)\]\((?P<url>[^)\s]+)\)|(?P<ticks>`+)(?P<code>.+?)(?P=ticks)")
ANCHOR_LINE_RX = re.compile(r'^<a id="([A-Za-z0-9_-]+)"></a>\s*$')
CHECK_SUB_RX = re.compile(r"^<sub>[^<]*?`([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*)`[^<]*</sub>\s*$")
CARD_LINK_RX = re.compile(r"^`([a-z][a-z0-9-]*)`$")


def slug(text: str) -> str:
    """GitHub's anchor for a heading: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"<[^>]+>", "", text).replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


class Doc:
    """One rendered document: the anchors it has, so links between the documents stay on the page."""

    def __init__(self, prefix: str, path: Path, label: str):
        self.prefix, self.path, self.label = prefix, path, label
        self.text = path.read_text(encoding="utf-8")
        self.anchors: dict[str, str] = {}
        self.check_ids: set[str] = set()
        counts: dict[str, int] = {}
        in_fence = False
        for line in self.text.splitlines():
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            a = ANCHOR_LINE_RX.match(line)
            if a and not in_fence:
                self.anchors[a.group(1)] = f"{prefix}-{a.group(1)}"
                continue
            c = CHECK_SUB_RX.match(line)
            if c and not in_fence and prefix == "checks":
                self.check_ids.add(c.group(1))
            m = HEADING_RX.match(line)
            if in_fence or not m:
                continue
            base = slug(m.group(2))
            n = counts.get(base, 0)
            counts[base] = n + 1
            gh = base if n == 0 else f"{base}-{n}"
            self.anchors[gh] = f"{prefix}-{gh}"


def _link_target(url: str, doc: Doc, docs: dict[Path, Doc]) -> str:
    if re.match(r"^(https?:|mailto:)", url):
        return url
    path, _, anchor = url.partition("#")
    target = doc if not path else docs.get((doc.path.parent / path).resolve())
    if target is not None:
        if anchor and anchor in target.anchors:
            return "#" + target.anchors[anchor]
        if not anchor:
            return "#" + target.prefix + "-top"
    if not path:
        return "#" + doc.prefix + "-" + anchor
    rel = Path(*([".."] * len(HERE.relative_to(REPO).parts))) / (doc.path.parent / path).resolve().relative_to(REPO)
    return rel.as_posix() + ("#" + anchor if anchor else "")


def inline(text: str, doc: Doc, docs: dict[Path, Doc]) -> str:
    """Escape a line of text, then turn `code`, **bold**, [links](...) and <sub> into tags."""
    if text.count("`") % 2:  # an odd backtick: leave every backtick as text
        return _plain(text, doc, docs, code=False)
    return _plain(text, doc, docs, code=True)


def _href(url: str, label: str, doc: Doc, docs: dict[Path, Doc]) -> str:
    card = CARD_LINK_RX.match(label)
    if card and url.split("#", 1)[-1] == "5-response-cards":
        return "#card-" + card.group(1)  # a response card named in a link: straight to its row
    return _link_target(url, doc, docs)


def _plain(text: str, doc: Doc, docs: dict[Path, Doc], code: bool) -> str:
    """Code spans and links become placeholders first, so **bold** can hold them and a code span
    never gets bold (a glob such as **/*.cs stays as written)."""
    keep: list[str] = []

    def hold(m: re.Match) -> str:
        if code and m.group("code") is not None:
            keep.append(f"<code>{esc(m.group('code').strip() if len(m.group('ticks')) > 1 else m.group('code'))}</code>")
        else:
            label, url = (m.group("text"), m.group("url")) if code else (m.group(1), m.group(2))
            href = _href(url, label, doc, docs)
            ext = ' rel="noreferrer"' if href.startswith("http") else ""
            keep.append(f'<a href="{esc(href)}"{ext}>{_plain(label, doc, docs, code)}</a>')
        return f"\x00{len(keep) - 1}\x00"

    chunk = esc((TOKEN_RX if code else LINK_RX).sub(hold, text))
    chunk = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", chunk)
    chunk = chunk.replace("&lt;sub&gt;", "<sub>").replace("&lt;/sub&gt;", "</sub>")
    return re.sub("\x00(\\d+)\x00", lambda m: keep[int(m.group(1))], chunk)


def _table(rows: list[str], doc: Doc, docs: dict[Path, Doc]) -> str:
    def cells(row: str) -> list[str]:
        row = row.strip()
        row = row[1:] if row.startswith("|") else row
        row = row[:-1] if row.endswith("|") else row
        return [c.strip() for c in re.split(r"(?<!\\)\|", row)]

    head = cells(rows[0])
    body = [cells(r) for r in rows[2:]] if len(rows) > 1 and re.match(r"^\|?[\s:|-]+\|?$", rows[1]) else [cells(r) for r in rows[1:]]
    th = "".join(f"<th>{inline(c, doc, docs)}</th>" for c in head)
    cards = head[:2] == ["Card", "Checks"]  # USING.md's response cards table: one anchor per card
    check_ids = set().union(*(d.check_ids for d in docs.values()))

    def td(i: int, c: str) -> str:
        m = CARD_LINK_RX.match(c) if cards and i == 0 else None
        cell = inline(c, doc, docs)
        if cards and i == 1:  # each check id links to its entry in the checks reference
            cell = re.sub(r"(?<![\w#-])([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+)(?![\w-])",
                          lambda x: f'<a href="#check-{x.group(1)}">{x.group(1)}</a>' if x.group(1) in check_ids else x.group(1),
                          cell)
        return f'<td id="card-{esc(m.group(1))}">{cell}</td>' if m else f"<td>{cell}</td>"

    trs = "".join("<tr>" + "".join(td(i, c) for i, c in enumerate(r)) + "</tr>" for r in body)
    return f'<div class="tablewrap"><table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table></div>'


def _list(items: list[tuple[int, str, str]], doc: Doc, docs: dict[Path, Doc]) -> str:
    """items: (indent, mark, text). Nested by indent."""
    html_out: list[str] = []
    stack: list[tuple[int, str]] = []
    for indent, mark, text in items:
        tag = "ol" if mark[0].isdigit() else "ul"
        while stack and indent < stack[-1][0]:
            html_out.append(f"</li></{stack.pop()[1]}>")
        if not stack or indent > stack[-1][0]:
            start = int(mark[:-1]) if tag == "ol" else 1
            html_out.append(f'<{tag} class="plain">' if tag == "ul" else (f'<ol start="{start}">' if start != 1 else "<ol>"))
            stack.append((indent, tag))
        else:
            html_out.append("</li>")
        html_out.append("<li>" + inline(text, doc, docs))
    while stack:
        html_out.append(f"</li></{stack.pop()[1]}>")
    return "".join(html_out)


def render_doc(doc: Doc, docs: dict[Path, Doc]) -> tuple[str, list[tuple[str, str]]]:
    """The document as cards (one per ## heading) and its navigation entries (id, title)."""
    lines = doc.text.splitlines()
    sections: list[list[str]] = [[]]
    nav: list[tuple[str, str]] = []
    counts: dict[str, int] = {}
    para: list[str] = []
    items: list[tuple[int, str, str]] = []
    table: list[str] = []
    i = 0

    def flush() -> None:
        if para:
            sections[-1].append("<p>" + inline(" ".join(para), doc, docs) + "</p>")
            para.clear()
        if items:
            sections[-1].append(_list(items, doc, docs))
            items.clear()
        if table:
            sections[-1].append(_table(table, doc, docs))
            table.clear()

    title = doc.label
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith("```"):
            # A fence, also one indented inside a list item: the list is closed before it, and the
            # next item of a numbered list continues the numbering (<ol start>).
            flush()
            indent = len(line) - len(line.lstrip())
            code = []
            i += 1
            while i < len(lines) and not lines[i].lstrip().startswith("```"):
                code.append(lines[i][indent:] if lines[i][:indent].strip() == "" else lines[i].lstrip())
                i += 1
            sections[-1].append(f'<pre class="cmdbox">{esc(chr(10).join(code))}</pre>')
            i += 1
            continue
        a = ANCHOR_LINE_RX.match(line)
        if a:
            flush()
            # round 2 N9: an anchor the next heading gives anyway is left out, so no id is used twice
            nxt = next((x for x in lines[i + 1:] if x.strip()), "")
            hm = HEADING_RX.match(nxt)
            if not (hm and slug(hm.group(2)) == a.group(1) and not counts.get(a.group(1))):
                sections[-1].append(f'<a id="{esc(doc.prefix)}-{esc(a.group(1))}"></a>')
            i += 1
            continue
        c = CHECK_SUB_RX.match(line) if doc.prefix == "checks" else None
        if c and c.group(1) in doc.check_ids:
            flush()
            sections[-1].append(f'<a id="check-{esc(c.group(1))}"></a>')
            para.append(line.strip())
            i += 1
            continue
        if line.strip().startswith("<!--"):
            while i < len(lines) and "-->" not in lines[i]:
                i += 1
            i += 1
            continue
        m = HEADING_RX.match(line)
        if m:
            flush()
            level, text = len(m.group(1)), m.group(2)
            base = slug(text)
            n = counts.get(base, 0)
            counts[base] = n + 1
            hid = doc.prefix + "-" + (base if n == 0 else f"{base}-{n}")
            if level == 1:
                title = text
            elif level == 2:
                sections.append([f'<h2 id="{esc(hid)}">{inline(text, doc, docs)}</h2>'])
                nav.append((hid, re.sub(r"`", "", text)))
            else:
                sections[-1].append(f'<h{level} id="{esc(hid)}">{inline(text, doc, docs)}</h{level}>')
                if level == 3 and doc.prefix in ("use", "setup"):   # round 2 G1: the filter finds both halves
                    nav.append((hid, "\x00" + re.sub(r"`", "", text)))
            i += 1
            continue
        if not line.strip():
            flush()
            i += 1
            continue
        if line.lstrip().startswith("|"):
            if para or items:
                flush()
            table.append(line)
            i += 1
            continue
        lm = LIST_RX.match(line)
        if lm:
            if para or table:
                flush()
            items.append((len(lm.group("indent")), lm.group("mark"), lm.group("text")))
            i += 1
            continue
        if items and line.startswith(" "):
            indent, mark, text = items[-1]
            items[-1] = (indent, mark, text + " " + line.strip())
            i += 1
            continue
        if table or items:
            flush()
        para.append(line.strip())
        i += 1
    flush()
    intro, rest = sections[0], sections[1:]
    cards = [f'<section class="card doc" id="{esc(doc.prefix)}-top"><h2 class="doctitle">{esc(title)}</h2>{"".join(intro)}</section>']
    for sec, (hid, _) in zip(rest, [n for n in nav if not n[1].startswith("\x00")]):
        cards.append(f'<section class="card doc" id="{esc(hid)}-card">{"".join(sec)}</section>')
    return "\n".join(cards), nav


def docs_html(doc_list: tuple = DOCS) -> dict[str, str]:
    docs = {p.resolve(): Doc(prefix, p, label) for prefix, p, label in doc_list}
    for d in docs.values():
        for line in d.text.splitlines():
            m = HEADING_RX.match(line)
            if m:
                _TITLES.setdefault(f"{d.prefix}-{slug(m.group(2))}", re.sub(r"`", "", m.group(2)))
    out = {}
    for doc in docs.values():
        body, nav = render_doc(doc, docs)
        links = [f'    <li><a href="#{esc(doc.prefix)}-top" data-nav="{esc(doc.prefix)}-top">{esc(doc.label)}</a></li>']
        card = ""
        for h, t in nav:
            if t.startswith("\x00"):  # a level-3 heading: listed, shown when the filter finds it
                links.append(f'    <li class="sub2"><a href="#{esc(h)}" data-nav="{esc(card)}">{esc(t[1:])}</a></li>')
            else:
                card = h + "-card"
                links.append(f'    <li class="sub"><a href="#{esc(h)}" data-nav="{esc(card)}">{esc(t)}</a></li>')
        out[doc.prefix] = body
        out[doc.prefix + "_nav"] = "\n".join(links)
    return out


def script_hash(js: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")


def render(questions_path: Path = QUESTIONS) -> str:
    raw = questions_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    steps = install_steps(data)
    keys = data.get("keys") or []
    questions = data.get("questions") or []
    titles = {s["id"]: s.get("title") or s["id"] for s in steps}
    day_two = [c for i in DAY_TWO for c in data.get("steps") or [] if c.get("id") == i]
    js = (HERE / "guide.js").read_text(encoding="utf-8")
    css = (HERE / "guide.css").read_text(encoding="utf-8")
    csp = (
        "default-src 'none'; "
        f"script-src '{script_hash(js)}' file: 'self'; "
        "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
    )
    # Keys of no install step (place: subscription, group, region; common: shared) open the guide.
    step_ids = {s["id"] for s in steps}
    start = [k for k in keys if k.get("step") not in step_ids]
    start.sort(key=lambda k: 0 if k.get("step") == "place" else 1)
    common = keys_html(start)
    general_q = "\n".join(question_html(q) for q in questions if not q.get("step"))
    # The JSON is inlined as it is in the file; only "</" is escaped so it cannot close the tag.
    data_json = raw.strip().replace("</", "<\\/")
    journey = load_journey()
    _AZURE_OUTCOME.clear()
    _AZURE_OUTCOME.update({k: (v.get("success", ""), v.get("if_fails", "")) for k, v in journey["azure"].items()})
    stages = {st["number"]: st for st in journey["stages"]}
    order = journey_order(journey, steps)
    journey_json = json.dumps({"order": order}, separators=(",", ":")).replace("</", "<\\/")
    page = (HERE / "template.html").read_text(encoding="utf-8")
    rendered = docs_html()  # first: it fills _TITLES for the steps' "Read more" links
    for name, value in (
        ("USE_NAV", rendered["use_nav"]),
        ("USE_HTML", rendered["use"]),
        ("SETUP_DOC_NAV", rendered["setup_nav"]),
        ("SETUP_DOC_HTML", rendered["setup"]),
        ("CHECKS_NAV", rendered["checks_nav"]),
        ("CHECKS_HTML", rendered["checks"]),
        ("REF_NAV", rendered["ref_nav"]),
        ("REF_HTML", rendered["ref"]),
        ("CSP", csp),
        ("CSS", css.rstrip("\n")),
        ("STEP_COUNT", str(len([s for s in steps if not s.get("optional")]))),
        ("NAV_HTML", nav_html(steps)),
        ("COMMON_HTML", common),
        ("QUESTIONS_HTML", general_q),
        ("STEPS_HTML", "\n\n".join(step_html(s, keys, questions, titles) for s in steps)),
        ("DAY_TWO_NAV", day_two_nav(day_two)),
        ("DAY_TWO_HTML", "\n\n".join(command_html(c, (journey.get("day_two") or {}).get(c["id"])) for c in day_two)),
        ("DATA_JSON", data_json),
        ("JOURNEY_JSON", journey_json),
        ("STAGE_0", stage_html(stages["0"])),
        ("STAGE_1", stage_html(stages["1"])),
        ("STAGE_2", stage_html(stages["2"])),
        ("STAGE_3", stage_html(stages["3"])),
        ("STAGE_4", stage_html(stages["4"])),
        ("STAGE_5", stage_html(stages["5"])),
        ("PREP_HTML", prep_html(journey["prep"])),
        ("GITHUB_NAV", journey_nav(journey["github"])),
        ("GITHUB_HTML", "\n\n".join(journey_step_html(st, "GitHub", st["id"]) for st in journey["github"])),
        ("PROVE_NAV", journey_nav(journey["prove"])),
        ("AZURE_MORE_NAV", journey_nav(journey.get("azure_more") or [])),
        ("AZURE_MORE_HTML", "\n\n".join(journey_step_html(st, "Azure", st["id"]) for st in journey.get("azure_more") or [])),
        ("FINISH_NUMBER", FINISH_NUMBER),
        ("PROVE_HTML", "\n\n".join(journey_step_html(st, "prove it", st["id"]) for st in journey["prove"])),
        ("DAYTODAY_HTML", daytoday_html(journey["daytoday"])),
    ):
        page = page.replace("{{" + name + "}}", value)
    # The script last: its text is what the CSP hash covers.
    return page.replace("{{JS}}", js)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when index.html is not up to date")
    ap.add_argument("--questions", type=Path, default=QUESTIONS, help=argparse.SUPPRESS)
    ap.add_argument("--out", type=Path, default=OUT, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    page = render(args.questions)
    if args.check:
        current = args.out.read_text(encoding="utf-8") if args.out.exists() else ""
        if current != page:
            print(
                f"{args.out} is not up to date with its sources (harness/docs/USING.md, SETUP-GUIDE.md, "
                f"CHECKS.md, harness/README.md, journey.json, {args.questions}, guide.js, guide.css or template.html). "
                "Run: python3 harness/setup-guide/build.py",
                file=sys.stderr,
            )
            return 1
        print(f"{args.out} is up to date.")
        return 0
    args.out.write_text(page, encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
