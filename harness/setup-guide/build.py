#!/usr/bin/env python3
"""Build harness/setup-guide/index.html, the local setup guide, from harness/azure/setup-questions.json.

The page is one file because a page opened from disk cannot load a second data file with fetch.
This script inlines the questions file, guide.css and guide.js into template.html, pre-renders every
step and every setting field (so a test can prove that no secret ever gets a field), and pins the
inline script with a sha256 hash in the Content-Security-Policy.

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
PAGING_STEPS = {"core", "notify", "estate-logs", "github-alerts", "estate-alerts", "estate-vpn", "upgrade", "migrate"}
PAGES_TEXT = (
    "Running this step pages the on-call person: alert rule W-4 sees the harness's own writes "
    "(action groups, alert rules, data collection rules, tables, Logic Apps or diagnostic settings) "
    "and sends the SMS or voice call. Tell them before you run it; the page is expected and needs no action."
)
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
    return (
        f'<div class="field secret"><strong>{esc(key.get("question") or kid)}</strong> '
        f'(<code>{esc(kid)}</code>) is a secret. This page has no field for it and setup.env never holds it. '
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
        '(see "Finish and tidy up"). The plan only reads; the apply changes Azure.</p>'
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
            "<p class=\"note\">What setup.sh does for this step, one action at a time. Names in angle brackets "
            "are filled in from your answers where the page knows them; setup.sh also checks, tags and records "
            "what it creates, so prefer it when you can.</p>"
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
  <h2><span class="num">{esc(step.get("number", ""))}</span> {esc(step.get("title") or sid)} {badges}</h2>
  <p class="lead">{esc(step.get("what"))}</p>
  {f'<p class="why">{esc(step["why"])}</p>' if step.get("why") else ""}
  <dl class="meta">{"".join(meta)}</dl>
  {warn}
  {settings_block}
  <div class="tabs" role="tablist" data-step="{esc(sid)}">
    <button type="button" role="tab" data-path="self" aria-controls="self-{esc(sid)}">I do it myself</button>
    <button type="button" role="tab" data-path="claude" aria-controls="claude-{esc(sid)}">Let Claude do it</button>
  </div>
  <div class="tabpanel" role="tabpanel" id="self-{esc(sid)}">{"".join(self_parts)}</div>
  <div class="tabpanel" role="tabpanel" id="claude-{esc(sid)}" hidden>{"".join(claude_parts)}</div>
  <div class="row"><label class="check"><input type="checkbox" data-done="{esc(sid)}"> This step is done</label></div>
</section>"""


def nav_html(steps: list[dict]) -> str:
    out = []
    for s in steps:
        opt = ' <span class="optional">optional</span>' if s.get("optional") else ""
        out.append(
            f'    <li><a href="#step-{esc(s["id"])}" data-nav="{esc(s["id"])}"><span class="dot">'
            f'{esc(s.get("number", ""))}</span>{esc(s.get("title") or s["id"])}{opt}</a></li>'
        )
    return "\n".join(out)


def script_hash(js: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")


def render(questions_path: Path = QUESTIONS) -> str:
    raw = questions_path.read_text(encoding="utf-8")
    data = json.loads(raw)
    steps = install_steps(data)
    keys = data.get("keys") or []
    questions = data.get("questions") or []
    titles = {s["id"]: s.get("title") or s["id"] for s in steps}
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
    page = (HERE / "template.html").read_text(encoding="utf-8")
    for name, value in (
        ("CSP", csp),
        ("CSS", css.rstrip("\n")),
        ("STEP_COUNT", str(len([s for s in steps if not s.get("optional")]))),
        ("NAV_HTML", nav_html(steps)),
        ("COMMON_HTML", common),
        ("QUESTIONS_HTML", general_q),
        ("STEPS_HTML", "\n\n".join(step_html(s, keys, questions, titles) for s in steps)),
        ("DATA_JSON", data_json),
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
                f"{args.out} is not up to date with {args.questions}, guide.js, guide.css or template.html. "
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
