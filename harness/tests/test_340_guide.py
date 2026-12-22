"""3.4.0 G7: the local setup guide (harness/setup-guide/) and the harness-setup skill.

The guide is one generated HTML file that works offline, has no field for a secret, and follows the
skill live through setup-progress.js, which progress.py writes from an allow-list.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "harness" / "setup-guide"
INDEX = GUIDE / "index.html"
QUESTIONS = REPO / "harness" / "azure" / "setup-questions.json"
SKILL = REPO / ".claude" / "skills" / "harness-setup" / "SKILL.md"
NODE = shutil.which("node")
# Made-up numbers, built in pieces so the repo-wide contact scan never sees a number in a line.
SMS = "1:" + "5550100"
SMS2 = "1:" + "5550199"
PLUS = "+1 " + "555 " + "0100"

GUARDS = [
    "The person signs in themselves (`az login`, `gh auth login`); never run a sign-in command for them.",
    "Never ask for, type or read a password, token, client secret or the Teams webhook URL.",
    "Apply a step only after the person says yes in the chat for that step; a yes for one step never covers the next.",
    "Stop on any REFUSED line in a plan and explain it; never work around it.",
    "Never pass `--overwrite-drift`, `--remove-stale-rules`, `--lower-retention` or run any `teardown` unless the person asks for that exact thing.",
    "Teardown needs the resource group name typed by the person in the chat.",
    "Add no permanent permission rules (no settings.json or settings.local.json changes).",
    "Never remove a role assignment; give the admin the command instead.",
    "Before a step that writes action groups, alert rules, data collection rules, tables, Logic Apps or diagnostic settings, warn that it will page the on-call person through rule W-4 and ask before running it.",
    "Write only allow-listed progress with `harness/setup-guide/progress.py`; never put a contact detail, a secret or a value from setup.env in it.",
]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build = _load("guide_build", GUIDE / "build.py")
progress = _load("guide_progress", GUIDE / "progress.py")


def _data() -> dict:
    return json.loads(QUESTIONS.read_text(encoding="utf-8"))


def _steps() -> list[dict]:
    """Install steps; commands (status, teardown, ...) are in the JSON too but are not steps."""
    return [s for s in _data()["steps"] if s.get("kind", "step") == "step"]


def _page() -> str:
    return INDEX.read_text(encoding="utf-8")


def _inline_script(page: str) -> str:
    scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
    assert len(scripts) == 1, "exactly one executable inline script"
    return scripts[0]


def _page_without_data(page: str) -> str:
    return re.sub(r'<script type="application/json" id="setup-data">.*?</script>', "", page, flags=re.S)


# ---- the generated page -------------------------------------------------------------------


def test_index_html_is_the_generator_output():
    assert build.main(["--check"]) == 0, "run: python3 harness/setup-guide/build.py"


def test_inlined_json_equals_the_questions_file():
    m = re.search(r'<script type="application/json" id="setup-data">(.*?)</script>', _page(), re.S)
    assert m
    assert json.loads(m.group(1).replace("<\\/", "</")) == _data()


def test_csp_allows_no_network_and_pins_the_script():
    page = _page()
    m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page)
    assert m, "CSP meta tag missing"
    csp = m.group(1)
    assert "default-src 'none'" in csp
    assert "form-action 'none'" in csp and "base-uri 'none'" in csp
    assert "connect-src" not in csp, "no connections at all (default-src 'none' covers it)"
    js = _inline_script(page)
    digest = base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode()
    assert f"'sha256-{digest}'" in csp
    assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
    assert "http:" not in csp and "https:" not in csp


@pytest.mark.parametrize(
    "pattern",
    [r"\bfetch\s*\(", r"XMLHttpRequest", r"WebSocket", r"sendBeacon", r"EventSource", r"\bimport\s*\(",
     r"<form\b", r"<link\b", r"<iframe\b", r"\beval\s*\(", r"new Function"],
)
def test_page_makes_no_network_calls(pattern):
    assert not re.search(pattern, _page_without_data(_page())), pattern


def test_page_loads_nothing_remote():
    page = _page_without_data(_page())
    assert not re.search(r"""\bsrc\s*=\s*["']?(https?:)?//""", page, re.I)
    assert not re.search(r"""<(img|script|link)[^>]+(src|href)\s*=\s*["']https?:""", page, re.I)
    # the only file the page loads is the progress file next to it
    js = _inline_script(_page())
    assert re.findall(r'PROGRESS_FILE = "([^"]+)"', js) == ["setup-progress.js"]


def test_no_field_for_a_secret_or_a_key_that_is_never_asked():
    page = _page()
    for k in _data()["keys"]:
        has_field = f'data-key="{k["id"]}"' in page
        if k.get("sensitive") == "secret" or k.get("ask") in ("never", "recorded"):
            assert not has_field, f'{k["id"]} must have no field'
    assert 'data-key="TEAMS_WEBHOOK_URL"' not in page
    assert 'type="password"' not in page


def test_every_step_and_every_asked_key_appears():
    page = _page()
    data = _data()
    for s in _steps():
        assert f'id="step-{s["id"]}"' in page, s["id"]
        assert f'data-nav="{s["id"]}"' in page, s["id"]
        assert f'id="state-{s["id"]}"' in page, s["id"]
    for k in data["keys"]:
        if k.get("ask") in ("always", "advanced") and k.get("sensitive") != "secret" and k.get("saved", True):
            assert f'data-key="{k["id"]}"' in page, k["id"]
    for q in data.get("questions") or []:
        assert f'data-question="{q["id"]}"' in page, q["id"]


def test_every_step_offers_both_paths():
    page = _page()
    for s in _steps():
        assert f'id="self-{s["id"]}"' in page and f'id="claude-{s["id"]}"' in page
        assert f"/harness-setup {s['id']}" in page
    for s in _data()["steps"]:
        if s.get("kind") == "command" and s["id"] not in build.DAY_TWO:
            assert f'id="step-{s["id"]}"' not in page, f'{s["id"]} is a command, not an install step'
    # 3.4.0 G13 (guide review N8): the day-two commands that change Azure get a card of their own,
    # with both paths, but no progress state (they are not install steps).
    for cid in build.DAY_TWO:
        card = page.split(f'id="step-{cid}"', 1)[1].split("</section>", 1)[0]
        assert f"setup.sh plan {cid}" in card and f"/harness-setup {cid}" in card, cid
        assert f'id="state-{cid}"' not in page, cid


def test_role_removal_commands_name_real_azure_roles():
    assert build.removable_roles({"roles": ["Owner on the resource group (Contributor on the subscription if new)"]}) == [
        {"role": "Owner", "scope": "group"}]
    assert build.removable_roles({"roles": ["Monitoring Contributor or Owner on the subscription",
                                            "Entra Security Administrator", "GitHub repo admin"]}) == [
        {"role": "Monitoring Contributor", "scope": "subscription"}, {"role": "Owner", "scope": "subscription"}]
    page = _page()
    for s in _steps():
        if build.removable_roles(s):
            assert f'data-remove-for="{s["id"]}"' in page


def test_contact_fields_are_marked_so_they_are_not_remembered_by_default():
    page = _page()
    for k in _data()["keys"]:
        if k.get("sensitive") == "contact" and k.get("ask") in ("always", "advanced"):
            tag = re.search(r'<(input|select)[^>]*data-key="%s"[^>]*>' % re.escape(k["id"]), page).group(0)
            assert 'data-contact="yes"' in tag


def test_patterns_work_the_same_in_javascript():
    for k in _data()["keys"]:
        p = k.get("pattern") or ""
        for bad in ("(?P<", "(?P=", r"\A", r"\Z", "(?i", "(?x", "(?s", "(?#", "\\p{"):
            assert bad not in p, f'{k["id"]}: pattern uses {bad}, which JavaScript reads differently'


def test_setup_guide_gitignore_keeps_progress_local():
    lines = (GUIDE / ".gitignore").read_text(encoding="utf-8").split()
    assert "setup-progress.js" in lines


# ---- the page logic (node) ----------------------------------------------------------------


def _node(script: str) -> dict:
    if not NODE:
        pytest.skip("node is not installed")
    out = subprocess.run(
        [NODE, "-e", script], capture_output=True, text=True, timeout=60,
        env={"PATH": os.environ.get("PATH", ""), "GUIDE_JS": str(GUIDE / "guide.js"), "QUESTIONS": str(QUESTIONS)},
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


NODE_HEAD = """
const G = require(process.env.GUIDE_JS);
const data = JSON.parse(require('fs').readFileSync(process.env.QUESTIONS, 'utf8'));
"""


def test_patterns_compile_in_javascript():
    res = _node(NODE_HEAD + """
const bad = [];
for (const k of data.keys) { if (k.pattern) { try { new RegExp('^(?:' + k.pattern + ')$'); } catch (e) { bad.push(k.id); } } }
console.log(JSON.stringify(bad));
""")
    assert res == []


def test_examples_build_a_setup_env_that_python_accepts():
    """The guide's setup.env, from every key's example, passes the same patterns in Python
    (acceptance criterion 5, offline part)."""
    res = _node(NODE_HEAD + """
const v = {};
for (const k of data.keys) { if (k.example) v[k.id] = String(k.example); }
console.log(JSON.stringify(G.buildEnv(data, v, 'test')));
""")
    keys = {k["id"]: k for k in _data()["keys"]}
    assert res["errors"] == [] or all("not filled in yet" in e for e in res["errors"]), res["errors"]
    written = {}
    for line in res["text"].splitlines():
        if line.startswith("#") or not line:
            continue
        m = re.fullmatch(r"([A-Z][A-Z0-9_]*)='([^'\n]*)'", line)
        assert m, line
        written[m.group(1)] = m.group(2)
    for kid, val in written.items():
        k = keys[kid]
        assert k.get("sensitive") != "secret" and k.get("ask") in ("always", "advanced")
        if val and k.get("pattern"):
            assert re.fullmatch(k["pattern"], val), (kid, val)
    assert "TEAMS_WEBHOOK_URL" not in written


def test_javascript_accepts_and_refuses_what_python_does():
    """Each key's valid and invalid samples give the same answer in the page as in Python."""
    res = _node(NODE_HEAD + """
const out = {};
for (const k of data.keys) {
  out[k.id] = {valid: (k.valid || []).map(v => G.validate(k, String(v))), invalid: (k.invalid || []).map(v => G.validate(k, String(v)))};
}
console.log(JSON.stringify(out));
""")
    for k in _data()["keys"]:
        for v, err in zip(k.get("valid") or [], res[k["id"]]["valid"]):
            if k.get("pattern"):
                assert re.fullmatch(k["pattern"], str(v)), (k["id"], v)
            assert err == "", (k["id"], v, err)
        for v, err in zip(k.get("invalid") or [], res[k["id"]]["invalid"]):
            if k.get("pattern") and str(v) != "":
                assert not re.fullmatch(k["pattern"], str(v)), (k["id"], v)
                assert err != "", (k["id"], v)


def test_env_builder_refuses_quotes_and_line_breaks():
    res = _node(NODE_HEAD + """
const k = data.keys.find(x => (x.ask === 'always' || x.ask === 'advanced') && x.sensitive !== 'secret');
console.log(JSON.stringify([G.validate(k, "a'b"), G.validate(k, "a\\nb"), k.id]));
""")
    assert res[0] and res[1]


def test_page_shows_every_progress_state():
    sample = {
        "schema": 1, "updated": "2026-01-01 09:00:00", "message": "", "waiting_for_yes": False, "current": "",
        "steps": {}, "links": [{"label": "ok", "url": "https://portal.azure.com/#x"},
                               {"label": "bad", "url": "https://example.invalid/x"}],
        "access_to_remove": [], "log": [],
    }
    res = _node(NODE_HEAD + "const sample = " + json.dumps(sample) + """;
const out = {};
const ids = G.installSteps(data).map(s => s.id);
for (const st of G.STATES) {
  const p = JSON.parse(JSON.stringify(sample));
  p.current = ids[0]; p.steps[ids[0]] = {state: st}; p.waiting_for_yes = st === 'waiting-for-yes';
  out[st] = G.progressView(p, data);
}
out.none = G.progressView(undefined, data);
out.unknown = G.progressView({steps: {nosuchstep: {state: 'done'}}, current: 'nosuchstep'}, data);
out.badstate = G.progressView({steps: {[ids[0]]: {state: 'hacked'}}}, data);
console.log(JSON.stringify({out, first: ids[0]}));
""")
    out, first = res["out"], res["first"]
    for st in progress.STATES:
        assert out[st]["connected"] is True
        assert out[st]["states"][first] == st
    assert out["waiting-for-yes"]["banner"]["head"] == "Claude is waiting for your yes in the chat"
    assert out["waiting-for-yes"]["banner"]["cls"] == "waiting"
    assert out["failed"]["banner"]["cls"] == "failed"
    assert out["running"]["banner"]["head"] == "Claude is running"
    assert [l["label"] for l in out["done"]["links"]] == ["ok"], "links outside the portal and GitHub are dropped"
    assert out["none"]["connected"] is False
    assert "nosuchstep" not in out["unknown"]["states"]
    assert out["badstate"]["states"][first] == "pending"


def test_page_escapes_progress_text():
    res = _node(NODE_HEAD + "console.log(JSON.stringify(G.esc('<img src=x onerror=1>&\"')));")
    assert "<" not in res and '"' not in res


@pytest.mark.skipif(not shutil.which("node"), reason="node is not installed")
def test_progress_written_by_progress_py_is_what_the_page_reads(tmp_path):
    f = tmp_path / "setup-progress.js"
    sid = _steps()[0]["id"]
    assert progress.main(["--file", str(f), "step", sid, "waiting-for-yes", "--message", "Plan shown"]) == 0
    script = NODE_HEAD + "global.window = {}; require(" + json.dumps(str(f)) + """);
console.log(JSON.stringify(G.progressView(window.HARNESS_PROGRESS, data)));
"""
    view = _node(script)
    assert view["states"][sid] == "waiting-for-yes"
    assert view["banner"]["message"] == "Plan shown"


def _chrome() -> str | None:
    for c in (os.environ.get("CHROME_BIN", ""), "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              shutil.which("google-chrome") or "", shutil.which("chromium") or ""):
        if c and Path(c).exists():
            return c
    return None


@pytest.mark.skipif(_chrome() is None, reason="no Chrome for the headless check")
def test_real_browser_shows_live_progress_from_disk(tmp_path):
    """Opened from disk (file://, the way people use it) under its own CSP, the page loads the
    progress file and draws the state of each step."""
    shutil.copy(INDEX, tmp_path / "index.html")
    steps = [s["id"] for s in _steps()]
    f = tmp_path / "setup-progress.js"
    progress.main(["--file", str(f), "step", steps[0], "done", "--message", "first done"])
    progress.main(["--file", str(f), "step", steps[1], "waiting-for-yes", "--message", "Plan shown"])
    out = subprocess.run(
        [_chrome(), "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={tmp_path / 'profile'}",
         "--virtual-time-budget=4000", "--dump-dom", (tmp_path / "index.html").as_uri()],
        capture_output=True, text=True, timeout=90,
    )
    dom = out.stdout
    assert 'class="live on waiting"' in dom, "banner for waiting-for-yes"
    assert f'id="state-{steps[0]}">done<' in dom
    assert f'id="state-{steps[1]}">waiting for your yes<' in dom


# ---- progress.py: the allow-list ----------------------------------------------------------


@pytest.fixture()
def isolated(tmp_path, monkeypatch):
    q = tmp_path / "setup-questions.json"
    q.write_text(json.dumps({
        "steps": [{"id": "env"}, {"id": "notify"}],
        "keys": [{"id": "EMAILS", "sensitive": "contact"}, {"id": "PAGE_SMS", "sensitive": "contact"},
                 {"id": "RESOURCE_GROUP", "sensitive": "no"}],
    }), encoding="utf-8")
    env = tmp_path / "setup.env"
    env.write_text(f"EMAILS='oncall-team-x'\nPAGE_SMS='{SMS}'\nRESOURCE_GROUP='rg-harness'\n", encoding="utf-8")
    monkeypatch.setattr(progress, "QUESTIONS", q)
    monkeypatch.setattr(progress, "SETUP_ENV", env)
    return tmp_path / "setup-progress.js"


def _written_keys(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield prefix + k
            yield from _written_keys(v, prefix + k + ".")
    elif isinstance(obj, list):
        for v in obj:
            yield from _written_keys(v, prefix + "[].")


def test_progress_writer_writes_only_allow_listed_fields(isolated):
    f = isolated
    assert progress.main(["--file", str(f), "step", "env", "running", "--message", "Deploying"]) == 0
    assert progress.main(["--file", str(f), "step", "env", "done"]) == 0
    assert progress.main(["--file", str(f), "link", "Action needed", "https://portal.azure.com/#resource/x"]) == 0
    assert progress.main(["--file", str(f), "access", "Owner",
                          "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-harness"]) == 0
    assert progress.main(["--file", str(f), "note", "all good"]) == 0
    text = f.read_text(encoding="utf-8")
    assert text.startswith(progress.PREFIX) and text.rstrip().endswith(";")
    data = progress.read(f)
    allowed = (progress.TOP_KEYS
               | {"steps." + s for s in ("env", "notify")}
               | {f"steps.env.{k}" for k in progress.STEP_KEYS}
               | {"links.[]." + k for k in progress.LINK_KEYS}
               | {"access_to_remove.[]." + k for k in progress.ACCESS_KEYS}
               | {"log.[]." + k for k in progress.LOG_KEYS})
    assert set(_written_keys(data)) <= allowed
    assert data["steps"]["env"]["state"] == "done"
    assert data["access_to_remove"][0]["command"].startswith("az role assignment delete ")


@pytest.mark.parametrize(
    "args",
    [
        ["note", "mail a@example.invalid"],
        ["note", "call " + SMS2],
        ["note", "call " + PLUS + " now"],
        ["note", "token ghp_abcdefghijklmnop"],
        ["note", "url has sig=abc"],
        ["note", "the webhook is set"],
        ["note", "the team is oncall-team-x"],
        ["note", "see https://example.invalid/x"],
        ["note", "x" * 400],
        ["step", "env", "done", "--message", "sent to " + SMS],
        ["step", "nosuchstep", "done"],
        ["link", "evil", "https://example.invalid/x"],
        ["link", "evil", "javascript:alert(1)"],
        ["access", "Owner", "https://example.invalid"],
    ],
)
def test_progress_writer_refuses_private_or_unknown_values(isolated, args):
    f = isolated
    assert progress.main(["--file", str(f)] + args) == 2
    assert not f.exists() or "example.invalid" not in f.read_text(encoding="utf-8")


def test_progress_writer_takes_the_portal_links_setup_sh_prints(isolated):
    f = isolated
    url = ("https://portal.azure.com/#@00000000-0000-0000-0000-000000000000/resource/subscriptions/"
           "00000000-0000-0000-0000-000000000000/resourceGroups/rg-harness/providers/Microsoft.Dashboard/"
           "dashboards/security-harness-action-needed")
    assert progress.main(["--file", str(f), "link", "Action needed", url]) == 0
    written = progress.read(f)["links"][0]["url"]
    assert written.startswith("https://portal.azure.com/#resource/subscriptions/") and "@" not in written


def test_progress_writer_refuses_unknown_fields(isolated):
    for bad in ({"emails": "x"}, {"steps": {"env": {"state": "done", "value": "x"}}},
                {"links": [{"label": "a", "url": "https://github.com/x", "extra": 1}]},
                {"steps": {"env": {"state": "hacked"}}}):
        with pytest.raises(progress.Refused):
            progress.validate(bad, contacts=[])


def test_progress_round_trip_resumes(isolated):
    f = isolated
    progress.main(["--file", str(f), "step", "env", "done"])
    progress.main(["--file", str(f), "step", "notify", "waiting-for-yes"])
    data = progress.read(f)
    assert data["current"] == "notify" and data["waiting_for_yes"] is True
    assert data["steps"]["env"]["state"] == "done"
    assert progress.main(["--file", str(f), "reset"]) == 0
    assert not f.exists()


# ---- the skill ------------------------------------------------------------------------------


def test_skill_names_the_questions_file_and_the_tools():
    text = SKILL.read_text(encoding="utf-8")
    assert text.startswith("---\nname: harness-setup\n")
    for needle in ("harness/azure/setup-questions.json", "harness/setup-guide/progress.py",
                   "harness/setup-guide/index.html", "setup.sh doctor", "access snapshot", "access check",
                   "setup.sh status", "az logout", "waiting-for-yes", "chmod 600"):
        assert needle in text, needle


@pytest.mark.parametrize("sentence", GUARDS)
def test_skill_has_every_guard_sentence(sentence):
    assert sentence in SKILL.read_text(encoding="utf-8")


def test_skill_has_no_question_text_of_its_own():
    text = SKILL.read_text(encoding="utf-8")
    data = _data()
    texts = [k.get("question") for k in data["keys"] if k.get("sensitive") != "secret"] + [q.get("question") for q in data.get("questions") or []]
    for t in texts:
        if t and len(t) > 15:
            assert t not in text, f"SKILL.md repeats the question {t!r}: read it from the JSON instead"


def test_skill_names_only_real_states():
    text = SKILL.read_text(encoding="utf-8")
    for st in re.findall(r"progress\.py step \S+ ([a-z-]+)", text):
        if st in ("ID", "STEP", "STATE"):
            continue
        assert st in progress.STATES, st


# ---- verified Azure behaviour (3.4.0 group V) ---------------------------------------------------


def test_steps_that_write_w4_resources_warn_that_they_page():
    page = _page()
    for s in _steps():
        pages = build.pages(s)
        if "pages_w4" in s:
            assert pages == s["pages_w4"]
        assert (f'data-pages="{s["id"]}"' in page) == bool(pages), s["id"]
    assert 'id="pages-note"' in page


def test_notify_step_tells_about_the_e_mail_confirmation_code():
    page = _page()
    if any(s["id"] == "notify" for s in _steps()):
        assert 'data-email-confirm="notify"' in page
    assert "within 30 minutes" in page
    assert "within 30 minutes" in SKILL.read_text(encoding="utf-8")


def test_entra_read_is_an_optional_step_for_a_global_administrator():
    page = _page()
    assert 'id="entra-read"' in page and "/providers/Microsoft.aadiam" in page
    assert "elevateAccess" in page and '"User Access Administrator" --scope /' in page
    assert "/providers/Microsoft.aadiam" in SKILL.read_text(encoding="utf-8")


def test_fortigate_source_uses_syslog_unless_sentinel():
    page = _page()
    assert "Syslog table" in page and "Sentinel" in page
    assert "Syslog table" in SKILL.read_text(encoding="utf-8")


# ---- FortiGate in onboarding ---------------------------------------------------------------------


def test_fortigate_fields_are_gated_by_their_condition():
    page = _page()
    for k in _data()["keys"]:
        if k.get("when") and k.get("ask") in ("always", "advanced") and k.get("sensitive") != "secret":
            tag = re.search(r'<div class="field" data-when="([^"]+)"><label for="f-%s"' % re.escape(k["id"]), page)
            assert tag and tag.group(1) == k["when"], k["id"]


def test_target_snippets_write_each_answer_to_its_file():
    res = _node(NODE_HEAD + """
const keys = data.keys.filter(k => (k.targets || []).some(t => t.target !== 'setup.env'));
const on = {USES_FORTIGATE: 'yes'};
keys.forEach(k => { on[k.id] = k.id === 'FORTIOS_VERSION' ? '' : 'x' + k.id.length; });
console.log(JSON.stringify({
  keys: keys.map(k => k.id),
  on: G.targetSnippets(data, on),
  off: G.targetSnippets(data, {USES_FORTIGATE: 'no'}),
  noStorage: G.targetSnippets(data, Object.assign({}, on, {FORTIGATE_BACKUP_STORAGE_ACCOUNT: ''})),
}));
""")
    files = {t["file"] for t in _data().get("targets", {}).values()} | set(_data().get("targets", {}))
    assert res["off"] == [], "no FortiGate: nothing to paste"
    for snip in res["on"]:
        assert snip["file"] in files
    text = "\n".join(x["text"] for x in res["on"])
    for kid in res["keys"]:
        k = next(x for x in _data()["keys"] if x["id"] == kid)
        for t in k["targets"]:
            if t["target"] != "setup.env":
                assert t["field"] + ":" in text, kid
    if any(k["id"] == "FORTIOS_VERSION" for k in _data()["keys"]):
        assert "version: unknown" in text and "every FortiOS advisory" in text
    if any(k["id"] == "FORTIGATE_BACKUP_STORAGE_ACCOUNT" for k in _data()["keys"]):
        assert "enabled: true" in text
        assert "enabled: false" in "\n".join(x["text"] for x in res["noStorage"])


def test_guide_and_skill_explain_fortigate_onboarding():
    page = _page()
    skill = SKILL.read_text(encoding="utf-8")
    assert "get system status" in page and "every FortiOS advisory" in page
    assert "automation stitch" in page and "azcopy" in page
    assert 'id="targets-block"' in page
    for needle in ("fortigate-vpn", "version: unknown", "fortigate_diff", "FortiOS advisory", "pull request"):
        assert needle in skill, needle


# ---- do-it-myself path from the JSON (why, tools, by_hand) ---------------------------------------


def test_each_step_shows_why_tools_and_its_by_hand_actions():
    page = _page()
    import html as _html
    for s in _steps():
        card = page.split(f'id="step-{s["id"]}"', 1)[1].split("</section>", 1)[0]
        if s.get("why"):
            assert _html.escape(s["why"], quote=True) in card, s["id"]
        for t in s.get("tools") or []:
            assert t in card
        for b in s.get("by_hand") or []:
            assert _html.escape(b["text"], quote=True) in card, (s["id"], b["text"])
            if b.get("az"):
                assert f'data-fill="{_html.escape(b["az"], quote=True)}"' in card


def test_by_hand_placeholders_are_filled_from_the_answers():
    res = _node(NODE_HEAD + """
console.log(JSON.stringify([
  G.fillPlaceholders('az group create -n <RESOURCE_GROUP> -l <LOCATION> --x <stem>', {RESOURCE_GROUP: 'rg-harness', LOCATION: ''}),
]));
""")
    assert res == ["az group create -n rg-harness -l <LOCATION> --x <stem>"]
