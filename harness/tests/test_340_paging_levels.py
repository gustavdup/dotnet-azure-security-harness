"""3.4.0 (G12): three paging levels per alert, set in harness/config/alert-routes.yml (owner, 21 Dec).

call   voice, SMS and e-mail (ag-<stem>-page): W-1, W-2, W-4c, V-6b by default
text   SMS and e-mail, no call (ag-<stem>-page-text): W-3, W-4, W-5, W-6, V-3b by default
notify Teams and e-mail (ag-<stem>-notify): every not_wake_up item

One source: the rule templates name their item and take the item -> level map that
harness/azure/lib/paging_levels.py reads at deploy; no template says on its own whether it pages.
Recipients per level: CALL_VOICE, CALL_SMS, TEXT_SMS, each defaulting to PAGE_VOICE / PAGE_SMS. With no
text SMS number the text group is not created and text items page as call.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
CONFIG = ROOT / "harness" / "config" / "alert-routes.yml"
TEMPLATE = ROOT / "harness" / "templates" / "settings" / "alert-routes.yml"
sys.path.insert(0, str(AZURE / "lib"))

import paging_levels as PL  # noqa: E402

from harnesslib import notify as N  # noqa: E402

DEFAULTS = {"W-1": "call", "W-2": "call", "W-4c": "call", "V-6b": "call",
            "W-3": "text", "W-4": "text", "W-5": "text", "W-6": "text", "V-3b": "text"}
RULE_FILES = [AZURE / "github" / "alerts.bicep", AZURE / "estate" / "alerts.bicep", AZURE / "estate" / "vpn.bicep"]
SHIPPED = [CONFIG, TEMPLATE]


def _yaml_lists(text: str) -> dict:
    d = yaml.safe_load(text)
    return {k: [{"id": e.get("id"), "level": e.get("level")} for e in d.get(k) or []] for k in PL.LISTS if k in d}


def _cli(*args, routes=CONFIG):
    return subprocess.run([sys.executable, "-I", str(AZURE / "lib" / "paging_levels.py"), "--routes", str(routes), *args],
                          capture_output=True, text=True, timeout=30)


# ------------------------------------------------------------------------------------------ the file


def test_the_owner_defaults_are_shipped_in_the_template():
    """The defaults are pinned on the template a product repo copies. harness/config/alert-routes.yml is
    the install's own file: a team changes a level there by a reviewed pull request (3.4.0 S3), so only
    its validity and completeness are pinned (next test)."""
    doc = PL.load(TEMPLATE)
    assert PL.problems(doc) == []
    assert PL.levels(doc) == DEFAULTS
    assert all(e["level"] is None for e in doc["not_wake_up"]), "a not_wake_up item is notify without saying so"


def test_the_config_file_is_valid_and_lists_every_item_of_the_template():
    doc = PL.load(CONFIG)
    assert PL.problems(doc) == []
    ids = lambda d: {e["id"] for k in PL.LISTS for e in d.get(k) or []}  # noqa: E731
    assert ids(PL.load(TEMPLATE)) <= ids(doc)
    assert PL.REQUIRED <= ids(doc)


def test_a_typo_or_a_removed_paging_item_fails_the_check(tmp_path):
    """3.4.0 S3: W-1 renamed W1 used to pass --check and quietly turn its rule into notify."""
    f = tmp_path / "alert-routes.yml"
    f.write_text(CONFIG.read_text().replace("  - id: W-1\n", "  - id: W1\n", 1))
    r = _cli("--check", routes=f)
    assert r.returncode == 1 and "W1: no Azure rule follows this item" in r.stdout and "W-1 is missing" in r.stdout


def test_only_an_item_some_rule_follows_can_be_moved_to_wake_up(tmp_path):
    f = tmp_path / "alert-routes.yml"
    base = CONFIG.read_text()
    # N-5 (role assigned) has a rule: moving it to wake_up at level text works
    line = next(ln for ln in base.splitlines() if ln.startswith("  - { id: N-5,"))
    moved = base.replace(line + "\n", "").replace("\nnot_wake_up:", "\n  - id: N-5\n    level: text\n\nnot_wake_up:", 1)
    f.write_text(moved)
    assert _cli("--check", routes=f).returncode == 0, _cli("--check", routes=f).stdout
    assert json.loads(_cli("--json", routes=f).stdout)["N-5"] == "text"
    # N-7 has no Azure rule (the notify step only): refused, not printed as paging
    line = next(ln for ln in base.splitlines() if ln.startswith("  - { id: N-7,"))
    f.write_text(base.replace(line + "\n", "").replace("\nnot_wake_up:", "\n  - id: N-7\n    level: call\n\nnot_wake_up:", 1))
    r = _cli("--check", routes=f)
    assert r.returncode == 1 and "N-7: no Azure rule follows this item" in r.stdout


@pytest.mark.parametrize("path", SHIPPED, ids=["config", "template"])
def test_the_stdlib_reader_equals_a_yaml_parser_on_the_shipped_files(path):
    assert PL.load(path) == _yaml_lists(path.read_text())


MUTATIONS = [
    ("  - id: W-3\n    level: text\n", "  - id: W-3\n    level: \"call\"   # changed by PR\n"),
    ("  - { id: N-1,", "  - { id: N-1, level: notify,"),
    ("  - { id: N-2,", "  - {id: N-2, name: \"a, level: text, b\","),
    ("    level: call\n", "    level: 'text'\n"),
]


@pytest.mark.parametrize("old,new", MUTATIONS)
def test_the_stdlib_reader_follows_yaml_on_edited_files(old, new):
    text = CONFIG.read_text()
    assert old in text
    text = text.replace(old, new, 1)
    assert PL.parse(text) == _yaml_lists(text)


BAD = [
    ("  - id: W-1\n    level: call\n", "  - id: W-1\n", "W-1: no level"),
    ("  - id: W-1\n    level: call\n", "  - id: W-1\n    level: phone\n", "W-1: level 'phone' is not call or text"),
    ("  - id: W-1\n    level: call\n", "  - id: W-1\n    level: notify\n", "W-1: level 'notify' is not call or text"),
    ("  - { id: N-1,", "  - { id: N-1, level: text,", "not_wake_up N-1: level 'text'"),
    ("  - { id: N-1,", "  - { id: W-2,", "W-2 is listed twice"),
]


@pytest.mark.parametrize("old,new,msg", BAD, ids=["missing", "unknown", "notify-on-wake-up", "level-on-notify", "twice"])
def test_a_bad_level_fails_in_setup_and_a_wrong_value_in_the_notify_step(tmp_path, old, new, msg):
    f = tmp_path / "alert-routes.yml"
    f.write_text(CONFIG.read_text().replace(old, new, 1))
    assert any(msg in p for p in PL.problems(PL.load(f))), PL.problems(PL.load(f))
    r = _cli("--check", routes=f)
    assert r.returncode == 1 and msg in r.stdout
    assert _cli("--json", routes=f).returncode == 1, "no map is printed from a bad file"
    if msg.endswith("no level"):
        N.load_routes(f)       # a product repo's older copy without levels still loads (it sets no Azure rule)
    else:
        with pytest.raises(N.P.PolicyError):
            N.load_routes(f)   # a wrong value fails the product repo's notify step too


def test_no_wake_up_list_fails(tmp_path):
    f = tmp_path / "alert-routes.yml"
    f.write_text("version: 1\nnot_wake_up:\n  - { id: N-1, name: x }\n")
    assert _cli("--check", routes=f).returncode == 1


def test_a_product_copy_without_wake_up_still_loads_in_the_notify_step(tmp_path):
    raw = yaml.safe_load(CONFIG.read_text())
    raw.pop("wake_up"), raw.pop("not_wake_up")
    f = tmp_path / "alert-routes.yml"
    f.write_text(yaml.safe_dump(raw))
    N.load_routes(f)


def test_cli_json_table_has_and_the_no_sms_fallback():
    assert json.loads(_cli("--json").stdout) == DEFAULTS
    fallback = json.loads(_cli("--json", "--no-sms").stdout)
    assert set(fallback.values()) == {"call"} and set(fallback) == set(DEFAULTS)
    rows = [line.split("\t") for line in _cli("--table", "--no-sms").stdout.splitlines()]
    assert ["W-3", "text", "call"] in rows and ["W-1", "call", "call"] in rows
    assert _cli("--has", "call").returncode == 0 and _cli("--has", "text").returncode == 0
    assert _cli("--has", "notify").returncode == 1


def test_moving_an_item_to_text_or_to_notify_changes_the_map(tmp_path):
    f = tmp_path / "alert-routes.yml"
    text = CONFIG.read_text().replace("  - id: W-1\n    level: call\n", "  - id: W-1\n    level: text\n", 1)
    f.write_text(text)
    assert json.loads(_cli("--json", routes=f).stdout)["W-1"] == "text"
    # only text items left on the call level? no call at all: voice is not asked
    for i in ("W-2", "W-4c", "V-6b"):
        text = text.replace(f"  - id: {i}\n    level: call\n", f"  - id: {i}\n    level: text\n", 1)
    f.write_text(text)
    assert _cli("--has", "call", routes=f).returncode == 1


# ------------------------------------------------------------------------------------------ templates


def _rules(src: str) -> list[tuple[str, str]]:
    """(suffix, item) pairs of the rule objects in a template."""
    return re.findall(r"suffix: '([^']+)'\n\s+item: '([^']+)'", src)


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.parent.name + "/" + p.name)
def test_no_rule_template_decides_on_its_own_whether_it_pages(path):
    src = path.read_text()
    assert "param pageLevels object\n" in src, "pageLevels is required: a template deployed without it must fail"
    assert "param pageTextActionGroupName string" in src
    assert not re.search(r"\bpage: (true|false)\b", src.replace("page: true, item: 'W-5'", "").replace("page: false, item: 'N-3'", ""))
    assert "r.page ?" not in src and "agPage.id :" not in src
    # every action points at levelGroup; agPage.id appears only in the levelGroup map
    for m in re.finditer(r"actionGroup(?:s|Id): (.+)", src):
        if m.group(1).strip() == "[":
            continue
        assert "levelGroup[" in m.group(1), f"{path.name}: {m.group(0)}"
    assert re.search(r"var levelGroup = \{\n  call: agPage\.id\n  text: agPageText\.id\n  notify: agNotify\.id\n\}", src)
    assert src.count("agPage.id") == 1


def test_every_paging_rule_follows_an_alert_routes_item_and_status_knows_it():
    wake = set(DEFAULTS)
    ids = wake | {e["id"] for e in PL.load(CONFIG)["not_wake_up"]}
    pairs = [p for f in RULE_FILES for p in _rules(f.read_text())]
    seen_items = set()
    for suffix, item in pairs:
        want = PL.RULE_ITEMS.get(suffix)
        if item in wake:
            assert want == item, f"{suffix} follows {item}: lib/paging_levels.py RULE_ITEMS must say so (status and live checks)"
        elif want and item not in ids:
            assert suffix == "exploited-vulnerability-overdue" and want == "W-6"
        seen_items.add(item)
        assert item in ids or item in ("missed run", "verdict", "finding", "overdue"), \
            f"{suffix}: item {item!r} is not an alert-routes.yml id"
    # the overdue KEV rule follows W-6, the silent W-4c rule its own notify item
    gh = (AZURE / "github" / "alerts.bicep").read_text()
    assert "'exploited-vulnerability-overdue': 'W-6'" in gh and "routeItemOf[?r.suffix] ?? r.item" in gh
    est = (AZURE / "estate" / "alerts.bicep").read_text()
    assert "suffix: 'w4c-activity-log-silent'\n    item: 'W-4c-silent'" in est   # its own notify item, not W-4c
    assert "actionGroupId: levelGroup[pageLevels[?exportAlert.item] ?? 'notify']" in est
    assert "page: true, item: 'W-5'" in est and "page: false, item: 'N-3'" in est
    # every wake-up item but W-5 (web tests) has an Azure rule, and the status map covers all of them
    assert wake - seen_items == {"W-5"}
    assert PL.REQUIRED == wake
    # every rule that follows an alert-routes.yml id is known to status (a promoted notify item too)
    for suffix, item in pairs:
        if item in ids:
            assert PL.RULE_ITEMS.get(suffix) == item, f"{suffix} follows {item}: add it to RULE_ITEMS"
    assert PL.RULE_ITEMS["w5-site-down-"] == "W-5" and PL.RULE_ITEMS["n3-exposed-"] == "N-3"
    assert set(PL.RULE_ITEMS.values()) == {i for _, i in pairs if i in ids} | {"W-5", "N-3"}


def test_notify_template_has_a_text_group_with_sms_only_and_the_escalation():
    src = (AZURE / "notify" / "notify.bicep").read_text()
    m = re.search(r"resource agPageText 'Microsoft\.Insights/actionGroups@[^']+' = if \(!empty\(pageTextSmsReceivers\)\) \{(.*?)\n\}\n", src, re.S)
    assert m, "the page-text group exists only with SMS receivers"
    body = m.group(1)
    assert "smsReceivers: [for r in pageTextSmsReceivers" in body and "voiceReceivers" not in body
    assert "emailReceivers: emails" in body and "concat(teamsLogicReceivers, escalationReceivers)" in body
    assert "name: pageTextActionGroupName" in body and "param pageTextActionGroupShortName string = 'HarnessText'" in src
    assert "output pageTextActionGroupId string = empty(pageTextSmsReceivers) ? '' : agPageText.id" in src


# ------------------------------------------------------------------------------------------ setup


def test_setup_questions_recipients_per_level_and_the_text_group_name():
    q = json.loads((AZURE / "setup-questions.json").read_text())
    keys = {k["id"]: k for k in q["keys"]}
    for k in ("CALL_VOICE", "CALL_SMS", "TEXT_SMS"):
        assert keys[k]["step"] == "notify" and keys[k]["ask"] == "advanced" and keys[k]["default"] == ""
        assert keys[k]["sensitive"] == "contact"
    assert keys["AG_PAGE_TEXT_NAME"]["ask"] == "recorded"
    assert "level call" in keys["PAGE_VOICE"]["help"]
    ex = (AZURE / "setup.env.example").read_text()
    assert "CALL_VOICE=''" in ex and "TEXT_SMS=''" in ex and "AG_PAGE_TEXT_NAME=''" in ex
    names = (AZURE / "lib" / "names.sh").read_text()
    assert 'pick_name AG_PAGE_TEXT_NAME "ag-$STEM-page-text"' in names


def _bash(script: str, env: dict) -> subprocess.CompletedProcess:
    pre = f'''HERE="{AZURE}"; ROOT="{ROOT}"; TMPFILES=""
get() {{ eval "printf '%s' \\"\\${{V_$1:-}}\\""; }}
say() {{ printf '%s\\n' "$*"; }}
REFUSED=""; refuse() {{ REFUSED="$REFUSED $*"; }}
. "$HERE/lib/paging.sh"
'''
    return subprocess.run(["bash", "-c", pre + script], capture_output=True, text=True, timeout=60,
                          env={"PATH": "/usr/bin:/bin", **{f"V_{k}": v for k, v in env.items()}})


SMS_A, SMS_B = "1" + ":" + "555" + "0100001", "1" + ":" + "555" + "0100002"
NAMES = {"AG_PAGE_NAME": "ag-h-page", "AG_PAGE_TEXT_NAME": "ag-h-page-text", "AG_NOTIFY_NAME": "ag-h-notify"}


def test_recipients_per_level_default_to_the_page_numbers():
    r = _bash('printf "%s|%s|%s|" "$(call_voice)" "$(call_sms)" "$(text_sms)"; paging_text_ag',
              {"PAGE_SMS": SMS_A, "PAGE_VOICE": SMS_A, **NAMES})
    assert r.stdout == f"{SMS_A}|{SMS_A}|{SMS_A}|ag-h-page-text", r.stderr
    r = _bash('printf "%s|%s|%s" "$(call_voice)" "$(call_sms)" "$(text_sms)"',
              {"PAGE_SMS": SMS_A, "PAGE_VOICE": SMS_A, "CALL_VOICE": SMS_B, "TEXT_SMS": SMS_B, **NAMES})
    assert r.stdout == f"{SMS_B}|{SMS_A}|{SMS_B}"


def test_no_text_number_means_no_text_group_and_text_pages_as_call():
    r = _bash('paging_text_ag; echo; paging_levels_json', {"PAGE_VOICE": SMS_A, **NAMES})
    first, levels = r.stdout.splitlines()
    assert first == "ag-h-page" and set(json.loads(levels).values()) == {"call"}
    r = _bash("paging_plan", {"PAGE_VOICE": SMS_A, **NAMES})
    assert "is not created and text items page as call" in r.stdout and "(falls back to call: no text SMS number)" in r.stdout
    assert SMS_A not in r.stdout, "numbers are never printed, only counted"


def test_the_plan_counts_who_each_level_reaches_without_printing_numbers():
    r = _bash("paging_plan; paging_rule_level W-3; echo; paging_rule_level N-1",
              {"PAGE_SMS": SMS_A, "PAGE_VOICE": SMS_A, "CALL_SMS": f"{SMS_A},{SMS_B}", **NAMES})
    out = r.stdout
    assert "call: rings 1 voice and texts 2 SMS number(s)" in out and "text: texts 1 SMS number(s)" in out
    assert "W-3    text  -> ag-h-page-text" in out and "W-1    call  -> ag-h-page" in out
    assert "text (ag-h-page-text)" in out and "notify (ag-h-notify)" in out
    assert SMS_A not in out and SMS_B not in out


def test_paging_check_refuses_a_bad_file(tmp_path):
    f = tmp_path / "alert-routes.yml"
    f.write_text(CONFIG.read_text().replace("  - id: W-1\n    level: call\n", "  - id: W-1\n", 1))
    r = _bash('HARNESS_ALERT_ROUTES="$1"; paging_check; echo "R=$REFUSED"'.replace("$1", str(f)), NAMES)
    assert "paging levels are not valid" in r.stdout and "W-1: no level" in r.stdout


def test_the_rule_steps_pass_the_map_and_the_text_group():
    gh = (AZURE / "steps" / "github-alerts.sh").read_text()
    assert '"pageTextActionGroupName=$(paging_text_ag)"' in gh and '"pageLevels:json=$(paging_levels_json)"' in gh
    est = (AZURE / "steps" / "estate-alerts.sh").read_text()
    assert 'P_AG_TEXT="$(paging_text_ag)" P_LEVELS="$(paging_levels_json)"' in est
    assert '"pageLevels": json.loads(E["P_LEVELS"])' in est
    vpn = (AZURE / "steps" / "estate-vpn.sh").read_text()
    assert 'pageTextActionGroupName="$(paging_text_ag)"' in vpn and '-p "pageLevels=$levels"' in vpn
    notify = (AZURE / "steps" / "notify.sh").read_text()
    assert 'P_PAGE_SMS="$(call_sms)" P_PAGE_VOICE="$(call_voice)" P_TEXT_SMS="$(text_sms)"' in notify
    assert '"pageTextSmsReceivers": phones(E["P_TEXT_SMS"], "text-sms")' in notify
    assert "paging_has call; then ask_key PAGE_VOICE" in notify


# ------------------------------------------------------------------------------------------ status and live


def _rule(name, *groups, kind="sqr"):
    ids = [f"/subscriptions/x/resourceGroups/rg/providers/microsoft.insights/actionGroups/{g}" for g in groups]
    if kind == "sqr":
        return {"name": name, "actions": {"actionGroups": ids}}
    if kind == "actlog":
        return {"name": name, "actions": {"actionGroups": [{"actionGroupId": i} for i in ids]}}
    return {"name": name, "actions": [{"actionGroupId": i} for i in ids]}


def test_deployed_levels_are_compared_with_alert_routes(tmp_path):
    rules = [_rule("alert-h-w1-privileged-role-added", "ag-h-page"),
             _rule("alert-h-w3-app-changed-outside-pipeline", "ag-h-page"),          # should be text
             _rule("alert-h-w4c-activity-export-changed", "ag-h-page", kind="actlog"),
             _rule("alert-h-w5-site-down-shop", "ag-h-page-text", kind="metric"),
             _rule("alert-h-exploited-vulnerability-overdue", "ag-h-page-text"),
             _rule("alert-h-n4-user-or-guest-added", "ag-h-notify"),                  # not a paging rule: not listed
             _rule("alert-other-w1-privileged-role-added", "ag-other-page")]          # another install
    f = tmp_path / "rules.json"
    f.write_text(json.dumps(rules))
    r = _cli("--deployed", str(f), "h", "call=ag-h-page", "text=ag-h-page-text", "notify=ag-h-notify")
    rows = {line.split("\t")[0]: line.split("\t")[1:] for line in r.stdout.splitlines()}
    assert r.returncode == 3
    assert rows["alert-h-w3-app-changed-outside-pipeline"] == ["W-3", "text", "call", "MISMATCH"]
    assert rows["alert-h-w1-privileged-role-added"][-1] == "ok" and rows["alert-h-w4c-activity-export-changed"][-1] == "ok"
    assert rows["alert-h-w5-site-down-shop"] == ["W-5", "text", "text", "ok"]
    assert rows["alert-h-exploited-vulnerability-overdue"] == ["W-6", "text", "text", "ok"]
    assert set(rows) == {"alert-h-w1-privileged-role-added", "alert-h-w3-app-changed-outside-pipeline",
                         "alert-h-w4c-activity-export-changed", "alert-h-w5-site-down-shop",
                         "alert-h-exploited-vulnerability-overdue"}
    # without a text group the page group is right for a text item
    r = _cli("--deployed", str(f), "h", "call=ag-h-page", "text=ag-h-page", "notify=ag-h-notify", "--no-sms")
    rows = {line.split("\t")[0]: line.split("\t")[1:] for line in r.stdout.splitlines()}
    assert rows["alert-h-w3-app-changed-outside-pipeline"] == ["W-3", "call", "call", "ok"]


def test_status_doctor_and_the_live_check_show_the_levels():
    st = (AZURE / "steps" / "status.sh").read_text()
    assert "paging_status" in st and "Paging levels (harness/config/alert-routes.yml" in st
    live = (ROOT / "harness" / "validate" / "live" / "azure_checks.py").read_text()
    assert "def paging_levels(" in live and "paging_levels(np_, rules, metric, actlog, groups)" in live
    td = (AZURE / "steps" / "teardown.sh").read_text()
    assert td.count("$(get AG_PAGE_TEXT_NAME)") == 2


def test_live_check_reports_a_rule_at_the_wrong_level(capsys):
    sys.path.insert(0, str(ROOT / "harness" / "validate" / "live"))
    import azure_checks as A  # noqa: PLC0415
    np_ = {"installStem": "h", "pageActionGroupName": "ag-h-page", "pageTextActionGroupName": "ag-h-page-text",
           "notifyActionGroupName": "ag-h-notify"}
    groups = [{"name": n} for n in ("ag-h-page", "ag-h-page-text", "ag-h-notify")]
    A.paging_levels(np_, [_rule("alert-h-w3-app-changed-outside-pipeline", "ag-h-page")], [], [], groups)
    out = capsys.readouterr().out
    assert "FAIL\tA3 paging levels: alert-h-w3-app-changed-outside-pipeline (W-3) sends to call" in out
    A.paging_levels(np_, [_rule("alert-h-w3-app-changed-outside-pipeline", "ag-h-page")], [], [], groups[:1] + groups[2:])
    out = capsys.readouterr().out
    assert "no page-text group" in out and "PASS\tA3 paging levels: alert-h-w3-app-changed-outside-pipeline (W-3) at call" in out


def test_a_rule_step_refuses_while_the_text_group_is_missing(tmp_path):
    """Bicep does not check an `existing` action group: rules pointed at a page-text group that notify has
    not created would deploy and reach nobody. Run by name, the rule step refuses; with notify in the same
    run (all, upgrade) it does not."""
    import test_340_core_notify as C
    p, calls, _, _ = C.run(tmp_path / "alone", ["plan", "github-alerts"], stub_env={"STUB_NO_TEXT_AG": "1"},
                           cfg_over={"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert p.returncode == 3 and "REFUSED:" in p.stdout
    assert "which does not exist in rg-harness yet (or could not be read): run harness/azure/setup.sh notify first" in p.stdout
    p, calls, _, _ = C.run(tmp_path / "there", ["plan", "github-alerts"], cfg_over={"ACTIVITY_LOG_IN_WORKSPACE": "yes"})
    assert "notify first (it creates the page-text group)" not in p.stdout
    # no text number: no text group is expected, text pages as call
    p, calls, _, _ = C.run(tmp_path / "nosms", ["plan", "github-alerts"], stub_env={"STUB_NO_TEXT_AG": "1"},
                           cfg_over={"ACTIVITY_LOG_IN_WORKSPACE": "yes", "PAGE_SMS": "", "PAGE_VOICE": C.S.SMS})
    assert "notify first (it creates the page-text group)" not in p.stdout
    assert "W-6 (and the overdue KEV rule) call (ag-harness-page)" in p.stdout
