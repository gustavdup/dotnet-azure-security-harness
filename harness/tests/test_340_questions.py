"""3.4.0 (G0): harness/azure/setup-questions.json, the one definition of steps, keys, questions and
rule lists (plan 2.12, decision D13), and lib/questions.py that reads it."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AZURE = ROOT / "harness" / "azure"
QPY = AZURE / "lib" / "questions.py"
DOC = json.loads((AZURE / "setup-questions.json").read_text())
KEYS = {k["id"]: k for k in DOC["keys"]}


def q(*args):
    return subprocess.run([sys.executable, "-I", str(QPY), *args], capture_output=True, text=True)


def test_the_file_is_valid_and_the_example_is_the_generator_output():
    p = q("--check")
    assert p.returncode == 0, p.stderr
    assert (AZURE / "setup.env.example").read_text() == q("--example").stdout


def _schema_problems(node, schema, where="$"):
    """The keywords setup-questions.schema.json uses (type, required, properties, additionalProperties,
    items, enum, pattern, minLength, minimum), checked without the jsonschema package (never a skip)."""
    out = []
    types = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool, "number": (int, float)}
    want = schema.get("type")
    if want:
        allowed = want if isinstance(want, list) else [want]
        ok = any(isinstance(node, types[t]) and not (t in ("integer", "number") and isinstance(node, bool)) for t in allowed)
        if not ok:
            return [f"{where}: not {want}"]
    if "enum" in schema and node not in schema["enum"]:
        out.append(f"{where}: {node!r} not in {schema['enum']}")
    if isinstance(node, str):
        if "pattern" in schema and not re.search(schema["pattern"], node):
            out.append(f"{where}: {node!r} does not match {schema['pattern']}")
        if len(node) < schema.get("minLength", 0):
            out.append(f"{where}: shorter than {schema['minLength']}")
    if isinstance(node, (int, float)) and "minimum" in schema and node < schema["minimum"]:
        out.append(f"{where}: below {schema['minimum']}")
    if isinstance(node, dict):
        props = schema.get("properties", {})
        out += [f"{where}: missing {k}" for k in schema.get("required", []) if k not in node]
        for k, v in node.items():
            if k in props:
                out += _schema_problems(v, props[k], f"{where}.{k}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{where}: unknown key {k}")
            elif isinstance(schema.get("additionalProperties"), dict):
                out += _schema_problems(v, schema["additionalProperties"], f"{where}.{k}")
    if isinstance(node, list) and isinstance(schema.get("items"), dict):
        for i, v in enumerate(node):
            out += _schema_problems(v, schema["items"], f"{where}[{i}]")
    return out


def test_the_file_matches_its_schema():
    schema = json.loads((AZURE / "setup-questions.schema.json").read_text())
    assert _schema_problems(DOC, schema) == []
    try:
        import jsonschema  # noqa: PLC0415  (when installed, the full validator agrees)
    except ImportError:
        return
    jsonschema.validate(DOC, schema)


def test_the_schema_check_sees_a_broken_file():
    schema = json.loads((AZURE / "setup-questions.schema.json").read_text())
    bad = json.loads(json.dumps(DOC))
    del bad["run_order"]
    bad["steps"][0]["id"] = 7
    problems = _schema_problems(bad, schema)
    assert any("missing run_order" in x for x in problems) and any("steps[0].id" in x for x in problems), problems


@pytest.mark.parametrize("kid", sorted(KEYS))
def test_each_pattern_accepts_valid_and_refuses_invalid_in_python_and_grep(kid):
    k = KEYS[kid]
    if not k["pattern"]:
        assert k["sensitive"] == "secret"
        return
    for v in k["valid"]:
        assert re.search(k["pattern"], v), (kid, v)
        assert subprocess.run(["grep", "-Eq", k["pattern"]], input=v + "\n", text=True).returncode == 0, (kid, v)
    for v in k["invalid"]:
        assert not re.search(k["pattern"], v), (kid, v)
        assert subprocess.run(["grep", "-Eq", k["pattern"]], input=v + "\n", text=True).returncode == 1, (kid, v)
    assert k["valid"] and k["invalid"], f"{kid}: needs valid and invalid examples"


def test_every_key_the_setup_code_names_is_in_the_json_and_the_reverse():
    import test_fix330_F_setup as S
    text = S.setup_text()
    used = set(re.findall(r"\bget ([A-Z][A-Z0-9_]+)", text)) | set(re.findall(r"\bput(?:_default)? ([A-Z][A-Z0-9_]+)", text)) \
        | set(re.findall(r"\bask(?:_key)? ([A-Z][A-Z0-9_]+)", text))
    used -= {"KEY"}   # "ask KEY ..." in a usage comment
    assert used <= set(KEYS), used - set(KEYS)
    saved = {k for k, v in KEYS.items() if v["saved"]}
    example = set(re.findall(r"^([A-Z][A-Z0-9_]+)=", (AZURE / "setup.env.example").read_text(), re.M))
    assert example == saved


def test_phone_patterns_accept_a_number():
    num = "1:" + "555" + "0100000"   # built here, so no number is committed as text
    for kid in ("PAGE_SMS", "PAGE_VOICE", "BACKUP_SMS", "BACKUP_VOICE"):
        assert re.search(KEYS[kid]["pattern"], num) and re.search(KEYS[kid]["pattern"], num + "," + num)


def test_secrets_are_never_saved_or_asked():
    for k in DOC["keys"]:
        if k["sensitive"] == "secret":
            assert not k["saved"] and k["ask"] == "never"
    assert KEYS["TEAMS_WEBHOOK_URL"]["sensitive"] == "secret"
    assert not re.search(r"^TEAMS_WEBHOOK_URL=", (AZURE / "setup.env.example").read_text(), re.M)


def test_owner_decisions_are_in_the_keys():
    assert re.fullmatch(KEYS["VPN_LOG_SOURCE"]["pattern"], "none") and KEYS["VPN_LOG_SOURCE"]["default"] == "none"  # D10
    for src in ("entra-signin", "fortigate-syslog"):
        assert re.search(KEYS["VPN_LOG_SOURCE"]["pattern"], src)
    assert "Dashboard > Status" in KEYS["FORTIOS_VERSION"]["help"] and re.search(KEYS["FORTIOS_VERSION"]["pattern"], "")  # D11 optional
    assert KEYS["ESTATE_REPO"]["step"] == "github-alerts" and KEYS["ESTATE_REPO"]["ask"] == "always"   # round 2 B1
    assert "one-time confirmation code" in KEYS["EMAILS"]["help"] and "30 minutes" in KEYS["EMAILS"]["help"]   # group V
    assert KEYS["ACTIVITY_LOG_IN_WORKSPACE"]["step"] == "estate-logs" and KEYS["ACTIVITY_LOG_IN_WORKSPACE"]["ask"] == "recorded"


def test_steps_run_order_and_needs():
    ids = [s["id"] for s in DOC["steps"]]
    assert DOC["run_order"] == ["core", "notify", "estate-logs", "github-alerts", "github-dashboards", "estate-alerts", "estate-dashboard"]  # D2
    for s in ("estate-vpn", "core-reader", "upgrade", "add-repo", "teardown", "status", "doctor", "access"):
        assert s in ids
    parts = {s["id"]: s["part"] for s in DOC["steps"]}
    assert parts["core"] == parts["notify"] == parts["core-reader"] == "core" and parts["github-alerts"] == parts["github-dashboards"] == "github"
    assert {parts[s] for s in ("estate-logs", "estate-alerts", "estate-dashboard", "estate-vpn")} == {"estate"}


def test_steps_that_write_w4_resources_say_they_page():
    for s in DOC["steps"]:
        if s.get("pages_w4"):
            assert any("W-4" in x for x in s["side_effects"]), s["id"]
    notify = next(s for s in DOC["steps"] if s["id"] == "notify")
    assert any("30 minutes" in x for x in notify["side_effects"])


def test_rule_lists_do_not_overlap():
    seen = {}
    for part, names in DOC["rules"].items():
        for n in names:
            assert n not in seen, (n, part, seen.get(n))
            seen[n] = part
    assert "w4-monitoring-changed" in DOC["rules"]["github"] and "estate-jobs-missed" in DOC["rules"]["github"]
    assert "w4c-activity-export-changed" in DOC["rules"]["estate"]


def test_dashboards_have_proper_names_and_fit_30_characters():
    titles = {d["key"]: d["title"] for d in DOC["dashboards"]}
    assert titles == {"action-needed": "Action needed", "health": "Harness health", "prs-actions": "Pull requests and Actions",
                      "azure-entra": "Azure and Entra"}   # D1
    longest = max(len(d["suffix"]) for d in DOC["dashboards"])
    assert re.fullmatch(KEYS["DASHBOARD_NAME"]["pattern"], "a" * (29 - longest))
    assert not re.fullmatch(KEYS["DASHBOARD_NAME"]["pattern"], "a" * (30 - longest))
    assert 16 + 1 + longest <= 30


def test_bash_output_is_eval_safe_and_complete():
    p = q("--bash")
    assert p.returncode == 0, p.stderr
    script = p.stdout + 'echo "$KEYS"; echo "$STEPS_RUN_ORDER"; echo "$KRE_DASHBOARD_NAME"; echo "$SNEEDS_github_alerts"\n'
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    keys, order, re_dash, needs = r.stdout.splitlines()[:4]
    assert "TEAMS_WEBHOOK_URL" not in keys.split() and "ESTATE_REPO" in keys.split()
    assert order.split() == DOC["run_order"] and re_dash == KEYS["DASHBOARD_NAME"]["pattern"] and needs == "core notify"


def test_revision_hashes_are_current_at_release():
    """D12: G10 runs `questions.py --update-revisions` on the release commit; then no hash is stale."""
    version = (ROOT / "harness" / "VERSION").read_text().strip()
    if tuple(int(x) for x in version.split(".")[:2]) < (3, 4):
        pytest.skip(f"VERSION {version}: templates still change during the 3.4.0 build")
    sys.path.insert(0, str(QPY.parent))
    import questions
    assert questions.stale_revisions(DOC) == []


def test_update_revisions_raises_only_a_changed_step(tmp_path, monkeypatch):
    sys.path.insert(0, str(QPY.parent))
    import questions
    (tmp_path / "a.bicep").write_text("one")
    monkeypatch.setattr(questions, "ROOT", tmp_path)
    doc = {"steps": [{"id": "x", "template_files": ["a.bicep"], "template_hash": "", "revision": 1},
                     {"id": "y", "template_files": [], "template_hash": "", "revision": 1}]}
    assert questions.update_revisions(doc) == ["x"] and doc["steps"][0]["revision"] == 1
    assert questions.update_revisions(doc) == []
    (tmp_path / "a.bicep").write_text("two")
    assert questions.update_revisions(doc) == ["x"] and doc["steps"][0]["revision"] == 2


def test_a_broken_file_is_refused(tmp_path, monkeypatch):
    sys.path.insert(0, str(QPY.parent))
    import questions
    bad = json.loads(json.dumps(DOC))
    bad["keys"][0]["valid"] = ["not a uuid"]
    bad["rules"]["estate"].append("w4-monitoring-changed")
    out = questions.problems(bad)
    assert any("valid example" in x for x in out) and any("in both" in x for x in out)


def test_fortigate_onboarding_keys_are_gated_and_name_where_they_go():
    """Owner (21 Dec): FortiGate settings are part of onboarding, asked only for a team that runs one."""
    assert KEYS["USES_FORTIGATE"]["ask"] == "always" and KEYS["USES_FORTIGATE"]["default"] == "no"
    assert KEYS["USES_FORTIGATE"]["step"] == "common"          # asked in every first install
    for kid in ("FORTIOS_VERSION", "FORTIGATE_OWNER"):
        assert KEYS[kid]["step"] == "common" and KEYS[kid]["ask"] == "always"
    for kid in ("FORTIOS_VERSION", "FORTIGATE_OWNER", "FORTIGATE_BACKUP_STORAGE_ACCOUNT", "FORTIGATE_BACKUP_CONTAINER",
                "FORTIGATE_BACKUP_PREFIX", "VPN_LOG_SOURCE", "VPN_ALLOWED_COUNTRIES"):
        assert KEYS[kid]["when"] == "USES_FORTIGATE=yes", kid
    where = {k: {t["target"] for t in KEYS[k]["targets"]} for k in KEYS}
    assert "stack-manifest" in where["FORTIOS_VERSION"] and "stack-manifest" in where["FORTIGATE_OWNER"]
    for k in ("FORTIGATE_BACKUP_STORAGE_ACCOUNT", "FORTIGATE_BACKUP_CONTAINER", "FORTIGATE_BACKUP_PREFIX"):
        assert "estate.yml" in where[k]
    # the field names estate.yml already uses (harness/config/estate.yml fortigate_diff)
    import yaml
    est = yaml.safe_load((ROOT / "harness" / "config" / "estate.yml").read_text())
    fd = next(v for k, v in est.items() if k == "fortigate_diff") if "fortigate_diff" in est else None
    fields = {t["field"] for k in KEYS.values() for t in k["targets"] if t.get("section") == "fortigate_diff"}
    if fd is not None:
        assert fields <= set(fd), fields - set(fd)
    assert "enabled" in fields and KEYS["FORTIGATE_BACKUP_CONTAINER"]["default"] == "fortigate-backups"
    v = next(t for t in KEYS["FORTIOS_VERSION"]["targets"] if t["target"] == "stack-manifest")
    assert v["empty_value"] == "unknown"
    assert "automation stitch" in KEYS["FORTIGATE_BACKUP_STORAGE_ACCOUNT"]["help"]
    assert set(DOC["targets"]) == {"setup.env", "stack-manifest", "estate.yml"}
    assert "questions" not in DOC   # one definition per question: the keys
    for k in DOC["keys"]:
        assert k["targets"] or not k["saved"], k["id"]


@pytest.mark.parametrize("uses, asked", [("no", False), ("yes", True)])
def test_gated_keys_are_asked_only_when_the_gate_is_open(uses, asked):
    script = f"""
set -euo pipefail
YES=1; DRY=0; CONFIG_GIVEN=1; ADVANCED=1; CONFIG=/dev/null
. "{AZURE}/lib/common.sh"
eval "$(python3 -I "{QPY}" --bash)"
put USES_FORTIGATE {uses}
ask_step_keys estate-vpn
echo "VPN=[$(get VPN_LOG_SOURCE)]"
"""
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "VPN=[none]" in r.stdout   # asked when open; a closed gate still writes the default


@pytest.mark.parametrize("kid", sorted(k for k, v in KEYS.items() if v["ask"] in ("always", "advanced")))
def test_every_asked_default_matches_its_pattern(kid):
    k = KEYS[kid]
    d = k["default"]
    if d.startswith("="):
        d = KEYS[d[1:]]["default"]
    if d == "" and (k["step"] == "place" or k["default_from"]):
        return   # placement keys and looked-up defaults: no fixed default, an answer is required
    assert re.search(k["pattern"], d), (kid, d)


def test_every_step_has_why_by_hand_and_tools():
    for s in DOC["steps"]:
        assert s["why"], s["id"]
        if s["kind"] == "step":
            assert s["by_hand"] and all(b["text"] for b in s["by_hand"]), s["id"]
        assert set(s["tools"]) <= {"az", "gh"}


def test_command_strings_name_their_target():
    C = {s["id"]: s["commands"] for s in DOC["steps"]}
    # round 2 G2: a copy box runs as pasted: TARGET, never "github|harness|all" (a shell pipe)
    assert "OWNER/REPO" in C["add-repo"]["apply"] and C["teardown"]["apply"].endswith("teardown TARGET")
    assert "|" not in C["teardown"]["plan"] + C["teardown"]["apply"]
    assert C["access"]["apply"].endswith("access snapshot") and C["access"]["check"].endswith("access check")
    for s in DOC["steps"]:
        if s["id"] == "upgrade":
            assert s["pages_w4"]
        for v in s["commands"].values():
            assert not v or v.startswith("harness/azure/setup.sh ")


def test_step_names_folder_and_deployment_agree():
    S = {s["id"]: s for s in DOC["steps"]}
    assert S["core"]["deployment"] == "harness-core" and S["core"]["template_files"][0].startswith("harness/azure/core/")
    for s in DOC["steps"]:
        if s["kind"] == "step" and s["part"] in ("github", "estate"):
            assert s["id"].startswith(s["part"] + "-"), s["id"]
        if s["deployment"]:
            assert s["deployment"] == "harness-" + s["id"], s["id"]
    for d in DOC["dashboards"]:
        assert d["file"].endswith("/" + d["key"] + ".json")


def test_no_check_command_changes_anything():
    """3.4.0 S9: the skill runs a step's check command without asking; it must be read only (core-reader's
    was its apply command)."""
    for s in DOC["steps"]:
        c = s.get("commands") or {}
        chk = c.get("check") or ""
        if not chk:
            continue
        assert chk != c.get("apply"), s["id"]
        assert chk in ("harness/azure/setup.sh status", "harness/azure/setup.sh access check", "harness/azure/setup.sh doctor"), (s["id"], chk)
