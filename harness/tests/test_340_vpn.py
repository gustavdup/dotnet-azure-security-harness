"""3.4.0 group G8: the VPN kit (estate-vpn).

Every VPN rule reads only HarnessSignin(); the function has the fixed columns; page and notify
routing; the stub returns no rows; each parser is a fuzzy union with the stub; switching the source
(decision D10) only turns rules on or off; the forwarder table defaults to Syslog (CommonSecurityLog
needs Microsoft Sentinel, group V); the planted rows of vpn_kql.py cover every rule. The KQL itself
runs read-only against a workspace with harness/validate/live/vpn_kql.py.
"""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ESTATE = ROOT / "harness" / "azure" / "estate"
STEP = ROOT / "harness" / "azure" / "steps" / "estate-vpn.sh"
KQL = ROOT / "harness" / "validate" / "live" / "vpn_kql.py"
FILES = [ESTATE / "vpn.bicep", ESTATE / "vpn-function.bicep", ESTATE / "vpn-forwarder.bicep", ESTATE / "VPN.md", STEP, KQL]

PLAN_COLUMNS = ["TimeGenerated", "User", "SrcIp", "Country", "Result", "Reason", "Device", "IsAdmin", "Service", "Source"]
SOURCE_TABLES = ("SigninLogs", "CommonSecurityLog", "Syslog", "AuditLogs", "AzureActivity", "HarnessResults_CL")
SUFFIXES = ["v0-vpn-source-silent", "v1-vpn-country-not-allowed", "v2-vpn-impossible-travel", "v3-vpn-repeated-failures",
            "v3b-vpn-success-after-failures", "v4-vpn-outside-work-hours", "v5-vpn-unmanaged-device", "v6-vpn-admin-user-signin",
            "v6b-firewall-admin-login-outside-countries"]
PAGE = {"v3b-vpn-success-after-failures", "v6b-firewall-admin-login-outside-countries"}


def _kql():
    spec = importlib.util.spec_from_file_location("vpn_kql_g8", KQL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rule_blocks():
    text = (ESTATE / "vpn.bicep").read_text()
    block = text.split("var rules = [")[1].split("\n]\n")[0]
    return {m.group(1): m.group(0) for m in re.finditer(r"suffix: '([^']+)'.*?(?=\n  \{\n    suffix:|\Z)", block, re.S)}


# ------------------------------------------------------------------------------------- rules

def test_rule_suffixes_are_the_fixed_list():
    assert list(_rule_blocks()) == SUFFIXES
    text = (STEP).read_text()
    listed = re.search(r'^VPN_SUFFIXES="(.*?)"$', text, re.M).group(1).split()  # one line: step files hold no command
    assert listed == SUFFIXES


def test_every_rule_reads_only_the_function():
    K = _kql()
    t = K.Tree(str(ROOT))
    assert sorted(t.rules) == sorted(SUFFIXES)
    for suffix, q in t.rules.items():
        assert "HarnessSignin()" in q, suffix
        code = re.sub(r'"[^"]*"', '""', q)  # a string such as Source == "SigninLogs" is not a table
        for table in SOURCE_TABLES:
            assert not re.search(rf"\b{table}\b", code), (suffix, table)


def test_page_and_notify_routing():
    """3.4.0 (G12): a rule pages when its item is a wake_up item in alert-routes.yml (V-3b text, V-6b call
    by default); the template takes the level map, it never says on its own whether it pages."""
    import sys
    sys.path.insert(0, str(ROOT / "harness" / "azure" / "lib"))
    import paging_levels as PL
    levels = PL.levels(PL.load())
    assert {k: v for k, v in levels.items() if k.startswith("V-")} == {"V-3b": "text", "V-6b": "call"}
    for suffix, block in _rule_blocks().items():
        assert not re.search(r"\bpage: (true|false)", block), suffix
        item = re.search(r"item: '([^']+)'", block).group(1)
        page = item in levels
        assert page == (suffix in PAGE), suffix
        sev = int(re.search(r"severity: (\d)", block).group(1))
        assert (sev == 0) == page, suffix
    text = (ESTATE / "vpn.bicep").read_text()
    assert "actionGroups: [ levelGroup[pageLevels[?r.item] ?? 'notify'] ]" in text
    assert "existing = {\n  name: notifyActionGroupName" in text and "existing = {\n  name: pageActionGroupName" in text
    assert "existing = {\n  name: pageTextActionGroupName" in text


def test_every_token_is_replaced_in_bicep_and_in_vpn_kql():
    K = _kql()
    tok = K.Tree(str(ROOT)).tokens()
    for suffix, block in _rule_blocks().items():
        query = re.search(r"'''\n(.*?)'''", block, re.S).group(1)
        used = set(re.findall(r"__[A-Z]+__", query))
        replaced = set(re.findall(r"'(__[A-Z]+__)'", block.split("'''")[-1]))
        assert used == replaced, (suffix, used ^ replaced)
        assert used <= set(tok), suffix


def test_switching_source_turns_rules_on_or_off_and_deletes_nothing():
    text = (ESTATE / "vpn.bicep").read_text()
    blocks = _rule_blocks()
    assert "enabled: r.enabled" in text and "if (" not in text.split("resource vpnRules")[1].split("{")[0]
    assert "enabled: source == 'entra-signin' && enableUnmanagedDevice" in blocks["v5-vpn-unmanaged-device"]
    assert "enabled: source == 'fortigate-syslog' && !empty(allowedCountries)" in blocks["v6b-firewall-admin-login-outside-countries"]
    assert "enabled: on && enableOutOfHours" in blocks["v4-vpn-outside-work-hours"]
    assert "param enableOutOfHours bool = false" in text and "param enableUnmanagedDevice bool = false" in text
    assert "var on = source != 'none'" in text
    for f in (ESTATE / "vpn.bicep", STEP):
        body = f.read_text()
        assert "az resource delete" not in body and "az group delete" not in body and "Complete" not in body


def test_v6b_keeps_a_public_address_with_no_country():
    """3.4.0 round 2 S4: an admin login from a public address the geo lookup does not know is kept and
    shown as "unknown"; a private address (an admin on the LAN) is not paged."""
    q = _rule_blocks()["v6b-firewall-admin-login-outside-countries"]
    assert "isnotempty(Country) and" not in q
    assert "not(coalesce(ipv4_is_private(SrcIp), false))" in q
    assert "isempty(Country) or Country !in~" in q and 'iff(isempty(Country), "unknown", Country)' in q


def test_v6b_treats_special_use_addresses_as_internal():
    """3.4.0 round 3 N1: an address with no country that is special-use (this network, loopback,
    link-local, CGNAT; IPv6 unspecified, loopback, link-local, unique local) is on the LAN side like
    RFC 1918 and is not paged; a public IPv6 address with no country still is (planted in vpn_kql.py)."""
    q = _rule_blocks()["v6b-firewall-admin-login-outside-countries"]
    assert 'not(coalesce(ipv4_is_in_any_range(SrcIp, "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"), false))' in q
    assert 'not(coalesce(ipv6_is_in_any_range(SrcIp, "::/128", "::1/128", "fe80::/10", "fc00::/7"), false))' in q
    assert q.index("ipv6_is_in_any_range") < q.index("isempty(Country) or")
    K = _kql()
    v6b = [p for p in K.rule_plants() if p[1] == "v6b-firewall-admin-login-outside-countries"]
    special = {p[2][0]["SrcIp"]: p[3] for p in v6b if p[0].startswith("C-V6b-special")}
    assert special == {ip: False for ip in K.SPECIAL_USE_IPS}               # one control per case, not paged
    assert [p[3] for p in v6b if p[0].startswith("P-V6b-ipv6")] == [True]
    for ip in K.SPECIAL_USE_IPS:
        assert ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10"), ip


def test_v0_hours_follow_the_source_and_stay_within_two_days():
    text = (ESTATE / "vpn.bicep").read_text()
    assert "var silentHours = source == 'fortigate-syslog' ? 2 : 48" in text
    assert "window: source == 'fortigate-syslog' ? 'PT2H' : 'P2D'" in text


# ------------------------------------------------------------------------------------- function

def _stub():
    return re.search(r"var stub = '(.*)'\n", (ESTATE / "vpn-function.bicep").read_text()).group(1)


def test_function_columns_are_the_contract():
    cols = re.findall(r"(\w+):(\w+)", _stub().split("(", 1)[1])
    names = [c for c, _ in cols]
    assert names[:10] == PLAN_COLUMNS
    assert names == [n for n, _ in _kql().COLUMNS]
    assert dict(cols)["IsAdmin"] == "bool" and dict(cols)["TimeGenerated"] == "datetime" and dict(cols)["Ingested"] == "datetime"
    text = (ESTATE / "vpn-function.bicep").read_text()
    assert re.search(r"var columns = '(.*)'\n", text).group(1).split(", ") == names


def test_stub_returns_no_rows_and_parsers_fall_back_to_it():
    text = (ESTATE / "vpn-function.bicep").read_text()
    assert _stub().endswith(")[]")
    assert "none: stub" in text
    assert text.count("'union isfuzzy=true (${") == 2 and text.count("(${stub})\\n| project ${columns}") == 2
    K = _kql()
    t = K.Tree(str(ROOT))
    assert t.parser("none") == _stub()
    for src, tbl in (("entra-signin", "Syslog"), ("fortigate-syslog", "Syslog"), ("fortigate-syslog", "CommonSecurityLog")):
        body = t.parser(src, tbl, "FortiGate SSL VPN")
        assert body.startswith("union isfuzzy=true (") and _stub() in body and "__" not in body


def test_one_fixed_saved_search_and_alias():
    text = (ESTATE / "vpn-function.bicep").read_text()
    assert "var savedSearchName = 'harness-signin-function'" in text
    assert "var functionAlias = 'HarnessSignin'" in text
    assert "@allowed([ 'none', 'entra-signin', 'fortigate-syslog' ])" in text
    assert "param source string = 'none'" in text


def test_parsers_name_their_table_and_hide_it_from_rules():
    t = _kql().Tree(str(ROOT))
    assert re.search(r"\(Syslog\n", t.parser("fortigate-syslog", "Syslog"), re.M)
    assert re.search(r"\(CommonSecurityLog\n", t.parser("fortigate-syslog", "CommonSecurityLog"), re.M)
    assert re.search(r"\(SigninLogs\n", t.parser("entra-signin"), re.M)
    assert 'AppDisplayName =~ "FortiGate SSL VPN"' in t.parser("entra-signin", app="FortiGate SSL VPN")
    assert "| where true" in t.parser("entra-signin")


def test_forwarder_table_defaults_to_syslog_everywhere():
    # 3.4.0 group V: CommonSecurityLog does not exist without Microsoft Sentinel (SolutionNotActive).
    for f in ("vpn.bicep", "vpn-function.bicep", "vpn-forwarder.bicep"):
        text = (ESTATE / f).read_text()
        assert "param forwarderTable string = 'Syslog'" in text, f
    assert "fortigate-cef) printf 'CommonSecurityLog' ;; *) printf 'Syslog'" in STEP.read_text()


def test_forwarder_rule_keeps_only_vpn_user_and_system_events():
    text = (ESTATE / "vpn-forwarder.bicep").read_text()
    for t in ("cefTransform", "syslogTransform"):
        line = re.search(rf"var {t} = '(.*)'\n", text).group(1)
        assert line.startswith("source | where")
        for sub in ("vpn", "user", "system"):
            assert f"subtype={sub}" in line or f"event:{sub}" in line, (t, sub)
        assert "traffic" not in line
    assert "kind: 'Linux'" in text and "'Microsoft-Syslog'" in text


def test_vpn_bicep_deploys_the_function_before_the_rules():
    text = (ESTATE / "vpn.bicep").read_text()
    assert "module signinFunction 'vpn-function.bicep'" in text
    assert "dependsOn: [\n    signinFunction\n  ]" in text
    assert "module forwarder 'vpn-forwarder.bicep' = if (source == 'fortigate-syslog')" in text


@pytest.mark.skipif(shutil.which("az") is None, reason="az CLI not installed")
@pytest.mark.parametrize("name", ["vpn.bicep", "vpn-function.bicep", "vpn-forwarder.bicep"])
def test_bicep_builds(name, tmp_path):
    p = subprocess.run(["az", "bicep", "build", "-f", str(ESTATE / name), "--outfile", str(tmp_path / "out.json")],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


# ------------------------------------------------------------------------------------- plants

def test_plan_plants_and_controls_are_wired():
    K = _kql()
    names = [p[0] for p in K.rule_plants()]
    for n in ("P-V1", "P-V2", "P-V3 ", "P-V3s", "P-V3b", "P-V6 ", "P-V0", "C-V1", "C-V2", "C-V3 ", "C-V0"):
        assert any(x.startswith(n) for x in names), n
    covered = {}
    for _, rule, _, fires in K.rule_plants():
        covered.setdefault(rule, set()).add(fires)
    for s in SUFFIXES:
        assert covered.get(s) == {True, False}, s


def test_v4_plants_do_not_depend_on_the_hour():
    K = _kql()
    p = K.Tree(str(ROOT), settings=K.V4_SETTINGS["P-V4"]).rules["v4-vpn-outside-work-hours"]
    c = K.Tree(str(ROOT), settings=K.V4_SETTINGS["C-V4"]).rules["v4-vpn-outside-work-hours"]
    assert "Hour < 12 or Hour >= 12 or (false and" in p
    assert "Hour < 0 or Hour >= 24 or (false and" in c


def test_country_codes_are_refused(tmp_path):
    p, _ = _run(tmp_path, {"VPN_ALLOWED_COUNTRIES": "ZA,GB"}, "step_estate_vpn_plan")
    assert p.returncode == 1 and "has a two-letter code" in p.stdout
    p, _ = _run(tmp_path, {"VPN_ALLOWED_COUNTRIES": "United States, Canada"}, "step_estate_vpn_plan")
    assert p.returncode == 0, p.stdout


def test_plant_addresses_are_documentation_ranges_only():
    nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    text = KQL.read_text()
    # Two well-known public service addresses (not a person's): the raw-line V-6b plants need a real
    # country from geo_info_from_ip_address, which documentation ranges do not have.
    K = _kql()
    public = {K.ABROAD_PUBLIC_IP, K.ALLOWED_PUBLIC_IP}
    assert public == {"193.0.6.139", "8.8.8.8"}
    # Round 3 N1: the special-use controls (no one's address: not routable on the internet).
    special = {ip for ip in K.SPECIAL_USE_IPS if not ipaddress.ip_address(ip).is_global}
    assert special == set(K.SPECIAL_USE_IPS)
    for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
        assert ip in public or ip in special or any(ipaddress.ip_address(ip) in n for n in nets), ip
    for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", (ESTATE / "VPN.md").read_text()):
        assert any(ipaddress.ip_address(ip) in n for n in nets), ip


def test_shim_is_a_function_so_the_rules_call_it():
    K = _kql()
    s = K.Tree.shim([K.sign("a@example.com", "198.51.100.1", "United States", 1)])
    # 4.0.0-beta.5: its own name, not HarnessSignin (a let may not reuse a saved function's name).
    assert s.startswith(f"let {K.PLANT_FN} = () {{ datatable(TimeGenerated:datetime, User:string")
    assert s.rstrip().endswith("};")


def test_parser_plants_cover_every_source():
    K = _kql()
    got = {(p[1], p[2]) for p in K.parser_plants()}
    assert {("entra-signin", "Syslog"), ("fortigate-syslog", "CommonSecurityLog"), ("fortigate-syslog", "Syslog"), ("none", "Syslog")} <= {
        (s, t if s == "fortigate-syslog" else "Syslog") for s, t in got}


def test_print_mode_runs_without_azure():
    p = subprocess.run(["python3", str(KQL), "--tree", str(ROOT), "--print"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert p.stdout.count("== v") == len(SUFFIXES)


# ------------------------------------------------------------------------------------- the step

STUB_LIB = r'''
set -euo pipefail
say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
get() { eval "printf '%s' \"\${CFG_$1:-}\""; }
put() { eval "CFG_$1=\$2"; }
save_config() { :; }
S() { printf -- '--subscription 00000000-0000-0000-0000-000000000000'; }
csv_json() { python3 -I -c 'import json,sys; print(json.dumps([x.strip() for x in sys.argv[1].split(",") if x.strip()]))' "$1"; }
RG=rg-harness; WS=log-harness-test; STEM=harness-test
CFG_AG_NOTIFY_NAME=ag-harness-test-notify; CFG_AG_PAGE_NAME=ag-harness-test-page
'''

FAKE_AZ = r'''#!/bin/sh
printf '%s\n' "$*" >> "$AZ_LOG"
case "$*" in
  *"deployment group show"*"outputs.logSource"*) [ -n "${AZ_DEPLOYED_SOURCE:-}" ] && printf '%s\n' "$AZ_DEPLOYED_SOURCE" || exit 3 ;;
  *"deployment group show"*"forwarderDcrId"*) echo /subscriptions/x/resourceGroups/rg/providers/Microsoft.Insights/dataCollectionRules/dcr ;;
  *"workspace table show"*) [ -n "${AZ_HAS_CSL:-}" ] && echo CommonSecurityLog || exit 3 ;;
  *"deployment group create"*) echo Succeeded ;;
esac
exit 0
'''


def _run(tmp_path, cfg, call, env_extra=None):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    az = bindir / "az"
    az.write_text(FAKE_AZ)
    az.chmod(0o755)
    log = tmp_path / "az.log"
    log.write_text("")
    sets = "\n".join(f"CFG_{k}='{v}'" for k, v in cfg.items())
    script = f"{STUB_LIB}\nROOT='{ROOT}'\n{sets}\nsource '{STEP}'\n{call}\n"
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", AZ_LOG=str(log), **(env_extra or {}))
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)
    return p, log.read_text()


def test_step_has_plan_apply_check():
    text = STEP.read_text()
    for f in ("step_estate_vpn_plan", "step_estate_vpn_apply", "step_estate_vpn_check"):
        assert re.search(rf"^{f}\(\) \{{", text, re.M), f
    assert "VPN_DEPLOYMENT=harness-estate-vpn" in text
    assert subprocess.run(["bash", "-n", str(STEP)]).returncode == 0


def test_plan_source_none_deploys_rules_off_and_warns_about_the_page(tmp_path):
    p, log = _run(tmp_path, {}, "step_estate_vpn_plan")
    assert p.returncode == 0, p.stdout + p.stderr
    assert "source          none" in p.stdout and ", 0 on: none" in p.stdout
    assert "W-4 pages the on-call person" in p.stdout
    assert "create" not in log and "delete" not in log


def test_plan_refuses_entra_without_signin_logs(tmp_path):
    p, _ = _run(tmp_path, {"VPN_LOG_SOURCE": "entra-signin"}, "step_estate_vpn_plan")
    assert p.returncode == 1 and "REFUSED: entra-signin needs SigninLogs" in p.stdout
    p, _ = _run(tmp_path, {"VPN_LOG_SOURCE": "entra-signin", "ENTRA_SIGNIN_LOGS": "yes"}, "step_estate_vpn_plan")
    assert p.returncode == 0, p.stdout


def test_plan_refuses_bad_values(tmp_path):
    for k, v in (("VPN_LOG_SOURCE", "both"), ("VPN_WORK_HOURS", "7am"),
                 ("VPN_UTC_OFFSET", "+30"), ("VPN_OPTIONAL_RULES", "everything"), ("VPN_ALLOWED_COUNTRIES", 'x"y'),
                 ("VPN_FORWARDER_MACHINE", "my-vm")):
        p, _ = _run(tmp_path, {k: v}, "step_estate_vpn_plan")
        assert p.returncode == 1 and (f"REFUSED: {k}" in p.stdout or f"has '" in p.stdout), (k, p.stdout)


def test_plan_refuses_common_security_log_without_sentinel(tmp_path):
    cfg = {"VPN_LOG_SOURCE": "fortigate-cef"}
    p, _ = _run(tmp_path, cfg, "step_estate_vpn_plan")
    assert p.returncode == 1 and "has no CommonSecurityLog table" in p.stdout
    p, _ = _run(tmp_path, cfg, "step_estate_vpn_plan", {"AZ_HAS_CSL": "1"})
    assert p.returncode == 0, p.stdout


def test_plan_shows_the_switch_and_which_rules_turn_on(tmp_path):
    cfg = {"VPN_LOG_SOURCE": "fortigate-syslog", "VPN_ALLOWED_COUNTRIES": "United States", "VPN_ADMIN_USERS": "admin"}
    p, _ = _run(tmp_path, cfg, "step_estate_vpn_plan", {"AZ_DEPLOYED_SOURCE": "entra-signin"})
    assert "SWITCH          entra-signin -> fortigate-syslog" in p.stdout
    on = re.search(r"(\d) on: (.*)", p.stdout)
    assert on.group(2).split() == ["v0-vpn-source-silent", "v1-vpn-country-not-allowed", "v2-vpn-impossible-travel",
                                   "v3-vpn-repeated-failures", "v3b-vpn-success-after-failures", "v6-vpn-admin-user-signin",
                                   "v6b-firewall-admin-login-outside-countries"]
    assert "data collection rule dcr-harness-test-vpn-forwarder" in p.stdout


@pytest.mark.parametrize("src,opts,want", [
    ("none", "out-of-hours,unmanaged-device", []),
    ("entra-signin", "", ["v0", "v2", "v3", "v3b"]),
    ("entra-signin", "unmanaged-device,out-of-hours", ["v0", "v2", "v3", "v3b", "v4", "v5"]),
    ("fortigate-syslog", "unmanaged-device", ["v0", "v2", "v3", "v3b"]),
    ("fortigate-cef", "", ["v0", "v2", "v3", "v3b"]),
])
def test_rules_on_follow_source_and_options(tmp_path, src, opts, want):
    p, _ = _run(tmp_path, {"VPN_OPTIONAL_RULES": opts}, f"vpn_rules_on {src}")
    assert [s.split("-")[0] for s in p.stdout.split()] == want


def test_apply_deploys_one_deployment_with_the_source(tmp_path):
    cfg = {"VPN_LOG_SOURCE": "entra-signin", "ENTRA_SIGNIN_LOGS": "yes", "VPN_ALLOWED_COUNTRIES": "United States,Canada",
           "VPN_WORK_HOURS": "08-17", "VPN_UTC_OFFSET": "+02:30", "VPN_OPTIONAL_RULES": "out-of-hours"}
    p, log = _run(tmp_path, cfg, "step_estate_vpn_apply")
    assert p.returncode == 0, p.stderr
    creates = [line for line in log.splitlines() if "deployment group create" in line]
    assert len(creates) == 1
    c = creates[0]
    assert "-n harness-estate-vpn" in c and "estate/vpn.bicep" in c and "source=entra-signin" in c
    assert 'allowedCountries=["United States", "Canada"]' in c
    assert "workStartHour=8 workEndHour=17 utcOffsetMinutes=150" in c and "enableOutOfHours=true" in c and "enableUnmanagedDevice=false" in c
    assert "forwarderTable=Syslog" in c and "harness-part" in c and '"managed-by": "team"' in c
    assert "delete" not in log


def test_fortigate_cef_maps_to_the_forwarder_with_the_cef_table(tmp_path):
    p, log = _run(tmp_path, {"VPN_LOG_SOURCE": "fortigate-cef"}, "step_estate_vpn_apply", {"AZ_HAS_CSL": "1"})
    assert p.returncode == 0, p.stderr
    assert "source=fortigate-syslog forwarderTable=CommonSecurityLog" in log
    text = (ESTATE / "vpn.bicep").read_text()
    assert "output logSource string = source == 'fortigate-syslog' && forwarderTable == 'CommonSecurityLog' ? 'fortigate-cef' : source" in text


@pytest.mark.parametrize("value,minutes", [("", 0), ("+02:00", 120), ("-05:00", -300), ("+05:30", 330), ("-3", -180)])
def test_utc_offset_becomes_minutes(tmp_path, value, minutes):
    p, _ = _run(tmp_path, {"VPN_UTC_OFFSET": value}, "vpn_offset_minutes")
    assert p.stdout.strip() == str(minutes)


def test_plan_uses_the_registry_refuse_when_there_is_one(tmp_path):
    p, _ = _run(tmp_path, {"VPN_LOG_SOURCE": "entra-signin"}, 'refuse() { REFUSED="$REFUSED|$*"; }; REFUSED=""; step_estate_vpn_plan; echo "rc=$? R=$REFUSED"')
    assert "rc=0 R=|entra-signin needs SigninLogs" in p.stdout


def test_apply_associates_the_forwarder_once_and_removes_it_on_switch(tmp_path):
    vm = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-harness/providers/Microsoft.Compute/virtualMachines/fwd-1"
    p, log = _run(tmp_path, {"VPN_LOG_SOURCE": "fortigate-syslog", "VPN_FORWARDER_MACHINE": vm}, "step_estate_vpn_apply")
    assert p.returncode == 0, p.stderr
    assert f"association create --subscription 00000000-0000-0000-0000-000000000000 --name harness-vpn-forwarder" in log.replace("  ", " ") \
        or ("association create" in log and f"--resource {vm}" in log)
    p, log = _run(tmp_path, {"VPN_LOG_SOURCE": "fortigate-syslog", "VPN_FORWARDER_MACHINE": vm, "VPN_FORWARDER_ASSOCIATED": vm},
                  "step_estate_vpn_apply")
    assert "association" not in log
    p, log = _run(tmp_path, {"VPN_LOG_SOURCE": "none", "VPN_FORWARDER_ASSOCIATED": vm}, "step_estate_vpn_plan; step_estate_vpn_apply")
    assert p.returncode == 0, p.stderr
    assert "REMOVE          association harness-vpn-forwarder on fwd-1" in p.stdout
    assert "az monitor data-collection rule delete -g rg-harness -n dcr-harness-test-vpn-forwarder" in p.stdout
    assert "association delete" in log and f"--resource {vm}" in log
    assert "data-collection rule delete" not in log  # the rule itself is deleted by hand only


# ------------------------------------------------------------------------------------- docs

def test_vpn_md_explains_how_to_find_out_and_how_to_switch():
    text = (ESTATE / "VPN.md").read_text()
    for h in ("## How do VPN users sign in?", "## Do we have Entra ID P1?", "## Cost", "## Switch the source later",
              "## The forwarder (fortigate-syslog, fortigate-cef)", "## Which table (forwarder)", "## This step pages the on-call person",
              "## Acceptance checklist", "## The function", "## The rules"):
        assert h in text, h
    assert "Dashboard > Status" in text and "subscribedSkus" in text and "AAD_PREMIUM" in text
    for s in SUFFIXES:
        assert f"`{s}`" in text, s


def test_no_dashes_in_g8_files():
    for f in FILES:
        text = f.read_text()
        assert "\u2014" not in text and "\u2013" not in text, f


def test_vpn_keys_survive_save_and_load_with_the_real_config_code(tmp_path):
    """The forwarder association must be remembered, or a later switch cannot remove it. Needs the
    keys in setup-questions.json (G0's file): pending until then (azure_split_pending/G8.txt)."""
    vm = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-harness/providers/Microsoft.Compute/virtualMachines/fwd-1"
    azure = ROOT / "harness" / "azure"
    script = f'''
set -euo pipefail
YES=1; DRY=0; CONFIG_GIVEN=1
eval "$(python3 '{azure}/lib/questions.py' --bash)"
source '{azure}/lib/common.sh'
CONFIG='{tmp_path}/setup.env'
put VPN_LOG_SOURCE fortigate-syslog; put VPN_FORWARDER_MACHINE '{vm}'; put VPN_FORWARDER_ASSOCIATED '{vm}'
put VPN_OPTIONAL_RULES out-of-hours; put VPN_ALLOWED_COUNTRIES 'United States'
save_config
unset CFG_VPN_LOG_SOURCE CFG_VPN_FORWARDER_MACHINE CFG_VPN_FORWARDER_ASSOCIATED CFG_VPN_OPTIONAL_RULES CFG_VPN_ALLOWED_COUNTRIES
load_config "$CONFIG"
for k in VPN_LOG_SOURCE VPN_FORWARDER_MACHINE VPN_FORWARDER_ASSOCIATED VPN_OPTIONAL_RULES VPN_ALLOWED_COUNTRIES; do
  printf '%s=%s\\n' "$k" "$(get "$k")"
done
'''
    p = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert f"VPN_FORWARDER_ASSOCIATED={vm}" in p.stdout and f"VPN_FORWARDER_MACHINE={vm}" in p.stdout
    assert "VPN_OPTIONAL_RULES=out-of-hours" in p.stdout and "VPN_ALLOWED_COUNTRIES=United States" in p.stdout


def _syslog_ip(line):
    """The syslog front's Ip column, evaluated in Python: the coalesce of its extract() patterns in
    order (KQL and Python agree on these plain patterns)."""
    front = re.search(r"var syslogFront = '''\n(.*?)'''", (ESTATE / "vpn-function.bicep").read_text(), re.S).group(1)
    expr = re.search(r"Ip = coalesce\((.*?)\),\n    Status", front, re.S).group(1)
    pats = re.findall(r"extract\(@'(.*?)', 1, M\)", expr)
    assert len(pats) == 3, pats
    for p in pats:
        m = re.search(p, line)
        if m:
            return m.group(1)
    return ""


def test_fortigate_syslog_address_comes_from_remip_srcip_or_ui():
    """3.4.0 B2: administrator logins carry srcip= and ui="https(addr)", never remip=; VPN events carry
    remip=. Every planted syslog line yields the address its expected row names, and the admin lines
    hold no remip (the old sample had a made-up one that hid the bug)."""
    K = _kql()
    plants = {p[0].split()[0]: p for p in K.parser_plants()}
    _, _, _, _, shim, want = plants["PARSE-F2"]
    lines = re.findall(r'"((?:[^"\\]|\\.)*logid=(?:[^"\\]|\\.)*)"', shim)
    lines = [ln.encode().decode("unicode_escape") for ln in lines]
    assert lines, shim[:200]
    by_user = {w[0]: w[3] for w in want}
    seen = set()
    for ln in lines:
        m = re.search(r'\buser="([^"]*)"', ln)
        user = (m.group(1).lower() if m else "")
        if user and user in by_user:
            assert _syslog_ip(ln) == by_user[user], (user, ln)
            seen.add(user)
        if 'subtype="system" ' in ln and "login" in ln:
            assert "remip=" not in ln, ln
    assert {"alice", "bob", "fwadmin", "fwadmin2"} <= seen
    assert _syslog_ip('logid="0100032001" ui="https(198.51.100.1)" action="login"') == "198.51.100.1"
    assert _syslog_ip('logid="0102043008" subtype="user" srcip=198.51.100.2 action="auth-logon"') == "198.51.100.2"
    line = K.admin_login_line("198.51.100.3")
    assert "remip" not in line and _syslog_ip(line) == "198.51.100.3"


def test_v6b_has_a_raw_line_plant_through_the_parser():
    K = _kql()
    names = {(n.split()[0], rule, fires) for n, _, _, rule, fires in K.chain_plants()}
    assert ("P-V6b-RAW", "v6b-firewall-admin-login-outside-countries", True) in names
    assert ("C-V6b-RAW", "v6b-firewall-admin-login-outside-countries", False) in names
