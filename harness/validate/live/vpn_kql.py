#!/usr/bin/env python3
"""Planted sign-ins through the VPN rules (harness/azure/estate/vpn.bicep) and the HarnessSignin()
parsers (harness/azure/estate/vpn-function.bicep), run read-only on a Log Analytics workspace, in the
style of rules_kql.py. Nothing is written and the workspace's own rows are not read:

- rule plants: the planted rows go in `let PlantedSignin = () { datatable(...) }`, and each rule
  query runs as deployed (settings below) with one change: its `HarnessSignin()` calls read
  `PlantedSignin()`. A `let` cannot reuse the name of a saved workspace function (Azure: SEM0001
  "Callable with the name 'HarnessSignin' already exists in current scope"), and an estate with the
  VPN kit has that function, so the plants use a name of their own;
- parser plants: `let SigninLogs`, `let CommonSecurityLog`, `let Syslog` shadow the source tables
  with made-up rows (documentation address ranges only), and the parser must return the expected
  User, Result and Service.

ingestion_time() becomes TimeGenerated (a datatable has no ingestion time); a planted row's Ingested
is its TimeGenerated, or FRESH_AGE_MIN minutes ago when that is older: the row rules count a row once
its ingestion slot ended lagMinutes ago (4.0.0-beta.5), so a row ingested just now is not read until a
later run. Plants with real=True keep Ingested equal to TimeGenerated (V-2 and V-3 read every row
ingested lagMinutes ago or earlier, also while rows keep coming).

  vpn_kql.py --tree <harness checkout> --workspace-id <customerId> --subscription <id>
  vpn_kql.py --tree <harness checkout> --print        (the substituted queries, no Azure)

Prints `name<TAB>status<TAB>why`: BLOCKED (the rule fires), BYPASSED (it stays silent), OK or WRONG
for controls and parser plants, ERROR when the query did not run. Exit 1 unless every plant is
BLOCKED and every control and parser plant OK.

Runs when the VPN kit is installed (azure.sh A7). Real FortiGate lines and real SigninLogs are an
acceptance step for the team: harness/azure/estate/VPN.md, "Acceptance checklist".
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

NOW = datetime.now(timezone.utc)

# The function's columns, in order (vpn-function.bicep `stub`).
COLUMNS = [("TimeGenerated", "datetime"), ("User", "string"), ("SrcIp", "string"), ("Country", "string"),
           ("Result", "string"), ("Reason", "string"), ("Device", "string"), ("IsAdmin", "bool"),
           ("Service", "string"), ("Source", "string"), ("DeviceTrust", "string"), ("Ingested", "datetime")]

# Settings the plants run with (the rule parameters a team would set). Countries are names as
# geo_info_from_ip_address writes them. Addresses are from the documentation ranges only
# (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
SETTINGS = {
    "allowedCountries": ["United States"],
    "adminUsers": ["admin@example.com"],
    "evaluationFrequencyMinutes": 15,
    "failureThreshold": 10,
    "failureWindowMinutes": 15,
    "sprayUserThreshold": 8,
    "sprayWindowMinutes": 30,
    "travelHours": 4,
    "workStartHour": 7,
    "workEndHour": 19,
    "utcOffsetMinutes": 0,
    "weekdaysOnly": True,
    "source": "fortigate-syslog",
}

DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")

# The planted stand-in for HarnessSignin(). Not the function's own name: a `let` may not reuse the
# name of a saved workspace function, and the VPN kit saves HarnessSignin (vpn-function.bicep).
PLANT_FN = "PlantedSignin"
CALL_RE = re.compile(r"\bHarnessSignin\(\)")


def ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lit(v, t):
    if v is None:
        return f"{t}(null)" if t != "string" else '""'
    if t == "datetime":
        return f"datetime({v})"
    if t == "bool":
        return "true" if v else "false"
    if t == "dynamic":
        return f"dynamic({json.dumps(v)})"
    return json.dumps(str(v))


def datatable(cols, rows):
    head = ", ".join(f"{n}:{t}" for n, t in cols)
    body = ", ".join(", ".join(_lit(r.get(n), t) for n, t in cols) for r in rows)
    return f"datatable({head})[{body}]"


class Tree:
    def __init__(self, root, ws=None, sub=None, settings=None):
        self.rules_src = open(f"{root}/harness/azure/estate/vpn.bicep").read()
        self.fn_src = open(f"{root}/harness/azure/estate/vpn-function.bicep").read()
        self.ws, self.sub = ws, sub
        self.settings = dict(SETTINGS, **(settings or {}))
        self.rules = self._rules()

    # ---- rule queries, substituted as vpn.bicep does -----------------------------------------
    def tokens(self):
        s = self.settings
        lag = int(re.search(r"^var lagMinutes = (\d+)$", self.rules_src, re.M).group(1))
        hold = int(re.search(r"^var holdMinutes = (\d+)$", self.rules_src, re.M).group(1))
        f = s["evaluationFrequencyMinutes"]
        return {
            "__FRESH__": (f"Ingested > ago({hold}m) and bin(Ingested, {f}m) + {f}m <= ago({lag}m) "
                          f"| extend Slot = tostring(bin(Ingested, {f}m))"),
            "__CUTOFF__": f"Ingested <= ago({lag}m)",
            "__FAILWIN__": str(hold + 60),
            "__PEOPLE__": '("vpn", "entra")',
            "__ALLOWED__": json.dumps(s["allowedCountries"]),
            "__ADMINS__": json.dumps([u.lower() for u in s["adminUsers"]]),
            "__FAILS__": str(s["failureThreshold"]),
            "__FAILMIN__": str(s["failureWindowMinutes"] + lag),
            "__SPRAY__": str(s["sprayUserThreshold"]),
            "__SPRAYMIN__": str(s["sprayWindowMinutes"] + lag),
            "__TRAVELH__": str(s["travelHours"]),
            "__START__": str(s["workStartHour"]),
            "__END__": str(s["workEndHour"]),
            "__OFFSET__": str(s["utcOffsetMinutes"]),
            "__WEEKDAYS__": "true" if s["weekdaysOnly"] else "false",
            "__SILENTH__": "2" if s["source"] == "fortigate-syslog" else "48",
        }

    def raw_rules(self):
        """suffix -> the query text in vpn.bicep before substitution."""
        block = self.rules_src.split("var rules = [")[1].split("\n]\n")[0]
        return {m.group(1): m.group(2) for m in re.finditer(r"suffix: '([^']+)'.*?query: [^\n]*?'''\n(.*?)'''", block, re.S)}

    def _rules(self):
        out = {}
        tok = self.tokens()
        for suffix, q in self.raw_rules().items():
            for k, v in tok.items():
                q = q.replace(k, v)
            assert "__" not in q and "${" not in q, (suffix, q)
            out[suffix] = q
        return out

    # ---- parser bodies, built as vpn-function.bicep does -------------------------------------
    def _var(self, name):
        m = re.search(rf"var {name} = [^\n]*?'''\n(.*?)'''", self.fn_src, re.S)
        assert m, name
        return m.group(1)

    def stub(self):
        return re.search(r"var stub = '(.*)'\n", self.fn_src).group(1)

    def parser(self, source, forwarder_table="Syslog", app=""):
        cols = re.search(r"var columns = '(.*)'\n", self.fn_src).group(1)
        if source == "none":
            return self.stub()
        if source == "entra-signin":
            leg = self._var("entraLeg").replace("__APPFILTER__", f'AppDisplayName =~ "{app}"' if app else "true")
            leg = leg.replace("__SERVICE__", "vpn" if app else "entra")
        else:
            front = self._var("syslogFront" if forwarder_table == "Syslog" else "cefFront")
            leg = (front + self._var("fortiTail")).replace("__TABLE__", forwarder_table)
        return f"union isfuzzy=true ({leg}), ({self.stub()})\n| project {cols}"

    # ---- running -------------------------------------------------------------------------------
    @staticmethod
    def shim(rows):
        return f"let {PLANT_FN} = () {{ {datatable(COLUMNS, rows)} }};\n"

    @staticmethod
    def planted(q):
        """The rule query with its HarnessSignin() calls reading PLANT_FN() instead: the one change
        to the deployed text. Fails if the query has no such call, or names HarnessSignin otherwise."""
        out, n = CALL_RE.subn(f"{PLANT_FN}()", q)
        assert n, "the rule query does not call HarnessSignin()"
        assert "HarnessSignin" not in out, "the rule query names HarnessSignin other than as HarnessSignin()"
        return out

    def query(self, q):
        q = q.replace("ingestion_time()", "TimeGenerated")
        p = subprocess.run(["az", "monitor", "log-analytics", "query", "--subscription", self.sub, "-w", self.ws,
                            "--analytics-query", q, "-o", "json"], capture_output=True, text=True)
        if p.returncode != 0:
            return "ERR " + re.sub(r"\s+", " ", p.stderr)[-400:]
        return json.loads(p.stdout or "[]")

    def plant_query(self, rule, rows):
        return self.shim(rows) + self.planted(self.rules[rule])

    def chain_query(self, rule, tbl, rows):
        """Raw Syslog rows through the real parser (as PLANT_FN) into the real rule."""
        return (f"let Syslog = {datatable(SYSLOG_COLS, rows)};\n"
                f"let {PLANT_FN} = () {{ {self.parser('fortigate-syslog', tbl)} }};\n" + self.planted(self.rules[rule]))

    def run(self, rule, rows):
        return self.query(self.plant_query(rule, rows))


# How old a planted row's ingestion time is at least, in minutes: its slot ended lagMinutes ago
# (30 >= 15 + 5) and it is inside the hold (30 < 120).
FRESH_AGE_MIN = 30


def sign(user, ip, country, minutes, result="success", service="vpn", source="CommonSecurityLog", trust="unknown",
         real=False):
    t = ago(minutes=minutes)
    return dict(TimeGenerated=t, Ingested=t if real else ago(minutes=max(minutes, FRESH_AGE_MIN)), User=user, SrcIp=ip, Country=country, Result=result, Reason="",
                Device="", IsAdmin=service == "firewall-admin", Service=service, Source=source, DeviceTrust=trust)


# Per plant settings for V-4 (the Tree for that plant is built with them).
V4_SETTINGS = {
    "P-V4": {"workStartHour": 12, "workEndHour": 12, "weekdaysOnly": False},
    "C-V4": {"workStartHour": 0, "workEndHour": 24, "weekdaysOnly": False},
}


def rule_plants():
    """(name, rule suffix, rows, fires) for every V rule: a plant that fires and a control that does not."""
    us, other = "United States", "Elsewhere"
    fail = lambda u, ip, m, real=False: sign(u, ip, us, m, result="failure", real=real)  # noqa: E731
    beat = lambda m: sign("", "", "", m, result="info", service="heartbeat")  # noqa: E731
    return [
        ("P-V1 success from a country outside the allowed list", "v1-vpn-country-not-allowed",
         [sign("a@example.com", "203.0.113.10", other, 3)], True),
        ("C-V1 control: success from an allowed country", "v1-vpn-country-not-allowed",
         [sign("a@example.com", "198.51.100.10", us, 3)], False),
        ("P-V2 one user, two countries within 1 hour", "v2-vpn-impossible-travel",
         [sign("b@example.com", "198.51.100.11", us, 60), sign("b@example.com", "203.0.113.11", other, 3)], True),
        ("C-V2 control: one country, two addresses", "v2-vpn-impossible-travel",
         [sign("b@example.com", "198.51.100.11", us, 60), sign("b@example.com", "198.51.100.12", us, 3)], False),
        ("P-V3 12 failures for one user in 10 minutes", "v3-vpn-repeated-failures",
         [fail("c@example.com", "203.0.113.20", m) for m in range(1, 13)], True),
        # Review of #328 (M1): rows still coming in. A failure every minute, the newest 1 minute old with
        # its real ingestion time: the rows ingested 5 minutes ago or earlier are 15 in the window.
        ("P-V3-ongoing failures every minute for 30 minutes, still going on", "v3-vpn-repeated-failures",
         [fail("c2@example.com", "203.0.113.21", m, real=True) for m in range(1, 31)], True),
        ("P-V3-burst 12 failures, the newest 6 minutes old (real ingestion times)", "v3-vpn-repeated-failures",
         [fail("c3@example.com", "203.0.113.22", m, real=True) for m in range(6, 18)], True),
        ("P-V2-ongoing one user, two countries, signing in every 3 minutes (real ingestion times)", "v2-vpn-impossible-travel",
         [sign("b2@example.com", "198.51.100.13", us, m, real=True) for m in range(1, 60, 3)]
         + [sign("b2@example.com", "203.0.113.13", other, m, real=True) for m in range(2, 60, 3)], True),
        ("C-V3 control: 3 failures", "v3-vpn-repeated-failures",
         [fail("c@example.com", "203.0.113.20", m) for m in (1, 2, 3)], False),
        ("P-V3s password spray: 8 users failing from one address", "v3-vpn-repeated-failures",
         [fail(f"u{i}@example.com", "203.0.113.30", i + 1) for i in range(8)], True),
        ("C-V3s control: 4 users failing from one address", "v3-vpn-repeated-failures",
         [fail(f"u{i}@example.com", "203.0.113.30", i + 1) for i in range(4)], False),
        ("P-V3b burst of 10 failures, then a success for the same user", "v3b-vpn-success-after-failures",
         [fail("d@example.com", "203.0.113.40", m) for m in range(5, 15)] + [sign("d@example.com", "203.0.113.40", us, 2)], True),
        ("C-V3b control: 3 failures, then a success", "v3b-vpn-success-after-failures",
         [fail("d@example.com", "203.0.113.40", m) for m in (5, 6, 7)] + [sign("d@example.com", "203.0.113.40", us, 2)], False),
        ("P-V6 VPN sign-in by an admin user", "v6-vpn-admin-user-signin",
         [sign("Admin@example.com", "198.51.100.60", us, 3)], True),
        ("C-V6 control: sign-in by another user", "v6-vpn-admin-user-signin",
         [sign("e@example.com", "198.51.100.60", us, 3)], False),
        ("P-V6b FortiGate admin login from outside the allowed countries", "v6b-firewall-admin-login-outside-countries",
         [sign("fwadmin", "203.0.113.61", other, 3, service="firewall-admin")], True),
        ("C-V6b control: FortiGate admin login from an allowed country", "v6b-firewall-admin-login-outside-countries",
         [sign("fwadmin", "198.51.100.61", us, 3, service="firewall-admin")], False),
        ("P-V6b-nocountry FortiGate admin login from a public address with no known country (round 2 S4)",
         "v6b-firewall-admin-login-outside-countries", [sign("fwadmin", "203.0.113.62", "", 3, service="firewall-admin")], True),
        # Round 3 N1: special-use addresses have no country and are on the LAN side, like RFC 1918: not paged.
        *[(f"C-V6b-special control: FortiGate admin login from special-use address {ip} (no country)",
           "v6b-firewall-admin-login-outside-countries", [sign("fwadmin", ip, "", 3, service="firewall-admin")], False)
          for ip in SPECIAL_USE_IPS],
        ("P-V6b-ipv6 FortiGate admin login from a public IPv6 address with no known country (round 3 N1)",
         "v6b-firewall-admin-login-outside-countries", [sign("fwadmin", "2001:db8::62", "", 3, service="firewall-admin")], True),
        ("P-V5 Entra sign-in from an unmanaged device", "v5-vpn-unmanaged-device",
         [sign("f@example.com", "198.51.100.70", us, 3, source="SigninLogs", trust="unmanaged")], True),
        ("C-V5 control: compliant device", "v5-vpn-unmanaged-device",
         [sign("f@example.com", "198.51.100.70", us, 3, source="SigninLogs", trust="compliant")], False),
        # V-4 is off by default and its result depends on the hour: the plants set the hours instead
        # (12-12 makes every hour outside work, 0-24 every hour inside; see V4_SETTINGS).
        ("P-V4 success outside working hours (work hours 12-12)", "v4-vpn-outside-work-hours",
         [sign("g@example.com", "198.51.100.75", us, 3)], True),
        ("C-V4 control: work hours 0-24 every day", "v4-vpn-outside-work-hours",
         [sign("g@example.com", "198.51.100.75", us, 3)], False),
        ("P-V0 forwarder: last row 3 hours ago", "v0-vpn-source-silent", [beat(180)], True),
        ("C-V0 control: heartbeat 30 minutes ago", "v0-vpn-source-silent", [beat(30)], False),
    ]


def parser_plants():
    """(name, source, forwarder table, app, shim, expected rows as (User, Result, Service[, SrcIp])) for each
    parser. A 4-tuple also checks the address the parser took (the FortiGate legs)."""
    t = ago(minutes=5)
    sig_cols = [("TimeGenerated", "datetime"), ("UserPrincipalName", "string"), ("IPAddress", "string"),
                ("ResultType", "string"), ("ResultDescription", "string"), ("AppDisplayName", "string"),
                ("DeviceDetail", "dynamic")]
    sig_rows = [
        dict(TimeGenerated=t, UserPrincipalName="A@example.com", IPAddress="198.51.100.80", ResultType="0", ResultDescription="",
             AppDisplayName="FortiGate SSL VPN", DeviceDetail={"displayName": "laptop-1", "isCompliant": True, "isManaged": True}),
        dict(TimeGenerated=t, UserPrincipalName="b@example.com", IPAddress="203.0.113.80", ResultType="50126",
             ResultDescription="Invalid username or password", AppDisplayName="FortiGate SSL VPN", DeviceDetail={}),
        dict(TimeGenerated=t, UserPrincipalName="c@example.com", IPAddress="203.0.113.81", ResultType="50074",
             ResultDescription="Strong authentication is required", AppDisplayName="FortiGate SSL VPN", DeviceDetail={}),
        dict(TimeGenerated=t, UserPrincipalName="d@example.com", IPAddress="198.51.100.82", ResultType="0", ResultDescription="",
             AppDisplayName="Another app", DeviceDetail={}),
    ]
    cef_cols = [("TimeGenerated", "datetime"), ("DeviceVendor", "string"), ("DeviceProduct", "string"),
                ("DeviceEventClassID", "string"), ("Activity", "string"), ("DeviceAction", "string"),
                ("DestinationUserName", "string"), ("SourceUserName", "string"), ("SourceIP", "string"),
                ("EventOutcome", "string"), ("Reason", "string"), ("Message", "string"), ("AdditionalExtensions", "string")]

    def cef(logid, activity, action, user, ip, ext=""):
        return dict(TimeGenerated=t, DeviceVendor="Fortinet", DeviceProduct="Fortigate", DeviceEventClassID=logid,
                    Activity=activity, DeviceAction=action, DestinationUserName=user, SourceIP=ip,
                    AdditionalExtensions=f"FTNTFGTlogid=01010{logid};FTNTFGTremip={ip}{ext}")
    cef_rows = [
        cef("39424", "event:vpn tunnel-up", "tunnel-up", "alice", "198.51.100.90", ";FTNTFGTsubtype=vpn"),
        cef("39426", "event:vpn ssl-login-fail", "ssl-login-fail", "bob", "203.0.113.90", ";FTNTFGTsubtype=vpn;FTNTFGTreason=sslvpn_login_permission_denied"),
        cef("32001", "event:system login", "login", "fwadmin", "203.0.113.91", ";FTNTFGTsubtype=system;FTNTFGTstatus=success"),
        cef("40704", "event:system perf-stats", "perf-stats", "", "", ";FTNTFGTsubtype=system"),
        dict(TimeGenerated=t, DeviceVendor="Fortinet", DeviceProduct="Fortigate", DeviceEventClassID="13",
             Activity="traffic:forward accept", DeviceAction="accept", SourceIP="192.0.2.5", AdditionalExtensions="FTNTFGTsubtype=forward"),
    ]
    sl_cols = [("TimeGenerated", "datetime"), ("SyslogMessage", "string")]
    sl = lambda m: dict(TimeGenerated=t, SyslogMessage=m)  # noqa: E731
    sl_rows = [
        sl('date=2026-01-01 time=10:00:00 devname="fw-1" devid="FGT00TEST" logid="0101039424" type="event" subtype="vpn" '
           'level="information" action="tunnel-up" tunneltype="ssl-tunnel" remip=198.51.100.95 user="Alice" msg="SSL tunnel established"'),
        sl('logid="0101039426" type="event" subtype="vpn" action="ssl-login-fail" remip=203.0.113.95 user="bob" '
           'reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"'),
        # FortiOS administrator login (32002): srcip= and ui="https(<address>)", no remip (FortiOS log reference).
        sl('date=2026-01-01 time=10:01:00 devname="fw-1" devid="FGT00TEST" logid="0100032002" type="event" subtype="system" '
           'level="alert" vd="root" logdesc="Admin login failed" sn="0" user="fwadmin" ui="https(203.0.113.96)" '
           'method="https" srcip=203.0.113.96 dstip=192.0.2.1 action="login" status="failed" reason="passwd_invalid" '
           'msg="Administrator fwadmin login failed from https(203.0.113.96) because of invalid password"'),
        # The same without srcip: the address comes from ui=.
        sl('logid="0100032001" type="event" subtype="system" level="information" user="fwadmin2" ui="ssh(203.0.113.97)" '
           'method="ssh" action="login" status="success" msg="Administrator fwadmin2 logged in successfully from ssh(203.0.113.97)"'),
        sl('logid="0100040704" type="event" subtype="system" action="perf-stats" msg="Performance statistics"'),
        sl('logid="0000000013" type="traffic" subtype="forward" action="accept" srcip=192.0.2.6'),
    ]
    return [
        ("PARSE-E1 SigninLogs, VPN app named", "entra-signin", "CommonSecurityLog", "FortiGate SSL VPN",
         f"let SigninLogs = {datatable(sig_cols, sig_rows)};\n",
         [("a@example.com", "success", "vpn"), ("b@example.com", "failure", "vpn"), ("c@example.com", "interrupted", "vpn")]),
        ("PARSE-E2 SigninLogs, no app named: every Entra sign-in", "entra-signin", "CommonSecurityLog", "",
         f"let SigninLogs = {datatable(sig_cols, sig_rows)};\n",
         [("a@example.com", "success", "entra"), ("b@example.com", "failure", "entra"), ("c@example.com", "interrupted", "entra"),
          ("d@example.com", "success", "entra")]),
        ("PARSE-F1 FortiGate CEF (CommonSecurityLog)", "fortigate-syslog", "CommonSecurityLog", "",
         f"let CommonSecurityLog = {datatable(cef_cols, cef_rows)};\n",
         [("alice", "success", "vpn", "198.51.100.90"), ("bob", "failure", "vpn", "203.0.113.90"),
          ("fwadmin", "success", "firewall-admin", "203.0.113.91"), ("", "info", "heartbeat", "")]),
        ("PARSE-F2 FortiGate plain syslog (Syslog)", "fortigate-syslog", "Syslog", "",
         f"let Syslog = {datatable(sl_cols, sl_rows)};\n",
         [("alice", "success", "vpn", "198.51.100.95"), ("bob", "failure", "vpn", "203.0.113.95"),
          ("fwadmin", "failure", "firewall-admin", "203.0.113.96"), ("fwadmin2", "success", "firewall-admin", "203.0.113.97"),
          ("", "info", "heartbeat", "")]),
        ("PARSE-N1 source none: the stub returns no rows", "none", "CommonSecurityLog", "", "", []),
    ]


SYSLOG_COLS = [("TimeGenerated", "datetime"), ("SyslogMessage", "string")]
# Special-use addresses (round 3 N1): this network, loopback, link-local, CGNAT, and IPv6 unspecified,
# loopback, link-local and unique local. V-6b treats them as internal, like RFC 1918.
SPECIAL_USE_IPS = ("0.0.0.0", "127.0.0.1", "169.254.10.1", "100.64.0.1", "::", "::1", "fe80::1", "fd00::1")
ABROAD_PUBLIC_IP = "193.0.6.139"
ALLOWED_PUBLIC_IP = "8.8.8.8"


def admin_login_line(addr, status="success"):
    """A FortiOS administrator login (32001 success / 32002 failure) as the FortiGate sends it over
    syslog: the address is in srcip= and ui="https(...)", there is no remip."""
    logid, level = ("0100032001", "information") if status == "success" else ("0100032002", "alert")
    return (f'date=2026-01-01 time=10:02:00 devname="fw-1" devid="FGT00TEST" logid="{logid}" type="event" '
            f'subtype="system" level="{level}" vd="root" logdesc="Admin login {"successful" if status == "success" else "failed"}" '
            f'sn="0" user="fwadmin" ui="https({addr})" method="https" srcip={addr} dstip=192.0.2.1 action="login" '
            f'status="{status}" msg="Administrator fwadmin logged in successfully from https({addr})"')


def chain_plants():
    """(name, forwarder table, Syslog rows, rule suffix, fires): raw syslog lines through the parser
    into a rule. V-6b needs the country of the address, so the parser must find it in an admin login.
    The parser's Ingested is the row's TimeGenerated here, so the row is FRESH_AGE_MIN minutes old."""
    t = ago(minutes=FRESH_AGE_MIN)
    row = lambda m: dict(TimeGenerated=t, SyslogMessage=m)  # noqa: E731
    return [
        # Documentation ranges (203.0.113.0/24) have no country in geo_info_from_ip_address, so these use
        # well-known public service addresses: RIPE NCC (Netherlands) and Google DNS (United States,
        # the allowed country in SETTINGS). If the workspace's geo data places them elsewhere, the
        # result is WRONG/BYPASSED with the rows printed, never a silent pass.
        ("P-V6b-RAW FortiGate admin login line from abroad (srcip, ui) pages", "Syslog",
         [row(admin_login_line(ABROAD_PUBLIC_IP))], "v6b-firewall-admin-login-outside-countries", True),
        ("C-V6b-RAW control: admin login line from an allowed country", "Syslog",
         [row(admin_login_line(ALLOWED_PUBLIC_IP))], "v6b-firewall-admin-login-outside-countries", False),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--workspace-id")
    ap.add_argument("--subscription")
    ap.add_argument("--print", action="store_true", help="print the substituted rule queries and parsers, run nothing")
    a = ap.parse_args()
    t = Tree(a.tree, a.workspace_id, a.subscription)
    if a.print:
        for k, q in t.rules.items():
            print(f"== {k}\n{q}")
        for src, tbl in (("entra-signin", "CommonSecurityLog"), ("fortigate-syslog", "CommonSecurityLog"), ("fortigate-syslog", "Syslog")):
            print(f"== parser {src} {tbl}\n{t.parser(src, tbl, 'FortiGate SSL VPN')}")
        return 0
    if not (a.workspace_id and a.subscription):
        ap.error("--workspace-id and --subscription are needed unless --print")
    out = []
    for name, rule, rows, fires in rule_plants():
        extra = V4_SETTINGS.get(name.split(" ")[0])
        r = (Tree(a.tree, a.workspace_id, a.subscription, extra) if extra else t).run(rule, rows)
        if isinstance(r, str):
            out.append((name, "ERROR", r))
            continue
        ok = bool(r) if fires else r == []
        out.append((name, ("BLOCKED" if ok else "BYPASSED") if fires else ("OK" if ok else "WRONG"), f"rows: {r}"[:300]))
    for name, src, tbl, app, prefix, want in parser_plants():
        r = t.query(prefix + t.parser(src, tbl, app))
        if isinstance(r, str):
            out.append((name, "ERROR", r))
            continue
        width = max((len(w) for w in want), default=3)
        got = sorted((x.get("User", ""), x.get("Result"), x.get("Service"), x.get("SrcIp") or "")[:width] for x in r)
        out.append((name, "OK" if got == sorted(want) else "WRONG", f"got {got}"[:300]))
    for name, tbl, rows, rule, fires in chain_plants():
        # The raw FortiGate line goes through the real parser into the real rule (the parser takes the
        # address, the rule needs its country).
        r = t.query(t.chain_query(rule, tbl, rows))
        if isinstance(r, str):
            out.append((name, "ERROR", r))
            continue
        ok = bool(r) if fires else r == []
        out.append((name, ("BLOCKED" if ok else "BYPASSED") if fires else ("OK" if ok else "WRONG"), f"rows: {r}"[:300]))
    for row in out:
        print("\t".join(row))
    return 0 if all(s in ("BLOCKED", "OK") for _, s, _ in out) else 1


if __name__ == "__main__":
    sys.exit(main())
