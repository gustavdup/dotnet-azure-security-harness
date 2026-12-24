"""vpn_kql.py plants run on an estate that already has the saved function HarnessSignin.

Live check on a test estate (4.0.0-beta.5): every V-rule plant and control returned ERROR, because the
runner planted its rows with `let HarnessSignin = () {...}` and Azure refuses a `let` that reuses the
name of a saved workspace function (SEM0001 "Callable with the name 'HarnessSignin' already exists in
current scope"; the V-3 family reported SEM0104 from the same shadow). The plants now use a name of
their own (PLANT_FN) and the rule text calls it: the only change to the deployed query.

Offline: no Azure. The live run is vpn_kql.py --workspace-id ... (read-only).
"""
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIVE = ROOT / "harness" / "validate" / "live"
ESTATE = ROOT / "harness" / "azure" / "estate"


def _load():
    spec = importlib.util.spec_from_file_location("vpn_kql_sioff", LIVE / "vpn_kql.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


V = _load()
T = V.Tree(str(ROOT))


def _saved_function_names():
    """Every workspace function the harness saves (functionAlias in its bicep files)."""
    names = set()
    for f in (ROOT / "harness").rglob("*.bicep"):
        names |= set(re.findall(r"^var functionAlias = '([^']+)'", f.read_text(), re.M))
    return names


def _let_names(q):
    return re.findall(r"(?m)^\s*let\s+(\w+)\s*=", q)


def _code(q):
    """The query with string literals blanked (verbatim @"..." and @'...', then "..." and '...'),
    so a name or bracket inside a string is not code."""
    return re.sub(r"""@"[^"]*"|@'[^']*'|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'""", '""', q)


def _balanced(q):
    depth = {"(": 0, "[": 0, "{": 0}
    close = {")": "(", "]": "[", "}": "{"}
    for ch in _code(q):
        if ch in depth:
            depth[ch] += 1
        elif ch in close:
            depth[close[ch]] -= 1
            if depth[close[ch]] < 0:
                return False
    return all(v == 0 for v in depth.values())


def _plant_queries():
    """(name, rule, query) for every rule plant and chain plant, exactly as main() sends them."""
    out = []
    for name, rule, rows, _ in V.rule_plants():
        extra = V.V4_SETTINGS.get(name.split(" ")[0])
        t = V.Tree(str(ROOT), settings=extra) if extra else T
        out.append((name, rule, t.plant_query(rule, rows), t))
    for name, tbl, rows, rule, _ in V.chain_plants():
        out.append((name, rule, T.chain_query(rule, tbl, rows), T))
    return out


PLANTS = _plant_queries()


def test_the_harness_saves_harnesssignin_and_the_plant_name_is_not_a_saved_function():
    saved = _saved_function_names()
    assert "HarnessSignin" in saved
    assert V.PLANT_FN not in saved
    assert V.PLANT_FN != "HarnessSignin" and "HarnessSignin" not in V.PLANT_FN


@pytest.mark.parametrize("name,rule,q,t", PLANTS, ids=[p[0].split(" ")[0] + ":" + p[1] for p in PLANTS])
def test_no_plant_query_defines_or_calls_a_saved_function(name, rule, q, t):
    """The SEM0001 regression: no `let` in a plant query reuses a saved function's name, and the
    query never reaches the workspace's own HarnessSignin (only planted rows are read)."""
    saved = _saved_function_names()
    lets = _let_names(q)
    assert not set(lets) & saved, (name, lets)
    assert len(lets) == len(set(lets)), (name, lets)
    assert "HarnessSignin" not in _code(q), name
    assert lets.count(V.PLANT_FN) == 1 and f"{V.PLANT_FN}()" in q, name


@pytest.mark.parametrize("name,rule,q,t", PLANTS, ids=[p[0].split(" ")[0] + ":" + p[1] for p in PLANTS])
def test_the_rule_text_is_the_deployed_text_but_for_the_one_name(name, rule, q, t):
    """The plant's rule part, with PLANT_FN() read back as HarnessSignin(), is the deployed query."""
    deployed = t.rules[rule]
    body = V.Tree.planted(deployed)
    assert q.endswith(body), name
    assert body.replace(f"{V.PLANT_FN}()", "HarnessSignin()") == deployed, name
    assert body.count(f"{V.PLANT_FN}()") == deployed.count("HarnessSignin()") >= 1, name


@pytest.mark.parametrize("name,rule,q,t", PLANTS, ids=[p[0].split(" ")[0] + ":" + p[1] for p in PLANTS])
def test_every_called_tabular_name_is_defined_in_the_plant_query(name, rule, q, t):
    """Offline stand-in for the SEM0104 check: each `let` statement ends with `;`, the brackets match,
    and every capitalised Name() the query calls is a `let` of the same query (so no source is left
    pointing at a missing function)."""
    assert _balanced(q), name
    code = _code(q)
    lets = set(_let_names(q))
    called = set(re.findall(r"\b([A-Z]\w*)\(\)", code))
    assert called <= lets, (name, called - lets)
    # every let statement is closed before the next starts
    for m in re.finditer(r"(?m)^\s*let\s+\w+\s*=", code):
        rest = code[m.end():]
        nxt = re.search(r"(?m)^\s*let\s+\w+\s*=", rest)
        assert ";" in (rest[:nxt.start()] if nxt else rest), (name, code[m.start():m.start() + 60])


@pytest.mark.parametrize("rule", ["v3-vpn-repeated-failures", "v3b-vpn-success-after-failures"])
def test_v3_family_reads_the_planted_function_through_its_lets(rule):
    """V-3 and V-3b build `fails` (and `ok`) from the sign-in function; in the plant that is
    PLANT_FN(), the tabular source the union and joins read."""
    q = T.plant_query(rule, [V.sign("x@example.com", "203.0.113.1", "United States", 3, result="failure")])
    for let in ("fails", "ok") if rule.startswith("v3b") else ("fails",):
        m = re.search(rf"(?m)^let {let} = (\w+)\(\) \|", q)
        assert m and m.group(1) == V.PLANT_FN, (rule, let)
    assert re.search(r"(?m)^union\b", q)


def test_planted_refuses_a_query_without_the_call_or_with_another_mention():
    with pytest.raises(AssertionError):
        V.Tree.planted("SigninLogs | take 1")
    with pytest.raises(AssertionError):
        V.Tree.planted("HarnessSignin() | join (HarnessSignin) on User")
    assert V.Tree.planted("HarnessSignin() | where x") == f"{V.PLANT_FN}() | where x"
    # a longer name that merely starts with HarnessSignin is not the call
    with pytest.raises(AssertionError):
        V.Tree.planted("HarnessSigninOld() | take 1")


def test_print_mode_still_shows_the_deployed_queries():
    """--print shows the queries as deployed (HarnessSignin()), not the plant form."""
    for suffix, q in T.rules.items():
        assert "HarnessSignin()" in q and V.PLANT_FN not in q, suffix


def test_the_saved_name_check_catches_the_old_shadow_form():
    """The check above flags the pre-fix plant form (`let HarnessSignin = ...` before the rule)."""
    rows = [V.sign("a@example.com", "203.0.113.10", "Elsewhere", 3)]
    old = f"let HarnessSignin = () {{ {V.datatable(V.COLUMNS, rows)} }};\n" + T.rules["v1-vpn-country-not-allowed"]
    assert set(_let_names(old)) & _saved_function_names() == {"HarnessSignin"}
    assert "HarnessSignin" in _code(old)
