"""verify mode: read-only drift check against baseline.toml.

Only GET calls. Each setting becomes one row: PASS, FAIL, ERROR or SKIPPED.
ERROR means "could not read it", never "it is fine". The overall status and
the result file follow the harness result-file contract (harness/lib/harnesslib/result.py).
"""

from __future__ import annotations

import datetime as _dt
import os
import re
from dataclasses import dataclass
from pathlib import Path

from . import config as C
from . import payloads as P
from . import selfimprove as SI
from .payloads import Context

PASS, FAIL, ERROR, SKIPPED = "PASS", "FAIL", "ERROR", "SKIPPED"
# A setting that cannot exist for this owner (two-factor on a personal account). Never a pass:
# left out of PASSED and TOTAL like SKIPPED, and named in the reason of an otherwise green run.
NOT_CONFIGURED = "NOT_CONFIGURED"
UNCOUNTED = (SKIPPED, NOT_CONFIGURED)
EXIT_PASS, EXIT_FAIL, EXIT_ERROR, EXIT_CONFIG = 0, 1, 2, 3


@dataclass
class Row:
    id: str
    status: str
    detail: str


# ---------------------------------------------------------------- helpers

# Fine-grained token permission each endpoint needs (repository permissions, read). Named in
# every ERROR row caused by a 401 or 403, so the fix is obvious. # VERIFY the Environments,
# Actions and Issues entries against GitHub's per-endpoint permission tables.
PERMISSIONS = [
    ("/code-scanning/", "Code scanning alerts: read"),
    ("/secret-scanning/", "Secret scanning alerts: read"),
    ("/dependabot/", "Dependabot alerts: read"),
    ("/actions/variables", "Variables: read"),
    ("/actions/secrets", "Secrets: read"),
    ("/actions/organization-secrets", "Secrets: read"),
    ("/actions/oidc/", "Actions: read"),
    ("/environments", "Environments: read"),
    ("/labels", "Issues: read"),
    ("/vulnerability-alerts", "Administration: read"),
    ("/automated-security-fixes", "Administration: read"),
    ("/private-vulnerability-reporting", "Administration: read"),
    ("/rulesets", "Administration: read"),
    ("/actions/permissions", "Administration: read"),
    ("/contents/", "Contents: read"),
    ("/codeowners/errors", "Contents: read"),
    ("/collaborators", "Metadata: read"),
]


def permission_for(path: str) -> str:
    for part, perm in PERMISSIONS:
        if part in path:
            return perm
    return "Metadata: read"


def token_permission_message(msg: str) -> bool:
    """GitHub's wording when the token, not the repo, is the problem."""
    m = msg.lower()
    return "resource not accessible by" in m or "personal access token" in m or "must have admin rights" in m


def classify(resp, admin: bool, path: str = "") -> tuple[str, str]:
    """Return ("ok" | "absent" | "error", reason) for a GET response.

    404 means "switched off" only when we know we are admin. Without admin,
    GitHub returns 404 for settings it hides, so we cannot tell and say ERROR.
    401 and 403 are ERROR (the token cannot read it), naming the fine-grained
    permission the endpoint needs, unless GitHub says the plan lacks the feature.

    VERIFY: "admin" comes from permissions.admin on GET /repos/{o}/{r}. A GitHub
    App installation token (the estate-reader App) may not report admin=true
    even with Administration: read. If so, every disabled setting reports
    ERROR instead of FAIL. Check this with the real App token before relying
    on the nightly run.
    """
    s = resp.status
    if 200 <= s < 300:
        return "ok", ""
    if s == 0:
        return "error", f"gh api failed: {resp.error or 'no response'}"
    if s in (401, 403):
        msg = (resp.data or {}).get("message", "") if isinstance(resp.data, dict) else ""
        if s == 403 and "upgrade to github" in msg.lower():
            # GitHub says the owner's plan lacks the feature. That is a known
            # state, not an unreadable one: the baseline cannot hold, so FAIL.
            return "absent", f"HTTP 403: not available on this account's plan ({msg}). " \
                             "Check 'plan' in baseline.toml"
        perm = permission_for(path or getattr(resp, "path", "") or "")
        return "error", (f"HTTP {s}: the token cannot read this; give it the fine-grained permission "
                         f"'{perm}' (BASELINE_TOKEN, harness/docs/SETUP-GUIDE.md 1.2). {msg}").strip()
    if s == 404:
        if admin:
            return "absent", "HTTP 404"
        return "error", "HTTP 404 without admin rights: cannot tell 'off' from 'hidden'"
    return "error", f"HTTP {s}"


def code_scanning_off(resp) -> bool:
    """403 from the code scanning API that clearly says the feature is off (not a token problem)."""
    msg = (resp.data or {}).get("message", "") if isinstance(resp.data, dict) else ""
    m = msg.lower()
    if token_permission_message(msg):
        return False
    return ("not enabled" in m or "must be enabled" in m or "advanced security" in m
            or "code security must be" in m or "no analysis found" in m)


CODEQL_WORKFLOW = ".github/workflows/codeql.yml"
# The harness CodeQL workflow runs on every push to main and weekly: a newest analysis older than
# this means CodeQL has stopped running on the default branch. Two weekly runs plus a day of slack,
# so one delayed or dropped scheduled run on a quiet repo is not a FAIL (R2-M10).
MAX_CODEQL_AGE_DAYS = 15


def codeql_analysis_row(runner, base: str, admin: bool, default_branch: str, now=None) -> Row:
    """security.code_scanning_recent: the newest CodeQL analysis of the default branch is recent."""
    rid = "security.code_scanning_recent"
    r = runner.get(f"{base}/code-scanning/analyses?tool_name=CodeQL&ref=refs/heads/{default_branch}&per_page=1")
    k, w = classify(r, admin)
    if k != "ok" or not isinstance(r.data, list):
        if r.status == 404 and admin:
            return Row(rid, FAIL, f"no CodeQL analysis of {default_branch}")
        return Row(rid, ERROR, w or "unexpected response")
    if not r.data:
        return Row(rid, FAIL, f"no CodeQL analysis of {default_branch}")
    created = str(r.data[0].get("created_at") or "")
    try:
        when = _dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return Row(rid, ERROR, f"analysis date not readable: {created!r}")
    now = now or _dt.datetime.now(_dt.timezone.utc)
    age = (now - when).total_seconds() / 86400
    ok = age <= MAX_CODEQL_AGE_DAYS
    return Row(rid, PASS if ok else FAIL, f"newest CodeQL analysis of {default_branch}: {created} "
                                          f"({age:.1f} days old" + (")" if ok else f", over {MAX_CODEQL_AGE_DAYS})"))


def _error_rows(ids: list[str], reason: str) -> list[Row]:
    return [Row(i, ERROR, reason) for i in ids]


def compare_rule(expected: dict, actual: dict | None) -> list[str]:
    """Differences between an expected ruleset rule and the actual one."""
    if actual is None:
        return ["rule missing"]
    diffs: list[str] = []
    exp_p = expected.get("parameters", {})
    act_p = actual.get("parameters", {}) or {}
    tolerate_missing = {"allowed_merge_methods", "do_not_enforce_on_create"}  # VERIFY: newer fields
    for key, want in exp_p.items():
        if key not in act_p:
            if key not in tolerate_missing:
                diffs.append(f"{key} not set (want {want})")
            continue
        have = act_p[key]
        if key == "required_status_checks":
            want_set = {c["context"] for c in want}
            have_set = {c.get("context") for c in have}
            if want_set != have_set:
                diffs.append(f"status checks {sorted(have_set)} (want {sorted(want_set)})")
            have_src = {c.get("context"): c.get("integration_id") for c in have}
            for c in want:
                if c["context"] in have_src and have_src[c["context"]] != c.get("integration_id"):
                    diffs.append(f"status check {c['context']} source {have_src[c['context']] or 'any app'} "
                                 f"(want app {c.get('integration_id') or 'any'})")
        elif key == "allowed_merge_methods":
            if set(have) != set(want):
                diffs.append(f"allowed_merge_methods {sorted(have)} (want {sorted(want)})")
        elif have != want:
            diffs.append(f"{key}={have} (want {want})")
    return diffs


def _norm_conditions(c) -> dict:
    """The whole conditions object, include and exclude sorted, so any key or pattern that changes
    where the ruleset applies shows up as a difference (I7)."""
    c = dict(c or {})
    rn = c.pop("ref_name", None) or {}
    return {**c, "ref_name": {"include": sorted(rn.get("include") or []),
                              "exclude": sorted(rn.get("exclude") or [])}}


def _actors(actors) -> list[tuple]:
    return sorted((a.get("actor_type"), a.get("actor_id"), a.get("bypass_mode", "always")) for a in actors or [])


def _check_ruleset(prefix: str, expected: dict, listing: list, runner, base: str, admin: bool,
                   live_out: dict | None = None) -> list[Row]:
    rule_ids = [f"{prefix}.{r['type']}" for r in expected["rules"]]
    all_ids = [f"{prefix}.exists", f"{prefix}.target", f"{prefix}.enforcement", f"{prefix}.conditions",
               f"{prefix}.bypass", *rule_ids]
    match = [r for r in listing if r.get("name") == expected["name"]
             and r.get("source_type", "Repository") == "Repository"]
    if not match:
        return [Row(f"{prefix}.exists", FAIL, f"ruleset '{expected['name']}' not found; "
                                              f"{len(all_ids) - 1} dependent settings not checked")]
    rid = match[0]["id"]
    resp = runner.get(f"{base}/rulesets/{rid}")
    kind, why = classify(resp, admin)
    if kind != "ok":
        return [Row(f"{prefix}.exists", PASS, f"id {rid}"),
                *_error_rows(all_ids[1:], f"ruleset detail: {why}")]
    d = resp.data or {}
    if live_out is not None:
        live_out["ruleset"] = d
    rows = [Row(f"{prefix}.exists", PASS, f"id {rid}")]
    # 3.3.1 (R2-331-1): the ruleset is found by name, so a same-named ruleset re-created for other
    # refs (a tag ruleset turned into a branch ruleset, or the reverse) must not pass.
    rows.append(Row(f"{prefix}.target", PASS if d.get("target") == expected["target"] else FAIL,
                    f"target={d.get('target')}" + ("" if d.get("target") == expected["target"]
                                                   else f" (want {expected['target']})")))
    rows.append(Row(f"{prefix}.enforcement",
                    PASS if d.get("enforcement") == "active" else FAIL,
                    f"enforcement={d.get('enforcement')}"))
    want_c = _norm_conditions(expected["conditions"])
    have_c = _norm_conditions(d.get("conditions"))
    rn = have_c["ref_name"]
    detail = f"include={rn['include']} exclude={rn['exclude']}"
    extra = sorted(k for k in have_c if k != "ref_name")
    if extra:
        detail += f" other conditions {extra}"
    rows.append(Row(f"{prefix}.conditions", PASS if want_c == have_c else FAIL,
                    detail + ("" if want_c == have_c else f" (want include={want_c['ref_name']['include']} "
                                                          f"exclude={want_c['ref_name']['exclude']}, nothing else)")))
    if "bypass_actors" not in d:
        rows.append(Row(f"{prefix}.bypass", ERROR, "bypass_actors not returned: the token needs 'Administration: read' (repo admin)"))
    else:
        have_b, want_b = _actors(d["bypass_actors"]), _actors(expected["bypass_actors"])
        ok = have_b == want_b
        rows.append(Row(f"{prefix}.bypass", PASS if ok else FAIL,
                        (("no bypass actors" if not have_b else f"bypass {have_b}") if ok else
                         f"bypass {have_b} (want {want_b or 'none'})")))
    actual_by_type = {r.get("type"): r for r in d.get("rules", [])}
    for rule in expected["rules"]:
        diffs = compare_rule(rule, actual_by_type.get(rule["type"]))
        rows.append(Row(f"{prefix}.{rule['type']}", FAIL if diffs else PASS,
                        "; ".join(diffs) if diffs else "matches"))
    return rows


# ---------------------------------------------------------------- main check

def repo_flag_via_graphql(runner, owner: str, repo: str, field: str):
    """A boolean repository field read through GraphQL, or None when it cannot be read."""
    if not hasattr(runner, "graphql"):
        return None
    if not all(c.isalnum() or c in "-_." for c in owner + repo) or not field.isalnum():
        return None
    r = runner.graphql(f'{{ repository(owner: "{owner}", name: "{repo}") {{ {field} }} }}')
    if not r.ok or not isinstance(r.data, dict):
        return None
    val = ((r.data.get("data") or {}).get("repository") or {}).get(field)
    return val if isinstance(val, bool) else None


def auto_merge_via_graphql(runner, owner: str, repo: str):
    """repository.autoMergeAllowed, or None when it cannot be read."""
    return repo_flag_via_graphql(runner, owner, repo, "autoMergeAllowed")


def writers_check(runner, base: str, cfg: dict) -> tuple[str, str]:
    """When the single-maintainer escape is set: is there really one person who can write? (R2-I7)
    ("ok", "") without the escape or with one writer; ("fail", why) with more than one; ("error", why)
    when the list cannot be read. Collaborators with push or higher, which on an organisation repo
    includes members through teams and the owners (Metadata: read). Bots and apps do not count."""
    br = cfg["branch_ruleset"]
    if not (br.get("single_maintainer") and str(br.get("single_maintainer_reason") or "").strip()):
        return "ok", ""
    path = f"{base}/collaborators?permission=push&per_page=100"
    r = runner.get(path)
    if not r.ok or not isinstance(r.data, list):
        k, w = classify(r, True, path)
        return "error", f"single_maintainer is set but who can write is not readable: {w or 'unexpected response'}"
    people = sorted(str(x.get("login")) for x in r.data if isinstance(x, dict) and x.get("type", "User") == "User")
    if len(people) > 1:
        return "fail", (f"single_maintainer is set but {len(people)}{'+' if len(r.data) >= 100 else ''} people can "
                        f"write ({', '.join(people[:10])}): each can merge their own pull request. Raise the "
                        "approvals to the floor and drop the escape")
    return "ok", ""


def floor_rows(d: dict | None, default_branch: str, cfg: dict, writers: tuple[str, str] = ("ok", ""),
               review: dict | None = None, review_bypass_ok: bool = False) -> list[Row]:
    """The baseline floor, checked on the live default-branch ruleset WITHOUT the config's ruleset
    values (I8): a weakened baseline.toml that matches a weakened ruleset still fails here. The only
    config value read is the single-maintainer escape, which can never make the approvals row PASS.

    ruleset.branch.floor: active; applies to the default branch with no exclude and no other
    condition; no bypass actor; "Final verdict" required from GitHub Actions (15368); a pull request
    rule that dismisses stale approvals; force pushes and deletion blocked.
    ruleset.branch.floor.approvals: at least one approval, code owner review and approval of the last
    push (else a workflow change pushed after the approval merges unreviewed; 3.3.0 fix A2)."""
    if d is None:
        return [Row("ruleset.branch.floor", FAIL, "default-branch ruleset not readable or not found: no floor"),
                Row("ruleset.branch.floor.approvals", FAIL, "default-branch ruleset not readable or not found")]
    bad: list[str] = []
    if d.get("target") != "branch":
        bad.append(f"target={d.get('target')} (want branch)")
    if d.get("enforcement") != "active":
        bad.append(f"enforcement={d.get('enforcement')}")
    c = _norm_conditions(d.get("conditions"))
    inc, exc = c["ref_name"]["include"], c["ref_name"]["exclude"]
    if not ({"~DEFAULT_BRANCH", "~ALL", f"refs/heads/{default_branch}"} & set(inc)):
        bad.append(f"does not include the default branch (include={inc})")
    if exc:
        bad.append(f"exclude={exc}")
    if len(c) > 1:
        bad.append(f"other conditions {sorted(k for k in c if k != 'ref_name')}")
    if "bypass_actors" not in d:
        return [Row("ruleset.branch.floor", ERROR, "bypass_actors not returned: the token needs 'Administration: read'"),
                Row("ruleset.branch.floor.approvals", ERROR, "ruleset not fully readable")]
    if d.get("bypass_actors"):
        bad.append(f"{len(d['bypass_actors'])} bypass actor(s)")
    rules = {r.get("type"): (r.get("parameters") or {}) for r in d.get("rules") or []}
    checks = rules.get("required_status_checks", {}).get("required_status_checks") or []
    if not any(x.get("context") == C.FLOOR_CHECK and x.get("integration_id") == C.GITHUB_ACTIONS_APP_ID
               for x in checks):
        bad.append(f"\"{C.FLOOR_CHECK}\" is not required from GitHub Actions ({C.GITHUB_ACTIONS_APP_ID}); "
                   f"required: {sorted((x.get('context'), x.get('integration_id')) for x in checks)}")
    pr = rules.get("pull_request")
    if pr is None:
        bad.append("no pull_request rule")
    elif pr.get("dismiss_stale_reviews_on_push") is not True:
        bad.append("stale approvals are not dismissed")
    for t, what in (("non_fast_forward", "force pushes"), ("deletion", "deletion")):
        if t not in rules:
            bad.append(f"{what} not blocked")
    rows = [Row("ruleset.branch.floor", FAIL if bad else PASS,
                "; ".join(bad) if bad else "branch ruleset active on the default branch, no bypass, Final verdict from GitHub Actions, "
                                           "pull request rule, force push and deletion blocked")]
    n = (pr or {}).get("required_approving_review_count", 0) or 0
    cor = (pr or {}).get("require_code_owner_review") is True
    lpa = (pr or {}).get("require_last_push_approval") is True
    floor = "the floor is 1 approval, code owner review and last push approval"
    # 4.0.0-beta.5 (B5E): the review parameters live in R-review. GitHub applies every active ruleset on the
    # branch, so the floor holds when either ruleset has them; R-review's count only while nobody can bypass it,
    # or the one bypass is the single owner's (Q18): then NOT_CONFIGURED, never PASS, with each use listed.
    rpr = None
    rinc = (((review or {}).get("conditions") or {}).get("ref_name") or {}).get("include") or []
    if (isinstance(review, dict) and review.get("enforcement") == "active" and review.get("target", "branch") == "branch"
            and any(x in ("~DEFAULT_BRANCH", "~ALL", f"refs/heads/{default_branch}") for x in rinc)):   # review S3: it must cover the default branch
        rpr = {r.get("type"): (r.get("parameters") or {}) for r in review.get("rules") or []}.get("pull_request")
    rn = (rpr or {}).get("required_approving_review_count", 0) or 0
    rcor = (rpr or {}).get("require_code_owner_review") is True
    rlpa = (rpr or {}).get("require_last_push_approval") is True
    review_full = rpr is not None and rn >= 1 and rcor and rlpa
    review_bypass = bool((review or {}).get("bypass_actors"))
    if pr is not None and n >= 1 and cor and lpa:
        rows.append(Row("ruleset.branch.floor.approvals", PASS, f"{n} approval(s), code owner review, last push approval"))
    elif review_full and not review_bypass:
        rows.append(Row("ruleset.branch.floor.approvals", PASS,
                        f"{rn} approval(s), code owner review, last push approval (review ruleset, no bypass)"))
    elif review_full and review_bypass_ok:
        rows.append(Row("ruleset.branch.floor.approvals", NOT_CONFIGURED,
                        f"single code owner {C.review_bypass_owner(cfg)} may bypass the review ruleset through a pull "
                        f"request (Q18; each use: ruleset.review.bypass_uses); {rn} approval(s), code owner review and "
                        "last push approval for everyone else. At hand-over: a second owner, then no bypass"))
    elif review_full:
        rows.append(Row("ruleset.branch.floor.approvals", FAIL,
                        f"the review ruleset has bypass actor(s) {_actors(review.get('bypass_actors'))}: only the single "
                        "recorded code owner, through a pull request, may bypass it (single_owner_fallback "
                        f"{C.FALLBACK_BYPASS}); with two or more owners nobody"))
    else:
        n, cor, lpa = max(n, rn), cor or rcor, lpa or rlpa
        detail = f"required_approving_review_count={n}, require_code_owner_review={cor}, require_last_push_approval={lpa}"
        br = cfg["branch_ruleset"]
        if writers[0] != "ok":
            rows.append(Row("ruleset.branch.floor.approvals", FAIL if writers[0] == "fail" else ERROR,
                            f"{writers[1]} ({detail}; {floor})"))
        elif br.get("single_maintainer") and str(br.get("single_maintainer_reason") or "").strip():
            rows.append(Row("ruleset.branch.floor.approvals", NOT_CONFIGURED,
                            f"single maintainer: {br['single_maintainer_reason'].strip()} ({detail}; {floor})"))
        else:
            rows.append(Row("ruleset.branch.floor.approvals", FAIL, f"{detail} ({floor})"))
    return rows


def tag_floor_row(d: dict | None) -> Row:
    """ruleset.tag.floor (3.3.0 final round, R2-I4 and R2-M1), on the live release-tag ruleset without
    the config's values: active; covers every v* tag (FLOOR_TAG_SAMPLES) with no exclude matching one
    and no other condition; update, deletion and force push blocked; NO bypass actor (a bypass covers
    every rule of its ruleset, so with one the admin could move or delete a release tag)."""
    rid = "ruleset.tag.floor"
    if d is None:
        return Row(rid, FAIL, "release-tag ruleset not readable or not found: release tags can be moved or deleted")
    if "bypass_actors" not in d:
        return Row(rid, ERROR, "bypass_actors not returned: the token needs 'Administration: read'")
    bad: list[str] = []
    if d.get("target") != "tag":
        bad.append(f"target={d.get('target')} (want tag): it does not protect tags")
    if d.get("enforcement") != "active":
        bad.append(f"enforcement={d.get('enforcement')}")
    c = _norm_conditions(d.get("conditions"))
    inc, exc = c["ref_name"]["include"], c["ref_name"]["exclude"]
    uncovered = [t for t in C.FLOOR_TAG_SAMPLES if not any(C.tag_pattern_matches(p, t) for p in inc)]
    if uncovered:
        bad.append(f"does not cover release tags {uncovered} (include={inc})")
    excluded = [t for t in C.FLOOR_TAG_SAMPLES if any(C.tag_pattern_matches(p, t) for p in exc)]
    if excluded:
        bad.append(f"exclude={exc} matches release tags {excluded}")
    if len(c) > 1:
        bad.append(f"other conditions {sorted(k for k in c if k != 'ref_name')}")
    if d.get("bypass_actors"):
        bad.append(f"{len(d['bypass_actors'])} bypass actor(s): they can move or delete a release tag")
    types = {r.get("type") for r in d.get("rules") or []}
    for t, what in (("update", "update"), ("deletion", "deletion"), ("non_fast_forward", "force push")):
        if t not in types:
            bad.append(f"{what} not blocked")
    return Row(rid, FAIL if bad else PASS, "; ".join(bad) if bad else
               "tag ruleset active on every v* tag, no exclude, no bypass, update, deletion and force push blocked")


def run_verify(cfg: dict, owner: str, repo: str, runner) -> tuple[list[Row], Context | None]:
    rows: list[Row] = []
    base = f"repos/{owner}/{repo}"
    meta = runner.get(base)
    kind, why = classify(meta, admin=False)
    if kind != "ok":
        return [Row("repo.read", ERROR, f"cannot read {owner}/{repo}: {why}")], None
    m = meta.data or {}
    admin = bool((m.get("permissions") or {}).get("admin"))
    visibility = m.get("visibility") or ("private" if m.get("private") else "public")
    ctx = Context(owner, repo, visibility, cfg["plan"], cfg["tier"],
                  m.get("default_branch") or cfg["default_branch_fallback"],
                  owner_is_org=(m.get("owner") or {}).get("type") == "Organization", resolved=True,
                  admin=admin)
    caps = P.capabilities(ctx)
    sec = cfg["security"]

    rows.append(Row("repo.visibility", PASS if visibility == cfg["expected_visibility"] else FAIL,
                    f"visibility={visibility}" + ("" if visibility == cfg["expected_visibility"]
                                                  else f" (want {cfg['expected_visibility']})")))

    want_am = cfg["repo"]["allow_auto_merge"]
    have_am = m.get("allow_auto_merge")
    if have_am is None:
        # The REST repo object hides allow_auto_merge from read-only tokens; GraphQL returns it.
        have_am = auto_merge_via_graphql(runner, owner, repo)
    if have_am is None:
        rows.append(Row("repo.allow_auto_merge", ERROR, "allow_auto_merge not returned: the token needs 'Administration: read' (or push access)"))
    else:
        rows.append(Row("repo.allow_auto_merge", PASS if have_am is want_am else FAIL,
                        f"allow_auto_merge={have_am}" + ("" if have_am is want_am else f" (want {want_am})")))

    want_dbm = cfg["repo"]["delete_branch_on_merge"]
    have_dbm = m.get("delete_branch_on_merge")
    if have_dbm is None:
        have_dbm = repo_flag_via_graphql(runner, owner, repo, "deleteBranchOnMerge")
    if have_dbm is None:
        rows.append(Row("repo.delete_branch_on_merge", ERROR,
                        "delete_branch_on_merge not returned: the token needs 'Administration: read' (or push access)"))
    else:
        rows.append(Row("repo.delete_branch_on_merge", PASS if have_dbm is want_dbm else FAIL,
                        f"delete_branch_on_merge={have_dbm}" + ("" if have_dbm is want_dbm else f" (want {want_dbm})")))

    # Harness tier variables ----------------------------------------------------
    for name, want in P.harness_variables(cfg, ctx).items():
        r = runner.get(f"{base}/actions/variables/{name}")
        k, w = classify(r, admin)
        if name == P.GATE_BRANCHES:
            # 3.4.0: where the full gate runs; every other pull request gets the light gate. Branch
            # names are case sensitive; not set reads as main; the default branch is always full.
            unset = P.GATE_BRANCHES_UNSET
            if k in ("ok", "absent"):
                raw = str((r.data or {}).get("value", "")) if k == "ok" else ""
                have = ",".join(C.gate_branch_patterns(raw)) or (unset if not raw.strip() else raw.strip())
                shown = f"{name}={have}" if k == "ok" else f"not set (the gate reads it as {unset})"
                rows.append(Row(f"variables.{name}", PASS if have == want else FAIL,
                                shown + "; full gate on these and the default branch, light gate elsewhere"
                                + ("" if have == want else f" (want {want})")))
            else:
                rows.append(Row(f"variables.{name}", ERROR, w))
            continue
        if k == "ok":
            have = str((r.data or {}).get("value", "")).strip().lower()
            rows.append(Row(f"variables.{name}", PASS if have == want else FAIL,
                            f"{name}={have}" + ("" if have == want else f" (want {want}, from tier={cfg['tier']}, "
                                                                        f"visibility={visibility})")))
        elif k == "absent":
            # Not set reads as false in the workflows.
            rows.append(Row(f"variables.{name}", PASS if want == "false" else FAIL,
                            "not set (the workflows read it as false)" + ("" if want == "false" else f"; want {want}")))
        else:
            rows.append(Row(f"variables.{name}", ERROR, w))

    # Self-improvement (4.0.0, B1): the switch, its variables and the repo-level secret rule ------------
    switch_row, switch_on = self_improve_switch_row(runner, base, admin)
    rows.append(switch_row)
    for name, want in SI.managed_values(cfg).items():
        r = runner.get(f"{base}/actions/variables/{name}")
        k, w = classify(r, admin)
        if k == "ok":
            have = str((r.data or {}).get("value", "")).strip()
            rows.append(Row(f"variables.{name}", PASS if have == want else FAIL,
                            f"{name}={have}" + ("" if have == want else f" (want {want}, from [harness_variables] "
                                                                        "self_improve)")))
        elif k == "absent":
            rows.append(Row(f"variables.{name}", FAIL, f"not set (want {want}; plan --apply sets it)"))
        else:
            rows.append(Row(f"variables.{name}", ERROR, w))
    rows.append(self_improve_secrets_row(runner, base, admin, switch_on))

    # Local secret hook (3.4.0): informational, never a failure -----------------------
    rows.append(githooks_row(runner, base, ctx.default_branch))

    # Labels (configured plus .github/dependabot.yml) ------------------------------
    if cfg["labels"]["required"]:
        r = runner.get(f"{base}/labels?per_page=100")
        k, w = classify(r, admin)
        if k == "ok" and isinstance(r.data, list):
            have = {str(x.get("name", "")).lower() for x in r.data}
            page = 1
            while len(r.data) >= 100 and page < 10:
                # More than 100 labels (4.0.0: the self-improvement labels): read the next page.
                page += 1
                r = runner.get(f"{base}/labels?per_page=100&page={page}")
                k, w = classify(r, admin)
                if k != "ok" or not isinstance(r.data, list):
                    break
                have |= {str(x.get("name", "")).lower() for x in r.data}
        if k == "ok" and isinstance(r.data, list):
            si = {x["name"] for x in SI.labels()}
            own = {x["name"] for x in C.HARNESS_LABELS}
            for lab in cfg["labels"]["required"]:
                ok = lab["name"].lower() in have
                why = ("missing: the harness cannot mark self-improvement issues and pull requests with it"
                       if lab["name"] in si else
                       "missing: an intentional harness rollback cannot be labelled (the pin check)"
                       if lab["name"] in own else "missing: Dependabot cannot label its pull requests")
                rows.append(Row(f"labels.{lab['name']}", PASS if ok else FAIL,
                                "exists" if ok else f"{why} (plan --apply creates it)"))
        else:
            rows.append(Row("labels", ERROR, w or "cannot list labels"))

    # Security features -------------------------------------------------------
    if sec["dependabot_alerts"]:
        k, w = classify(runner.get(f"{base}/vulnerability-alerts"), admin)
        rows.append(Row("security.dependabot_alerts",
                        {"ok": PASS, "absent": FAIL}.get(k, ERROR),
                        {"ok": "enabled", "absent": "disabled"}.get(k, w)))
    if sec["dependabot_security_updates"]:
        r = runner.get(f"{base}/automated-security-fixes")
        k, w = classify(r, admin)
        if k == "ok":
            d = r.data or {}
            good = d.get("enabled") is True and d.get("paused") is not True
            rows.append(Row("security.dependabot_security_updates", PASS if good else FAIL,
                            f"enabled={d.get('enabled')} paused={d.get('paused')}"))
        else:
            rows.append(Row("security.dependabot_security_updates",
                            FAIL if k == "absent" else ERROR,
                            "disabled (Dependabot not enabled)" if k == "absent" else w))

    sa = m.get("security_and_analysis")
    cap = caps["secret_protection"]
    for key, cfg_key, rid in (("secret_scanning", "secret_scanning", "security.secret_scanning"),
                              ("secret_scanning_push_protection", "push_protection",
                               "security.push_protection")):
        if not sec[cfg_key]:
            continue
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        elif sa is None:
            rows.append(Row(rid, ERROR, "security_and_analysis not returned: the token needs the fine-grained "
                                        "permission 'Administration: read' (or the user repo admin or security manager)"))
        else:
            st = (sa.get(key) or {}).get("status")
            rows.append(Row(rid, PASS if st == "enabled" else FAIL, f"status={st}"))

    cap = caps["code_security"]
    mode = sec["code_scanning"]
    if mode != "off" and visibility != "public":
        rid = "security.code_security"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        elif sa is None:
            rows.append(Row(rid, ERROR, "security_and_analysis not returned: the token needs the fine-grained "
                                        "permission 'Administration: read' (or the user repo admin or security manager)"))
        else:
            st = (sa.get("code_security") or {}).get("status")
            rows.append(Row(rid, PASS if st == "enabled" else FAIL, f"status={st}"))
    if mode != "off":
        rid = "security.code_scanning"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        else:
            r = runner.get(f"{base}/code-scanning/default-setup")
            k, w = classify(r, admin)
            if k == "ok":
                d = r.data or {}
                state = d.get("state")
                if mode == "default":
                    missing = sorted(set(sec["code_scanning_languages"]) - set(d.get("languages") or []))
                    good = state == "configured" and not missing
                    detail = f"default setup state={state}"
                    if missing:
                        detail += f"; languages missing {missing}"
                    rows.append(Row(rid, PASS if good else FAIL, detail))
                else:
                    wf = runner.get(f"{base}/actions/workflows?per_page=100")
                    wk, ww = classify(wf, admin)
                    if wk != "ok":
                        rows.append(Row(rid, ERROR, f"workflows list: {ww}"))
                    else:
                        # M23: the CodeQL workflow itself (.github/workflows/codeql.yml), and active
                        # (a workflow disabled in the Actions UI analyses nothing).
                        wfs = [x for x in (wf.data or {}).get("workflows", [])
                               if str(x.get("path", "")).lower() == CODEQL_WORKFLOW]
                        wstate = wfs[0].get("state") if wfs else None
                        good = state == "not-configured" and wstate == "active"
                        rows.append(Row(rid, PASS if good else FAIL,
                                        f"advanced setup: default setup state={state}, {CODEQL_WORKFLOW} "
                                        + (f"state={wstate}" if wfs else "not found")))
                rows.append(codeql_analysis_row(runner, base, admin, ctx.default_branch))
            elif r.status == 403 and code_scanning_off(r):
                msg = (r.data or {}).get("message", "") if isinstance(r.data, dict) else ""
                rows.append(Row(rid, FAIL, f"code scanning is not enabled for this repo: {msg}"))
            else:
                rows.append(Row(rid, FAIL if k == "absent" else ERROR, w))

    if sec["private_vulnerability_reporting"]:
        cap = caps["private_vulnerability_reporting"]
        rid = "security.private_vulnerability_reporting"
        if not cap.available:
            rows.append(Row(rid, SKIPPED, cap.reason))
        else:
            r = runner.get(f"{base}/private-vulnerability-reporting")
            k, w = classify(r, admin)
            if k == "ok":
                en = (r.data or {}).get("enabled")
                rows.append(Row(rid, PASS if en is True else FAIL, f"enabled={en}"))
            else:
                rows.append(Row(rid, FAIL if k == "absent" else ERROR, w))

    # Rulesets ----------------------------------------------------------------
    cap = caps["rulesets"]
    branch_exp = P.branch_ruleset_payload(cfg, ctx)
    cs_wanted, cs_reason = P.code_scanning_rule_wanted(cfg, ctx)
    tag_exp = P.tag_ruleset_payload(cfg)
    if not cap.available:
        # I8 addendum: no ruleset means no required check at all. Never a quiet skip.
        accepted = str(cfg["branch_ruleset"].get("rulesets_unavailable_reason") or "").strip()
        st, why = (NOT_CONFIGURED, f"accepted in baseline.toml: {accepted}. {cap.reason}") if accepted else \
            (ERROR, f"no required check can exist on this plan: {cap.reason} (set "
                    "branch_ruleset.rulesets_unavailable_reason to accept it)")
        rows.append(Row("ruleset.branch", st, why))
        rows.append(Row("ruleset.tag", st, why))
        rows += code_owner_rows(runner, base, ctx.default_branch, cfg, admin)
    else:
        r = runner.get(f"{base}/rulesets?includes_parents=false&per_page=100")
        k, w = classify(r, admin)
        if k == "ok" and isinstance(r.data, list):
            # 4.0.0-beta.5 (B5E): the integrity checks join R-verdicts once their workflow is on the default
            # branch (MF1), and R-review's owner bypass needs the owner's user id.
            ready, ready_why = integrity_ready(runner, base, ctx.default_branch, cfg)
            ctx.integrity_ready = ready
            bp_owner = C.review_bypass_owner(cfg)
            uid_row = None
            if bp_owner:
                u = runner.get(f"users/{bp_owner}")
                if u.ok and isinstance(u.data, dict) and u.data.get("id") is not None:
                    ctx.user_ids[bp_owner] = u.data["id"]
                else:
                    uid_row = Row("ruleset.review.bypass", ERROR, f"cannot read user {bp_owner} (HTTP {u.status}): the "
                                                                 "owner bypass cannot be compared")
            branch_exp = P.branch_ruleset_payload(cfg, ctx)
            review_exp = P.review_ruleset_payload(cfg, ctx)
            live: dict = {}
            rows += _check_ruleset("ruleset.branch", branch_exp, r.data, runner, base, admin, live)
            review_live: dict = {}
            review_rows = _check_ruleset("ruleset.review", review_exp, r.data, runner, base, admin, review_live)
            if uid_row is not None:
                review_rows = [x for x in review_rows if x.id != "ruleset.review.bypass"] + [uid_row]
            rows += review_rows
            rv = review_live.get("ruleset")
            bypass_ok = bool(bp_owner and uid_row is None and isinstance(rv, dict)
                             and _actors(rv.get("bypass_actors")) == _actors(review_exp["bypass_actors"]))
            writers = writers_check(runner, base, cfg)
            rows += floor_rows(live.get("ruleset"), ctx.default_branch, cfg, writers, rv, bypass_ok)
            if bp_owner:
                rows.append(bypass_uses_row(runner, base, ctx.default_branch, bp_owner))
            rows.append(integrity_checks_row(cfg, ready, ready_why, live.get("ruleset")))
            rows.append(beta_not_required_row(live.get("ruleset"), rv))
            rows.append(codeowners_floor_row(runner, base, ctx.default_branch, cfg, writers))
            rows += code_owner_rows(runner, base, ctx.default_branch, cfg, admin)
            if not cs_wanted:
                rows.append(Row("ruleset.branch.code_scanning", SKIPPED, f"not required: {cs_reason}"))
            tag_live: dict = {}
            rows += _check_ruleset("ruleset.tag", tag_exp, r.data, runner, base, admin, tag_live)
            rows.append(tag_floor_row(tag_live.get("ruleset")))
            creation_exp = P.tag_creation_ruleset_payload(cfg)
            if creation_exp is not None:
                rows += _check_ruleset("ruleset.tag_creation", creation_exp, r.data, runner, base, admin)
        else:
            reason = w or "unexpected response"
            rows += [Row("ruleset.branch", ERROR if k != "absent" else FAIL, f"rulesets list: {reason}"),
                     Row("ruleset.review", ERROR if k != "absent" else FAIL, f"rulesets list: {reason}"),
                     Row("ruleset.tag", ERROR if k != "absent" else FAIL, f"rulesets list: {reason}")]
            rows += code_owner_rows(runner, base, ctx.default_branch, cfg, admin)

    # Environments ------------------------------------------------------------
    cap = caps["environments"]
    rev_cap = caps["environment_reviewers"]
    if not cap.available:
        for name in cfg["environments"]:
            rows.append(Row(f"env.{name}", SKIPPED, cap.reason))
    else:
        # Read even when the config lists no environment: env.harness-main.floor is checked whatever
        # the config says (R2-M2).
        r = runner.get(f"{base}/environments?per_page=100")
        k, w = classify(r, admin)
        if k != "ok":
            for name in cfg["environments"]:
                rows.append(Row(f"env.{name}", ERROR, f"environments list: {w}"))
            rows.append(Row(f"env.{C.HARNESS_ENV}.floor", ERROR, f"environments list: {w}"))
            rows.append(Row(f"env.{C.SI_ENV}.floor", ERROR, f"environments list: {w}"))
        else:
            envs = {e.get("name"): e for e in (r.data or {}).get("environments", [])}
            for name, env_cfg in cfg["environments"].items():
                rows += _check_environment(name, env_cfg, envs.get(name), ctx, runner,
                                           base, admin, rev_cap)
            rows.append(harness_env_floor_row(envs.get(C.HARNESS_ENV), ctx, runner, base, admin))
            rows.append(si_env_floor_row(envs.get(C.SI_ENV), ctx, runner, base, admin, switch_on))

    # Actions -----------------------------------------------------------------
    act = cfg["actions"]
    r = runner.get(f"{base}/actions/permissions")
    k, w = classify(r, admin)
    if k == "ok":
        d = r.data or {}
        good = d.get("enabled") is True and d.get("allowed_actions") == act["allowed_actions"]
        rows.append(Row("actions.allowed_actions", PASS if good else FAIL,
                        f"enabled={d.get('enabled')} allowed_actions={d.get('allowed_actions')}"))
        if act["sha_pinning_required"]:
            if "sha_pinning_required" not in d:
                rows.append(Row("actions.sha_pinning_required", ERROR,
                                "field not returned by the API"))
            else:
                v = d.get("sha_pinning_required")
                rows.append(Row("actions.sha_pinning_required", PASS if v is True else FAIL,
                                f"sha_pinning_required={v}"))
    else:
        rows.append(Row("actions.allowed_actions", FAIL if k == "absent" else ERROR, w))
        if act["sha_pinning_required"]:
            rows.append(Row("actions.sha_pinning_required", FAIL if k == "absent" else ERROR, w))

    if act["allowed_actions"] == "selected":
        r = runner.get(f"{base}/actions/permissions/selected-actions")
        k, w = classify(r, admin)
        if k == "ok":
            d = r.data or {}
            diffs = []
            if d.get("github_owned_allowed") != act["github_owned_allowed"]:
                diffs.append(f"github_owned_allowed={d.get('github_owned_allowed')}")
            if d.get("verified_allowed") != act["verified_allowed"]:
                diffs.append(f"verified_allowed={d.get('verified_allowed')}")
            have = set(d.get("patterns_allowed") or [])
            want = set(act["patterns_allowed"])
            if have != want:
                diffs.append(f"extra {sorted(have - want)} missing {sorted(want - have)}")
            rows.append(Row("actions.selected_actions", FAIL if diffs else PASS,
                            "; ".join(diffs) if diffs else f"{len(want)} allowlisted patterns"))
        elif r.status == 409:
            rows.append(Row("actions.selected_actions", FAIL,
                            "HTTP 409: allowed_actions is not 'selected', so no allowlist applies"))
        else:
            rows.append(Row("actions.selected_actions", FAIL if k == "absent" else ERROR, w))

    r = runner.get(f"{base}/actions/permissions/workflow")
    k, w = classify(r, admin)
    if k == "ok":
        d = r.data or {}
        v = d.get("default_workflow_permissions")
        rows.append(Row("actions.default_token_permissions",
                        PASS if v == act["default_workflow_permissions"] else FAIL,
                        f"default_workflow_permissions={v}"))
        v = d.get("can_approve_pull_request_reviews")
        rows.append(Row("actions.can_approve_pull_requests",
                        PASS if v == act["can_approve_pull_request_reviews"] else FAIL,
                        f"can_approve_pull_request_reviews={v}"))
    else:
        rows += _error_rows(["actions.default_token_permissions",
                             "actions.can_approve_pull_requests"], w) if k != "absent" else [
            Row("actions.default_token_permissions", FAIL, w),
            Row("actions.can_approve_pull_requests", FAIL, w)]

    path, want = P.fork_pr_endpoint_and_payload(cfg, ctx)
    r = runner.get(f"{base}/{path}")
    k, w = classify(r, admin)
    rid = "actions.fork_pr_workflows"
    if k == "ok":
        d = r.data or {}
        if ctx.visibility == "public":
            v = d.get("approval_policy")
            rows.append(Row(rid, PASS if v == want["approval_policy"] else FAIL, f"approval_policy={v}"))
        else:
            run = d.get("run_workflows_from_fork_pull_requests")
            diffs = []
            if run != want["run_workflows_from_fork_pull_requests"]:
                diffs.append(f"run_workflows_from_fork_pull_requests={run}")
            if run:
                for key in ("send_write_tokens_to_workflows", "send_secrets_and_variables"):
                    if d.get(key):
                        diffs.append(f"{key}=True")
                if not d.get("require_approval_for_fork_pr_workflows"):
                    diffs.append("require_approval_for_fork_pr_workflows=False")
            rows.append(Row(rid, FAIL if diffs else PASS,
                            "; ".join(diffs) if diffs else f"run_workflows_from_fork_pull_requests={run}"))
    else:
        rows.append(Row(rid, FAIL if k == "absent" else ERROR, w))

    # Two-factor authentication -------------------------------------------------
    if cfg["access"]["require_two_factor"]:
        rows.append(two_factor_row(runner, owner, ctx))
    else:
        rows.append(Row("access.two_factor_required", SKIPPED, "off in baseline.toml ([access] require_two_factor = false)"))

    # OIDC subject template ---------------------------------------------------
    if cfg["oidc"]["expect_default_subject_template"]:
        r = runner.get(f"{base}/actions/oidc/customization/sub")
        k, w = classify(r, admin)
        if k == "ok":
            ud = (r.data or {}).get("use_default")
            prefix, _ = P.oidc_subject_prefix(owner, repo, r.data, m)
            rows.append(Row("oidc.subject_template", PASS if ud is True else FAIL,
                            f"default template: subjects are {prefix}:environment:<env>"
                            if ud is True else
                            f"custom template {r.data}: printed federated-credential subjects are wrong"))
        else:
            rows.append(Row("oidc.subject_template", ERROR, w))

    return rows, ctx


GITHOOKS_HOOK = ".githooks/pre-commit"


def githooks_row(runner, base: str, default_branch: str) -> Row:
    """3.4.0: is the local secret hook (.githooks/pre-commit, repo-baseline init writes it) on the
    default branch? Informational only: PASS when it is there, NOT_CONFIGURED otherwise (absent or
    unreadable), never FAIL or ERROR. The hook itself never blocks a commit without Gitleaks."""
    r = runner.get(f"{base}/contents/{GITHOOKS_HOOK}?ref={default_branch}")
    if 200 <= r.status < 300:
        return Row("local.githooks", PASS, f"{GITHOOKS_HOOK} on {default_branch}: the local secret hook is "
                                           "offered to every clone (developers need Gitleaks 8.25+)")
    why = "not on the default branch" if r.status == 404 else f"could not be read (HTTP {r.status})"
    return Row("local.githooks", NOT_CONFIGURED, f"{GITHOOKS_HOOK} {why}: run repo-baseline init (or "
                                                 "harness/bin/install-hooks.sh --target . --msbuild) and commit .githooks/")


# Where GitHub looks for CODEOWNERS, in its order (the first one found is used).
# Where GitHub looks for CODEOWNERS, in its order (the first one found is used).
CODEOWNERS_LOCATIONS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
# A file under /.github/ that every gate change touches: a workflow (the caller, the gate itself, or a
# new workflow that posts its own "Final verdict").
CODEOWNERS_PROBE_WORKFLOW = ".github/workflows/any-workflow.yml"
# The settings files that grant exceptions or decide who hears about what (3.3.0 fix G, A2 follow-up):
# each must have a real owner, checked one by one because a later CODEOWNERS line wins.
SETTINGS_FILES = C.SETTINGS_FILES
# The rest of the settings folder (app.yml, guard.yml, owners.yml, baselines, ...; 3.3.1, G4).
SETTINGS_SCOPE_FILES = C.SETTINGS_SCOPE_FILES


def _codeowners_regex(pattern: str):
    """A CODEOWNERS pattern (gitignore rules, without `!` and `[]`) as a regex over a repo path."""
    import re as _re
    pat = pattern.strip()
    anchored = pat.startswith("/") or "/" in pat.rstrip("/")
    pat = pat.lstrip("/")
    is_dir = pat.endswith("/")
    pat = pat.rstrip("/")
    out, i = "", 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out += "(?:.*/)?"; i += 3
        elif pat.startswith("/**", i) and i + 3 == len(pat):
            out += "/.*"; i += 3
        elif pat.startswith("**", i):
            out += ".*"; i += 2
        elif pat[i] == "*":
            out += "[^/]*"; i += 1
        elif pat[i] == "?":
            out += "[^/]"; i += 1
        else:
            out += _re.escape(pat[i]); i += 1
    head = "" if anchored else "(?:.*/)?"
    last = pat.rsplit("/", 1)[-1]
    if is_dir:
        tail = "/.*"
    elif last != "**" and ("*" in last or "?" in last):
        # GitHub: `docs/*` matches the files directly in docs/, not further nested files (R2-I5).
        tail = ""
    else:
        tail = "(?:/.*)?"
    return _re.compile(f"^{head}{out}{tail}$")


_OWNER_LOGIN = re.compile(r"^@[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_OWNER_TEAM = re.compile(r"^@[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
_OWNER_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def owner_shape_ok(word: str) -> bool:
    """A CODEOWNERS owner GitHub can bind: @login, @org/team or an e-mail address (R2-I5). Any other
    word (`nobody`, `TODO`) is not an owner."""
    return bool(_OWNER_LOGIN.match(word) or _OWNER_TEAM.match(word) or _OWNER_EMAIL.match(word))


def codeowners_owner(text: str, path: str) -> list[str]:
    """The owners of `path` under a CODEOWNERS text: the last matching line wins (an empty owner list
    there means nobody owns it)."""
    owners: list[str] | None = None
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        try:
            rx = _codeowners_regex(parts[0])
        except Exception:  # noqa: BLE001 - an unreadable pattern owns nothing
            continue
        if rx.match(path):
            owners = [o for o in parts[1:] if owner_shape_ok(o)]
    return owners or []


def codeowners_floor_row(runner, base: str, default_branch: str, cfg: dict,
                         writers: tuple[str, str] = ("ok", "")) -> Row:
    """codeowners.floor (3.3.0 fix A2): the default branch's CODEOWNERS names an owner for every file
    under /.github/ and for the baseline config's folder. A pull request that adds a workflow posting
    its own "Final verdict", or switches the gate off, changes /.github/; code owner review of that
    folder is what stops it in a same-repo pull request (GitHub counts a check or status posted with a
    job's own token as the required check). The ruleset's code owner review is checked in
    ruleset.branch.floor.approvals; this row checks what it binds to."""
    import base64
    rid = "codeowners.floor"
    br = cfg["branch_ruleset"]
    single = str(br.get("single_maintainer_reason") or "").strip() if br.get("single_maintainer") else ""

    def gap(detail: str) -> Row:
        # The single-maintainer escape (no second person to own anything): NOT_CONFIGURED, never PASS,
        # and only while one person can write (writers_check).
        if single and writers[0] != "ok":
            return Row(rid, FAIL if writers[0] == "fail" else ERROR, f"{writers[1]} ({detail})")
        return Row(rid, NOT_CONFIGURED, f"single maintainer: {single} ({detail})") if single else Row(rid, FAIL, detail)
    text, where = None, ""
    for loc in CODEOWNERS_LOCATIONS:
        r = runner.get(f"{base}/contents/{loc}?ref={default_branch}")
        if r.ok and isinstance(r.data, dict) and r.data.get("type") == "file":
            try:
                text = base64.b64decode(r.data.get("content") or "").decode("utf-8", "replace")
            except (ValueError, TypeError):
                return Row(rid, ERROR, f"{loc}: content not readable")
            where = loc
            break
        if r.status != 404:
            k, w = classify(r, True, f"{base}/contents/{loc}")
            return Row(rid, ERROR, f"{loc}: {w or 'unexpected response'}")
    if text is None:
        # 404 at every location: absent only if the token can read the repo's files at all (a token
        # without Contents: read may get 404 on a private repo); else ERROR, never a guess.
        root = runner.get(f"{base}/contents/?ref={default_branch}")
        if not root.ok:
            k, w = classify(root, False, f"{base}/contents/")
            return Row(rid, ERROR, f"cannot read the repo's files to find CODEOWNERS: {w or 'HTTP ' + str(root.status)}; "
                                   "give the token the fine-grained permission 'Contents: read'")
        return gap("no CODEOWNERS on the default branch (.github/, root or docs/): code owner review binds "
                   "to nothing, so a change to the workflows needs no code owner")
    # GitHub's own reading of the file (R2-I5): an unknown owner, a team without write access, a bad
    # pattern. A line GitHub cannot use binds nobody, whatever its text says. Contents: read.
    er = runner.get(f"{base}/codeowners/errors?ref={default_branch}")
    if not er.ok or not isinstance(er.data, dict) or not isinstance(er.data.get("errors"), list):
        k, w = classify(er, True, f"{base}/codeowners/errors")
        return Row(rid, ERROR, f"cannot read GitHub's CODEOWNERS errors: {w or 'unexpected response'}; "
                               "give the token the fine-grained permission 'Contents: read'")
    if er.data["errors"]:
        errs = er.data["errors"]
        shown = "; ".join(f"line {e.get('line')}: {e.get('kind')} {str(e.get('source') or '').strip()!r}"
                          for e in errs[:5])
        return Row(rid, FAIL, f"{where}: GitHub reports {len(errs)} error(s) and ignores those owners ({shown}"
                              + (", ..." if len(errs) > 5 else "") + ")")
    cfg_path = str(cfg.get("config_path_in_repo") or "").lstrip("/")
    sdir = C.settings_dir_in_repo(cfg)
    probes = ([CODEOWNERS_PROBE_WORKFLOW, ".github/CODEOWNERS"] + ([cfg_path] if cfg_path else [])
              + [f"{sdir}/{n}" if sdir else n for n in SETTINGS_FILES + SETTINGS_SCOPE_FILES]
              # 4.0.0 (B1): the agent-locked paths outside the settings folder (agent instructions,
              # .claude/, git attributes, scanner ignore files, local actions).
              + [p for p in SI.AGENT_LOCKED_PROBES if p not in (cfg_path, ".github/CODEOWNERS")])
    # An owner still named CHANGE-ME is nobody.
    missing = [p for p in probes if not [o for o in codeowners_owner(text, p) if C.PLACEHOLDER not in o]]
    if missing:
        return gap(f"{where}: no code owner for {', '.join(missing)} (add /.github/, the settings folder "
                   "and the agent-locked paths with an owner team; repo-baseline init writes that block)")
    return Row(rid, PASS, f"{where}: /.github/, {cfg_path or 'the baseline config'}, the settings files in "
                          f"{sdir or 'the repo root'} ({', '.join(SETTINGS_FILES + SETTINGS_SCOPE_FILES)}) and the "
                          f"agent-locked paths ({', '.join(p for p, _ in SI.AGENT_LOCKED_PATTERNS)}) have code owners")


# ---------------------------------------------------------------- code owners (4.0.0-beta.5, B5E)

def read_text(runner, base: str, path: str, ref: str) -> tuple[str, str | None, str]:
    """("ok", text, "") | ("absent", None, "") | ("error", None, why) for a file on ref."""
    import base64
    r = runner.get(f"{base}/contents/{path}?ref={ref}")
    if r.ok and isinstance(r.data, dict) and r.data.get("type") == "file":
        try:
            return "ok", base64.b64decode(r.data.get("content") or "").decode("utf-8", "replace"), ""
        except (ValueError, TypeError):
            return "error", None, f"{path}: content not readable"
    if r.status == 404:
        return "absent", None, ""
    _k, w = classify(r, True, f"{base}/contents/")
    return "error", None, f"{path}: {w or 'unexpected response'}"


def integrity_ready(runner, base: str, branch: str, cfg: dict) -> tuple[dict | None, str]:
    """{check: its workflow is on the default branch} (MF1), or (None, why) when a file could not be read. An
    add-on check (C.ADDON_CHECKS) also needs the add-on's fragment: on the default branch in the harness repo, in
    this harness folder for a product repo. Without it the check is never required, whatever the caller holds."""
    out: dict = {}
    frag = C.addon_fragment_on_branch(cfg)
    if frag is None:
        addon = C.addon_fragment_local()
    else:
        kind, _t, why = read_text(runner, base, frag, branch)
        if kind == "error":
            return None, why
        addon = kind == "ok"
    for check, wf, needle in C.integrity_checks(cfg):
        out[check] = False
        if check in C.ADDON_CHECKS and not addon:
            continue
        for path in (wf, *C.WORKFLOW_ALIASES.get(wf, ())):
            kind, text, why = read_text(runner, base, path, branch)
            if kind == "error":
                return None, why
            if kind == "ok" and needle in (text or ""):
                out[check] = True
                break
    return out, ""


def beta_not_required_row(*rulesets) -> Row:
    """ruleset.branch.beta_not_required (4.0.0-beta.7): no ruleset read here requires the beta run's check
    ("Beta checks (beta)", any context holding it). The beta checks only warn; a required one would block
    every pull request on a run that is skipped when there is no beta check."""
    rid = "ruleset.branch.beta_not_required"
    have = []
    for rs in rulesets:
        rules = {x.get("type"): (x.get("parameters") or {}) for x in (rs or {}).get("rules") or []}
        have += [c.get("context") for c in rules.get("required_status_checks", {}).get("required_status_checks") or []]
    beta = C.requires_beta(have)
    if beta:
        return Row(rid, FAIL, f"required: {', '.join(beta)}; the beta checks only warn and are never required "
                              "(remove it from the ruleset; repo-baseline plan --apply writes the ruleset without it)")
    return Row(rid, PASS, f"\"{C.BETA_CHECK}\" is not required by the harness rulesets (branch and review; "
                          "other rulesets and classic branch protection are not read here)")


def integrity_checks_row(cfg: dict, ready: dict | None, why: str, live: dict | None) -> Row:
    """ruleset.branch.integrity_checks: each integrity check is required once its workflow is on the default
    branch, and only then (MF1)."""
    rid = "ruleset.branch.integrity_checks"
    if ready is None:
        return Row(rid, ERROR, f"cannot tell which integrity workflows are on the default branch: {why}")
    rules = {x.get("type"): (x.get("parameters") or {}) for x in (live or {}).get("rules") or []}
    have = {c.get("context") for c in rules.get("required_status_checks", {}).get("required_status_checks") or []}
    missing, pending, ok = [], [], []
    for check, wf, _n in C.integrity_checks(cfg):
        if not ready.get(check):
            pending.append(f"\"{check}\" (add after {wf} is on the default branch"
                           + (", with the add-on installed)" if check in C.ADDON_CHECKS else ")"))
        elif check in have:
            ok.append(check)
        else:
            missing.append(check)
    if missing:
        return Row(rid, FAIL, f"not required although the workflow is on the default branch: {', '.join(missing)} "
                              "(repo-baseline plan --apply adds it)")
    if pending:
        return Row(rid, SKIPPED, "; ".join(pending) + (f"; required: {', '.join(ok)}" if ok else ""))
    return Row(rid, PASS, f"required: {', '.join(ok)}")


def bypass_uses_row(runner, base: str, branch: str, owner: str) -> Row:
    """ruleset.review.bypass_uses (Q18): every bypass on the default branch in the last month, listed. Never PASS:
    the single-owner bypass is an accepted gap, and this row is where each use shows."""
    rid = "ruleset.review.bypass_uses"
    path = f"{base}/rulesets/rule-suites?ref=refs/heads/{branch}&time_period=month&rule_suite_result=bypass&per_page=100"
    r = runner.get(path)
    if not r.ok or not isinstance(r.data, list):
        _k, w = classify(r, True, path)
        return Row(rid, ERROR, f"cannot list the bypasses: {w or 'unexpected response'}")
    uses = [f"{x.get('actor_name')} {str(x.get('pushed_at') or '')[:10]} {str(x.get('after_sha') or '')[:7]}"
            for x in r.data if isinstance(x, dict)]
    if not uses:
        return Row(rid, NOT_CONFIGURED, f"single code owner {owner} may bypass the review ruleset; no bypass in the last month")
    others = sorted({str(x.get("actor_name")) for x in r.data if isinstance(x, dict)
                     if C.norm_login(str(x.get("actor_name"))) != C.norm_login(owner)})
    head = f"{len(uses)}{'+' if len(uses) >= 100 else ''} bypass(es) in the last month: {'; '.join(uses[:20])}"
    if others:
        return Row(rid, FAIL, f"{head}; by someone other than the single owner: {', '.join(others)}")
    return Row(rid, NOT_CONFIGURED, f"single code owner {owner}: {head}")


def agent_logins(runner, base: str, cfg: dict) -> list[str]:
    """The configured agent logins: HARNESS_AGENT_LOGINS and HARNESS_SI_WRITER_LOGINS (repo variables, and the
    values in [harness_variables] self_improve)."""
    out: list[str] = []
    vals = [str(v) for k, v in (cfg["harness_variables"].get("self_improve") or {}).items()
            if k in (SI.names.VAR_AGENT_LOGINS, SI.names.VAR_WRITER_LOGINS)]
    for name in (SI.names.VAR_AGENT_LOGINS, SI.names.VAR_WRITER_LOGINS):
        r = runner.get(f"{base}/actions/variables/{name}")
        if r.ok and isinstance(r.data, dict):
            vals.append(str(r.data.get("value") or ""))
    for v in vals:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def code_owner_rows(runner, base: str, branch: str, cfg: dict, admin: bool) -> list[Row]:
    """code_owners.recorded, codeowners.integrity_block and codeowners.agents (B5E)."""
    from . import owners as O
    rows: list[Row] = []
    recorded = C.code_owner_logins(cfg)
    if not recorded or any(C.PLACEHOLDER.lower() in x for x in recorded):
        rows.append(Row("code_owners.recorded", FAIL, "no code owners recorded in [code_owners] of baseline.toml: run "
                                                      "repo-baseline code-owners --owners LOGIN[,LOGIN]"))
    else:
        fb = str(cfg["code_owners"].get("single_owner_fallback") or "")
        rows.append(Row("code_owners.recorded", PASS, f"owners {', '.join(recorded)}" + (f"; one owner, fallback {fb}" if fb else "")))
    text, where = None, ""
    for loc in CODEOWNERS_LOCATIONS:
        kind, t, why = read_text(runner, base, loc, branch)
        if kind == "error":
            return rows + [Row("codeowners.integrity_block", ERROR, why), Row("codeowners.agents", ERROR, why)]
        if kind == "ok":
            text, where = t, loc
            break
    agents = agent_logins(runner, base, cfg)
    if text is None:
        rows.append(Row("codeowners.integrity_block", FAIL, "no CODEOWNERS on the default branch: run repo-baseline init"))
        rows.append(Row("codeowners.agents", PASS, "no CODEOWNERS"))
        return rows
    bad = [x for x in O.owners_in(text) if C.is_agent_login(x, agents)]
    rows.append(Row("codeowners.agents", FAIL if bad else PASS,
                    f"{where} names an agent or bot as a code owner: {', '.join(bad)}; remove it (an agent never approves "
                    "a change to the integrity paths)" if bad else f"{where}: no agent or bot is a code owner"))
    rid = "codeowners.integrity_block"
    if not recorded:
        rows.append(Row(rid, FAIL, "no recorded code owners to build the block from: run repo-baseline code-owners"))
        return rows
    try:
        want = O.integrity_block(cfg)
    except O.OwnersError as exc:
        rows.append(Row(rid, ERROR, str(exc)))
        return rows
    _pre, have, _post = O.split(text)
    if have is None:
        rows.append(Row(rid, FAIL, f"{where} has no '{O.BEGIN}' block: run repo-baseline code-owners, then merge the CODEOWNERS "
                                   "change by pull request"))
        return rows
    after = O.owner_lines_after(text)
    if after:
        rows.append(Row(rid, FAIL, f"{where}: {len(after)} owner line(s) after the integrity block override it (later "
                                   f"lines win): {'; '.join(after[:5])}"))
        return rows
    if have.strip() != want.strip():
        sets = O.block_owner_sets(have)
        wanted = frozenset(C.integrity_block_owners(cfg))
        if sets != {wanted}:
            shown = sorted(", ".join(sorted(x)) for x in sets)
            rows.append(Row(rid, FAIL, f"{where}: the block names {shown}, the recorded owners are "
                                       f"{', '.join(sorted(wanted))}: run repo-baseline code-owners"))
        else:
            hl, wl = set(have.splitlines()), set(want.splitlines())
            diff = [f"-{x.split()[0]}" for x in sorted(wl - hl) if x.strip() and not x.startswith("#")]
            diff += [f"+{x.split()[0]}" for x in sorted(hl - wl) if x.strip() and not x.startswith("#")]
            rows.append(Row(rid, FAIL, f"{where}: the block differs from what init writes ({', '.join(diff[:8]) or 'comments'}): "
                                       "run repo-baseline code-owners"))
        return rows
    rows.append(Row(rid, PASS, f"{where}: the integrity block is last and names {', '.join(C.integrity_block_owners(cfg))}"))
    return rows


def harness_env_floor_row(env, ctx: Context, runner, base: str, admin: bool) -> Row:
    """env.harness-main.floor, whatever the config lists (I8 addendum). The environment holds the
    harness secrets and is the Azure identity's OIDC subject, so it must deploy from the default
    branch only. When it does not exist but the Azure identity is set up (HARNESS_AZURE_CLIENT_ID), the
    first workflow that names it would create it with no branch limit: FAIL."""
    rid = f"env.{C.HARNESS_ENV}.floor"
    if env is None:
        v = runner.get(f"{base}/actions/variables/HARNESS_AZURE_CLIENT_ID")
        if v.ok:
            return Row(rid, FAIL, f"HARNESS_AZURE_CLIENT_ID is set but environment '{C.HARNESS_ENV}' does not exist: a workflow "
                                  "that names it creates it with no branch limit (add it to baseline.toml and apply)")
        k, w = classify(v, admin)
        if k == "absent":
            return Row(rid, PASS, f"no '{C.HARNESS_ENV}' environment and no Azure identity variable")
        return Row(rid, ERROR, f"HARNESS_AZURE_CLIENT_ID: {w}")
    dbp = env.get("deployment_branch_policy")
    if not dbp or not dbp.get("custom_branch_policies") or dbp.get("protected_branches"):
        return Row(rid, FAIL, f"policy={dbp} (want the default branch only)")
    r = runner.get(f"{base}/environments/{C.HARNESS_ENV}/deployment-branch-policies?per_page=100")
    k, w = classify(r, admin)
    if k != "ok":
        return Row(rid, ERROR, w)
    have = {(x.get("name"), x.get("type", "branch")) for x in (r.data or {}).get("branch_policies", [])}
    want = {(ctx.default_branch, "branch")}
    return Row(rid, PASS if have == want else FAIL,
               f"deploys from {sorted(have)}" + ("" if have == want else f" (want {sorted(want)})"))


def self_improve_switch_row(runner, base: str, admin: bool) -> tuple[Row, bool | None]:
    """(variables.HARNESS_SELF_IMPROVE, on): informational, never a failure. repo-baseline never sets the
    switch (`setup.sh self-improve on|off` does). on is None when the variable cannot be read."""
    rid = f"variables.{SI.VAR_SWITCH}"
    r = runner.get(f"{base}/actions/variables/{SI.VAR_SWITCH}")
    k, w = classify(r, admin)
    if k == "absent":
        return Row(rid, PASS, "not set: self-improvement is off (the default)"), False
    if k != "ok":
        return Row(rid, ERROR, w), None
    on = SI.variable_on(str((r.data or {}).get("value", "")))
    return Row(rid, PASS, ("on: self-improvement runs in this repo (setup.sh self-improve off stops it)" if on
                           else "set but not \"on\": self-improvement is off")), on


def self_improve_secrets_row(runner, base: str, admin: bool, switch_on: bool | None) -> Row:
    """secrets.self_improve (4.0.0): no self-improvement secret at repo level, and none from the
    organisation visible to this repo. Those are readable by a workflow on any branch of the repo, a pull
    request branch included; the environment harness-self-improve (default branch only) is the one
    place for them. Names only: a secret's value is never returned by GitHub or read here.
    Secrets: read. Unreadable: ERROR while self-improvement is on, NOT_CONFIGURED while it is off."""
    rid = "secrets.self_improve"
    found: list[str] = []
    for path, where in ((f"{base}/actions/secrets?per_page=100", "repo"),
                        (f"{base}/actions/organization-secrets?per_page=100", "organisation")):
        r = runner.get(path)
        k, w = classify(r, admin)
        if k == "absent":
            continue
        if k != "ok" or not isinstance(r.data, dict):
            why = f"cannot list {where} secret names: {w or 'unexpected response'}"
            if switch_on is False:
                return Row(rid, NOT_CONFIGURED, f"{why}; self-improvement is off")
            return Row(rid, ERROR, why)
        found += [f"{n} ({where})" for n in SI.secret_hits(r.data)]
    if found:
        return Row(rid, FAIL, f"self-improvement secret(s) readable by every workflow of the repo: {', '.join(found)}. "
                              f"Delete them there and add them to environment '{SI.ENVIRONMENT}' (default branch only)")
    return Row(rid, PASS, f"no self-improvement secret at repo or organisation level (they belong in environment "
                          f"'{SI.ENVIRONMENT}')")


def si_env_floor_row(env, ctx: Context, runner, base: str, admin: bool, switch_on: bool | None) -> Row:
    """env.harness-self-improve.floor (4.0.0), whatever the config lists. The environment holds every
    self-improvement secret, so it deploys from the default branch only: a workflow on a pull request
    branch cannot read them. Missing while self-improvement is on: the first job that names it would
    create it with no branch limit (FAIL)."""
    rid = f"env.{SI.ENVIRONMENT}.floor"
    if env is None:
        if switch_on:
            return Row(rid, FAIL, f"{SI.VAR_SWITCH} is on but environment '{SI.ENVIRONMENT}' does not exist: a job "
                                  "that names it creates it with no branch limit (add it to baseline.toml and apply)")
        if switch_on is None:
            return Row(rid, ERROR, f"environment '{SI.ENVIRONMENT}' does not exist and {SI.VAR_SWITCH} cannot be read")
        return Row(rid, PASS, f"no '{SI.ENVIRONMENT}' environment and self-improvement is off")
    dbp = env.get("deployment_branch_policy")
    if not dbp or not dbp.get("custom_branch_policies") or dbp.get("protected_branches"):
        return Row(rid, FAIL, f"policy={dbp} (want the default branch only)")
    r = runner.get(f"{base}/environments/{SI.ENVIRONMENT}/deployment-branch-policies?per_page=100")
    k, w = classify(r, admin)
    if k != "ok":
        return Row(rid, ERROR, w)
    have = {(x.get("name"), x.get("type", "branch")) for x in (r.data or {}).get("branch_policies", [])}
    want = {(ctx.default_branch, "branch")}
    return Row(rid, PASS if have == want else FAIL,
               f"deploys from {sorted(have)}" + ("" if have == want else f" (want {sorted(want)})"))


TWO_FACTOR_PERMISSION = ("an organisation owner's token, or the fine-grained organisation permission "
                         "'Administration: read'")  # VERIFY against GitHub's per-endpoint permission table
PERSONAL_TWO_FACTOR = ("personal account: GitHub has no setting that makes collaborators on a personal account's repo use "
                       "two-factor authentication, and no token can read another user's two-factor status. Move the repo "
                       "to an organisation that requires two-factor authentication, or confirm each collaborator by hand "
                       "(GH-ACCESS lists them)")


def two_factor_row(runner, owner: str, ctx: Context) -> Row:
    """access.two_factor_required: the owning organisation requires two-factor authentication.
    PASS only when GitHub returns two_factor_requirement_enabled=true. The field is shown to
    organisation owners only, so a missing field is ERROR (cannot read), never PASS."""
    rid = "access.two_factor_required"
    if not ctx.owner_is_org:
        return Row(rid, NOT_CONFIGURED, PERSONAL_TWO_FACTOR)
    r = runner.get(f"orgs/{owner}")
    if not r.ok or not isinstance(r.data, dict):
        msg = (r.data or {}).get("message", "") if isinstance(r.data, dict) else (r.error or "")
        return Row(rid, ERROR, f"HTTP {r.status}: cannot read organisation {owner}; needs {TWO_FACTOR_PERMISSION}. {msg}".strip())
    v = r.data.get("two_factor_requirement_enabled")
    if v is None:
        return Row(rid, ERROR, f"two_factor_requirement_enabled not returned: the token needs {TWO_FACTOR_PERMISSION}")
    if v is True:
        return Row(rid, PASS, "organisation requires two-factor authentication")
    return Row(rid, FAIL, "organisation does not require two-factor authentication: turn on Organization settings > "
                          "Authentication security > Require two-factor authentication (members without it are removed; "
                          "warn them first)")


def _check_environment(name, env_cfg, env, ctx, runner, base, admin, rev_cap) -> list[Row]:
    p = f"env.{name}"
    has_reviewers = bool(env_cfg["required_reviewers"] or env_cfg["reviewer_teams"])
    if env is None:
        return [Row(f"{p}.exists", FAIL, f"environment '{name}' not found; "
                                        "its protection settings are not checked")]
    rows = [Row(f"{p}.exists", PASS, "present")]

    dbp = env.get("deployment_branch_policy")
    if env_cfg["deploy_from"] == "any":
        rows.append(Row(f"{p}.deployment_branches", PASS if dbp is None else FAIL,
                        "all branches" if dbp is None else f"policy={dbp} (want all branches)"))
    elif not dbp or not dbp.get("custom_branch_policies") or dbp.get("protected_branches"):
        rows.append(Row(f"{p}.deployment_branches", FAIL,
                        f"policy={dbp} (want custom branch and tag policies)"))
    else:
        r = runner.get(f"{base}/environments/{name}/deployment-branch-policies?per_page=100")
        k, w = classify(r, admin)
        if k != "ok":
            rows.append(Row(f"{p}.deployment_branches", ERROR, w))
        else:
            have = {(x.get("name"), x.get("type", "branch")) for x in (r.data or {}).get("branch_policies", [])}
            want = {(x["name"], x["type"]) for x in P.deployment_branch_policies(env_cfg, ctx.default_branch)}
            ok = have == want
            detail = ", ".join(f"{t}:{n}" for n, t in sorted(have)) or "none"
            if not ok:
                detail += f" (want {', '.join(f'{t}:{n}' for n, t in sorted(want))})"
            rows.append(Row(f"{p}.deployment_branches", PASS if ok else FAIL, detail))

    if has_reviewers:
        if not rev_cap.available:
            # Configured but not possible on this plan: never a pass, named in the result reason.
            for s in ("reviewers", "prevent_self_review", "wait_timer", "admin_bypass"):
                rows.append(Row(f"{p}.{s}", NOT_CONFIGURED, rev_cap.reason))
        else:
            rules = env.get("protection_rules") or []
            rr = next((x for x in rules if x.get("type") == "required_reviewers"), None)
            wt = next((x for x in rules if x.get("type") == "wait_timer"), None)
            have = set()
            for rv in (rr or {}).get("reviewers", []):
                who = rv.get("reviewer") or {}
                have.add(("User", who.get("login")) if rv.get("type") == "User" else ("Team", who.get("slug")))
            want = {("User", u) for u in env_cfg["required_reviewers"]} | \
                   {("Team", t) for t in env_cfg["reviewer_teams"]}
            rows.append(Row(f"{p}.reviewers", PASS if have == want else FAIL,
                            f"{sorted(n for _, n in have)}" + ("" if have == want
                                                               else f" (want {sorted(n for _, n in want)})")))
            psr = (rr or {}).get("prevent_self_review")
            rows.append(Row(f"{p}.prevent_self_review",
                            PASS if bool(psr) == env_cfg["prevent_self_review"] else FAIL,
                            f"prevent_self_review={psr}"))
            wv = (wt or {}).get("wait_timer", 0)
            rows.append(Row(f"{p}.wait_timer", PASS if wv == env_cfg["wait_timer"] else FAIL,
                            f"wait_timer={wv}"))
            rows.append(admin_bypass_row(p, env))
    return rows


def admin_bypass_row(p: str, env: dict) -> Row:
    """env.<name>.admin_bypass (3.3.1, R2-331-4): an environment with reviewers must not let a repo
    admin deploy past them (GitHub's default, can_admins_bypass true). A missing field is ERROR."""
    rid = f"{p}.admin_bypass"
    if "can_admins_bypass" not in env:
        return Row(rid, ERROR, "can_admins_bypass not returned: cannot tell whether an admin can skip the reviewers")
    v = env.get("can_admins_bypass")
    if v is False:
        return Row(rid, PASS, "can_admins_bypass=false: nobody deploys past the reviewers")
    return Row(rid, FAIL, f"can_admins_bypass={v}: a repo admin can deploy without the reviewers' approval "
                          "(apply sends false)")


# ---------------------------------------------------------------- summary and result file

def summarise(rows: list[Row]) -> dict:
    counted = [r for r in rows if r.status not in UNCOUNTED]
    passed = sum(1 for r in counted if r.status == PASS)
    fails = sum(1 for r in counted if r.status == FAIL)
    errors = sum(1 for r in counted if r.status == ERROR)
    total = len(counted)
    not_configured = sum(1 for r in rows if r.status == NOT_CONFIGURED)
    skipped = len(rows) - total - not_configured
    if fails:
        status, code, reason = FAIL, EXIT_FAIL, f"drift fail={fails} error={errors}"
    elif errors:
        status, code, reason = ERROR, EXIT_ERROR, f"unreadable error={errors}"
    elif total == 0:
        status, code, reason = ERROR, EXIT_ERROR, "no_checks"
    elif passed != total:
        status, code, reason = ERROR, EXIT_ERROR, "passed_not_equal_total"
    else:
        status, code, reason = PASS, EXIT_PASS, "all_settings_match"
    if skipped and status == PASS:
        reason += f" skipped={skipped}"
    if not_configured and status == PASS:
        reason += f" not_configured={not_configured}"
    return {"status": status, "exit": code, "reason": reason, "passed": passed,
            "total": total, "fails": fails, "errors": errors, "skipped": skipped,
            "not_configured": not_configured}


def run_id() -> str:
    rid, attempt = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if rid:
        return f"{rid}-{attempt}"
    return "local-" + _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def result_detail(rows: list[Row]) -> str:
    """One line for the result file's DETAIL (the run summary, Azure and the dashboard show it): every
    NOT_CONFIGURED row with its reason, then the ids of FAIL and ERROR rows. At most 400 characters."""
    parts = [f"{r.id} NOT_CONFIGURED: {r.detail.split(':', 1)[0]}: {r.detail.split(':', 1)[-1].split('.')[0].strip()}"
             for r in rows if r.status == NOT_CONFIGURED]
    for st in (FAIL, ERROR):
        ids = [r.id for r in rows if r.status == st]
        if ids:
            parts.append(f"{st}: {', '.join(ids)}")
    return " ".join("; ".join(parts).split())[:400]


def write_result(path: Path, check_id: str, status: str, reason: str,
                 passed: int = 0, total: int = 0, new_findings: int = 0, detail: str = "") -> None:
    """Write the harness key-value result file. Refuses PASS unless PASSED == TOTAL > 0."""
    if status == PASS and (passed != total or total == 0):
        status, reason = ERROR, "pass_refused_passed_not_equal_total"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join([
        f"CHECK_ID={check_id}",
        f"STATUS={status}",
        f"REASON={reason.replace(' ', '_')}",
        f"PASSED={passed}",
        f"TOTAL={total}",
        f"NEW_FINDINGS={new_findings}",
        "BACKLOG_FINDINGS=0",
        f"RUN_ID={run_id()}",
        f"COMMIT={os.environ.get('GITHUB_SHA', 'none')}",
    ] + ([f"DETAIL={' '.join(detail.split())[:400]}"] if detail.strip() else [])) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(body)
    tmp.replace(path)


def render_report(rows: list[Row], summary: dict, repo: str, ctx: Context | None, admin_note: str) -> str:
    lines = [f"Drift report for `{repo}`", ""]
    if ctx:
        lines.append(f"Repo: visibility={ctx.visibility}, default branch={ctx.default_branch}, "
                     f"owner is {'an organisation' if ctx.owner_is_org else 'a user account'}. {admin_note}")
        lines.append("")
    lines += ["| Setting | Result | Detail |", "|---|---|---|"]
    for r in rows:
        lines.append(f"| `{r.id}` | {r.status} | {r.detail.replace('|', '/')} |")
    lines += ["", f"STATUS={summary['status']} PASSED={summary['passed']} TOTAL={summary['total']} "
                  f"FAIL={summary['fails']} ERROR={summary['errors']} SKIPPED={summary['skipped']} "
                  f"NOT_CONFIGURED={summary.get('not_configured', 0)} "
                  f"exit={summary['exit']}"]
    return "\n".join(lines)
