"""Command line for repo-baseline.

    plan --repo owner/name           dry run: print every API call, change nothing
    plan --repo owner/name --apply   apply the baseline (asks for confirmation)
    verify    read-only drift report and harness result file
    generate  write dependabot.yml and CODEOWNERS templates to out/
    oidc      print the Entra federated-credential subjects (exact prefix read from GitHub)
    code-owners --owners A,B [--fallback F] [--repo O/R] [--repo-root DIR]
              the upgrade step: add or update only [code_owners] in the existing baseline.toml and the
              generated CODEOWNERS block (every other line kept)
    owners-block --codeowners FILE [--check]
              write (or check) the generated integrity block at the end of a CODEOWNERS file from
              [code_owners] in --config (the harness repo, which has no init; init writes it elsewhere)
    init --repo owner/name [--config ANSWERS.toml --yes] [--apply]
              ask for the dev lead, security owner, approvals and reviewers (or read them from an
              answers file), check the users and teams exist with write access, write
              <settings>/baseline.toml, owners.yml and the CODEOWNERS block, then plan (--apply: apply)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from . import config as C
from . import generate as G
from . import payloads as P
from . import planner as PL
from . import selfimprove as SI
from . import verify as V
from .gh import GhRunner, WriteRefused
from .payloads import Context

TOOL_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = TOOL_DIR / "baseline.toml"
DEFAULT_OUT = TOOL_DIR / "out"


def offline_context(cfg: dict, owner: str, repo: str) -> Context:
    return Context(owner, repo, cfg["expected_visibility"], cfg["plan"], cfg["tier"],
                   cfg["default_branch_fallback"])


def resolve(cfg: dict, owner: str, repo: str, runner) -> tuple[Context, PL.Existing, list[str]]:
    """Read-only lookups that make --apply exact and idempotent."""
    problems: list[str] = []
    base = f"repos/{owner}/{repo}"
    meta = runner.get(base)
    if not meta.ok:
        raise SystemExit(_err(f"cannot read {owner}/{repo} (HTTP {meta.status}). {meta.error}", 2))
    m = meta.data or {}
    admin = bool((m.get("permissions") or {}).get("admin"))
    ctx = Context(owner, repo, m.get("visibility") or "private", cfg["plan"], cfg["tier"],
                  m.get("default_branch") or cfg["default_branch_fallback"],
                  owner_is_org=(m.get("owner") or {}).get("type") == "Organization",
                  resolved=True, admin=admin)
    if not admin:
        problems.append("token does not have admin on the repo; every write would fail")
    if ctx.visibility != cfg["expected_visibility"]:
        problems.append(f"repo visibility is {ctx.visibility}, config expects {cfg['expected_visibility']}")
    ex = PL.Existing()
    for name in (*P.VARIABLE_NAMES, *SI.managed_values(cfg)):
        v = runner.get(f"{base}/actions/variables/{name}")
        if v.ok:
            ex.variables[name] = str((v.data or {}).get("value", ""))
        elif v.status == 404:
            ex.variables[name] = None
        else:
            problems.append(f"cannot read repo variable {name} (HTTP {v.status})")
    r = runner.get(f"{base}/rulesets?includes_parents=false&per_page=100")
    if r.ok and isinstance(r.data, list):
        ex.rulesets = {x["name"]: x["id"] for x in r.data if x.get("source_type", "Repository") == "Repository"}
    elif r.status != 404:
        problems.append(f"cannot list rulesets (HTTP {r.status})")
    # The live rulesets this tool manages, so the plan is a diff and apply can refuse to drop rules.
    for name in (cfg["branch_ruleset"]["name"], cfg["branch_ruleset"]["review_name"], cfg["tag_ruleset"]["name"],
                 cfg["tag_ruleset"]["creation_name"]):
        if name not in ex.rulesets:
            continue
        d = runner.get(f"{base}/rulesets/{ex.rulesets[name]}")
        if d.ok and isinstance(d.data, dict) and "rules" in d.data:
            ex.ruleset_detail[name] = d.data
        else:
            problems.append(f"cannot read ruleset '{name}' (HTTP {d.status}): the plan cannot be compared with it")
    # 4.0.0-beta.5 (B5E): MF1, each integrity check is required only once its workflow is on the default branch;
    # and the single owner's user id for the review ruleset's bypass.
    ready, why = V.integrity_ready(runner, base, ctx.default_branch, cfg)
    if ready is None:
        problems.append(f"cannot read the integrity workflows on the default branch ({why}): no integrity check is added")
    ctx.integrity_ready = ready
    owner = C.review_bypass_owner(cfg)
    if owner:
        u = runner.get(f"users/{owner}")
        if u.ok and isinstance(u.data, dict) and u.data.get("id") is not None:
            ctx.user_ids[owner] = u.data["id"]
        else:
            problems.append(f"code owner '{owner}' not found (HTTP {u.status}): the review ruleset's bypass needs the user id")
    for name, env in C.plan_environments(cfg).items():
        for login in env["required_reviewers"]:
            u = runner.get(f"users/{login}")
            if u.ok:
                ex.reviewer_ids[login] = u.data["id"]
            else:
                problems.append(f"reviewer '{login}' not found (HTTP {u.status})")
        for slug in env["reviewer_teams"]:
            if not ctx.owner_is_org:
                problems.append(f"team reviewer '{slug}' needs an org-owned repo")
                continue
            t = runner.get(f"orgs/{owner}/teams/{slug}")
            if t.ok:
                ex.team_ids[slug] = t.data["id"]
            else:
                problems.append(f"team '{slug}' not found (HTTP {t.status})")
        p = runner.get(f"{base}/environments/{name}/deployment-branch-policies?per_page=100")
        if p.ok:
            ex.branch_policies[name] = {(x["name"], x.get("type", "branch"))
                                        for x in (p.data or {}).get("branch_policies", [])}
    got, status = list_labels(runner, base)
    if got is not None:
        ex.labels = got
    else:
        problems.append(f"cannot list labels (HTTP {status})")
    return ctx, ex, problems


def list_labels(runner, base: str, max_pages: int = 10) -> tuple[set[str] | None, int]:
    """(label names in lower case, 0), or (None, HTTP status) when they cannot be listed. Pages past 100
    labels (4.0.0: the self-improvement labels add 22 to the Dependabot ones and GitHub's defaults)."""
    names: set[str] = set()
    for page in range(1, max_pages + 1):
        r = runner.get(f"{base}/labels?per_page=100" + ("" if page == 1 else f"&page={page}"))
        if not r.ok or not isinstance(r.data, list):
            return None, r.status
        names |= {str(x.get("name", "")).lower() for x in r.data}
        if len(r.data) < 100:
            break
    return names, 0


def _err(msg: str, code: int) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return code


def cmd_plan(args, cfg) -> int:
    owner, repo = C.parse_repo(args.repo)
    left = C.placeholders(cfg)
    if args.apply:
        return cmd_apply(args, cfg, owner, repo, left)
    if args.resolve:
        ctx, existing, problems = resolve(cfg, owner, repo, GhRunner(allow_writes=False))
    else:
        ctx, existing, problems = offline_context(cfg, owner, repo), None, []
    steps = PL.build_plan(cfg, ctx, existing)
    print(f"# DRY RUN: nothing is changed. Target {ctx.full_name}")
    print(f"tier={cfg['tier']} plan={cfg['plan']} visibility={ctx.visibility} "
          f"default_branch={ctx.default_branch} "
          f"({'read from the repo' if ctx.resolved else 'assumed from config, no network calls'})")
    for p in problems:
        print(f"WARNING: {p}")
    gap = C.single_maintainer_gap(cfg)
    if gap:
        print(f"WARNING: {gap}. verify reports ruleset.branch.floor.approvals as NOT_CONFIGURED, never PASS. "
              "A team repo must not use single_maintainer.")
    if left:
        print("WARNING: placeholders still in config, --apply will refuse: " + ", ".join(left))
    print()
    print(PL.render_plan(steps, ctx, cfg))
    print("## OIDC")
    if args.resolve:
        print(PL.render_oidc(cfg, ctx, *P.read_oidc_subject_prefix(GhRunner(allow_writes=False), owner, repo)))
    else:
        print(PL.render_oidc(cfg, ctx))
    writes = sum(1 for s in steps if s.kind == "write")
    skips = sum(1 for s in steps if s.kind == "skip")
    print(f"\n{writes} write call(s), {skips} skipped. To apply: plan --apply --repo {ctx.full_name}")
    return 0


def cmd_apply(args, cfg, owner, repo, left) -> int:
    if left:
        return _err("config still has placeholders: " + ", ".join(left), 3)
    full = f"{owner}/{repo}"
    reader = GhRunner(allow_writes=False)
    ctx, existing, problems = resolve(cfg, owner, repo, reader)
    if problems:
        for p in problems:
            print(f"error: {p}", file=sys.stderr)
        return 3
    steps = PL.build_plan(cfg, ctx, existing)
    # The ruleset diff is always shown before anything is written. --yes skips only the typed
    # confirmation, never the refusals below.
    gap = C.single_maintainer_gap(cfg)
    if gap:
        print(f"WARNING: {gap}")
    weaker, unknown = [], []
    for s in steps:
        if s.diff or s.weaker or s.unknown:
            print(f"{s.why}:")
            for d in s.diff:
                print(f"  diff: {d}")
            weaker += [f"{s.why}: {w}" for w in s.weaker]
            unknown += [f"{s.why}: live rule '{u}'" for u in s.unknown]
    if unknown and not getattr(args, "drop_unknown_rules", False):
        for u in unknown:
            print(f"error: {u} is not managed by this tool; the PUT would drop it", file=sys.stderr)
        return _err("refused: pass --drop-unknown-rules to drop it, or add it to the tool first; nothing changed", 3)
    if weaker and not getattr(args, "allow_weaker", False):
        for w in weaker:
            print(f"error: weaker: {w}", file=sys.stderr)
        return _err("refused: this apply weakens a ruleset; pass --allow-weaker if that is intended; nothing changed", 3)
    if not args.yes:
        if not sys.stdin.isatty():
            return _err("--apply needs a terminal to confirm, or --yes", 3)
        typed = input(f"Apply the baseline to {full}? Type the repo name to confirm: ").strip()
        if typed != full:
            return _err("confirmation did not match; nothing changed", 3)
    writer = GhRunner(allow_writes=True)
    for s in steps:
        if s.kind != "write":
            print(f"[{s.kind.upper()}] {s.why}: {s.note}")
            continue
        print(f"{s.method} {s.path}  ({s.why})")
        try:
            r = writer.send(s.method, s.path, s.body)
        except WriteRefused as exc:  # pragma: no cover - defensive
            return _err(str(exc), 3)
        if not r.ok:
            msg = r.data.get("message") if isinstance(r.data, dict) else r.error
            print(f"  FAILED HTTP {r.status}: {msg}", file=sys.stderr)
            print("Stopped. Steps before this one were applied; re-running is safe.", file=sys.stderr)
            return 1
        print(f"  ok HTTP {r.status}")
    print(f"\nApplied. Now run: verify --repo {full}")
    return 0


def cmd_verify(args, cfg) -> int:
    owner, repo = C.parse_repo(args.repo)
    check_id = args.check_id or cfg["check_id"]
    result_file = Path(args.result_file) if args.result_file else DEFAULT_OUT / "results" / f"{check_id}.result"
    # Fail closed: ERROR is on disk before any API call.
    V.write_result(result_file, check_id, V.ERROR, "check_started")
    rows, ctx = V.run_verify(cfg, owner, repo, GhRunner(allow_writes=False))
    summary = V.summarise(rows)
    admin_note = ""
    if ctx is not None:
        admin_note = ("Token has admin on the repo." if ctx.admin else
                      "Token does NOT have admin on the repo: admin-only settings report ERROR.")
    print(V.render_report(rows, summary, f"{owner}/{repo}", ctx, admin_note))
    V.write_result(result_file, check_id, summary["status"], summary["reason"],
                   summary["passed"], summary["total"], summary["fails"], detail=V.result_detail(rows))
    print(f"\nresult file: {result_file}")
    return summary["exit"]


def cmd_generate(args, cfg) -> int:
    out = Path(args.out) if args.out else DEFAULT_OUT
    for p in G.write_outputs(cfg, out):
        print(f"wrote {p}")
    left = [k for k in C.placeholders(cfg) if k.startswith("codeowners")]
    if left:
        print("WARNING: replace placeholders before copying: " + ", ".join(left))
    return 0


def cmd_oidc(args, cfg) -> int:
    owner, repo = C.parse_repo(args.repo)
    if args.offline:
        prefix, note = P.classic_subject_prefix(owner, repo), "--offline: classic form assumed, not read from GitHub"
    else:
        prefix, note = P.read_oidc_subject_prefix(GhRunner(allow_writes=False), owner, repo)
    if args.subject_only:
        env = args.environment or "harness-main"
        read = note.startswith("read from GitHub") or note.startswith("immutable subject, built")
        if not read and not (args.offline or args.allow_assumed):
            # A guessed subject makes a federated credential that never matches (setup.sh stops on this).
            return _err(f"the subject prefix was not read from GitHub ({note}); pass --allow-assumed to print "
                        "the classic form anyway", 2)
        print(f"{prefix}:environment:{env}")
        if not read:
            print(f"warning: {note}", file=sys.stderr)
        return 0
    if args.environment:
        cfg = {**cfg, "environments": {args.environment: cfg["environments"].get(args.environment, {})}}
    print(PL.render_oidc(cfg, offline_context(cfg, owner, repo), prefix, note))
    return 0


def cmd_owners_block(args, cfg) -> int:
    """4.0.0-beta.5 (B5E): the generated integrity block, from [code_owners] (and, in the harness repo, the
    Integrity lock's paths). --check: exit 1 when the file differs (as verify's codeowners.integrity_block)."""
    from . import owners as O
    try:
        block = O.integrity_block(cfg)
    except O.OwnersError as exc:
        return _err(str(exc), 3)
    if not block:
        return _err("no [code_owners] owners recorded in the config: nothing to write", 3)
    path = Path(args.codeowners)
    old = path.read_text(encoding="utf-8") if path.is_file() else ""
    new = O.merge(old, block)
    if args.check:
        if new != old:
            print(f"{path}: the integrity block differs from [code_owners]: run owners-block without --check", file=sys.stderr)
            return 1
        print(f"{path}: the integrity block matches")
        return 0
    path.write_text(new, encoding="utf-8")
    print(f"wrote {path}")
    return 0


def cmd_code_owners(args, _cfg) -> int:
    """4.0.0-beta.5 (B5E, review MF-3): the upgrade step. Adds or updates only [code_owners] in the existing
    baseline.toml and only the generated CODEOWNERS block; with --repo, checks each login on GitHub first (read only)."""
    from . import init as I
    owners = [x for x in re.split(r"[\s,]+", args.owners or "") if x]
    try:
        if args.repo:
            owner, repo = C.parse_repo(args.repo)
            a = I.Answers(dev_lead="@x", security_owner="@x", code_owners=owners, single_owner_fallback=args.fallback)
            I.validate_code_owners(a)
            errors = I.check_code_owners(GhRunner(allow_writes=False), owner, repo, a)
            if errors:
                for e in errors:
                    print(f"error: {e}", file=sys.stderr)
                print("Nothing was written.", file=sys.stderr)
                return 3
        written = I.set_code_owners(Path(args.repo_root), args.settings_dir, owners, args.fallback)
    except I.InitError as exc:
        return _err(str(exc), 3)
    for p in written:
        print(f"wrote {p}")
    if not written:
        print("Nothing to change: [code_owners] and the CODEOWNERS block already match.")
    print("Next: merge these by a person's pull request, then run repo-baseline plan and apply the printed ruleset changes.")
    return 0


def cmd_init(args, _cfg) -> int:
    from . import init as I
    owner, repo = C.parse_repo(args.repo)
    try:
        answers = I.load_answers(Path(args.answers)) if args.answers else None
        if answers is None and args.yes:
            return _err("--yes needs --config ANSWERS.toml (the answers file)", 3)
        source = args.harness_source or I.harness_source_from(Path(__file__).resolve().parents[3])
        if not source:
            return _err("cannot tell which repo the harness comes from (no origin remote on this checkout): "
                        "pass --harness-source OWNER/REPO", 3)
        I.harness_pattern(source)
        code, written = I.run(owner, repo, Path(args.repo_root), args.settings_dir, Path(args.template),
                              GhRunner(allow_writes=False), answers, args.yes, harness_source=source,
                              rebuild=args.rebuild)
    except I.InitError as exc:
        return _err(str(exc), 3)
    if code or written is None:
        return code
    if not args.no_hooks:
        # 3.4.0: the local secret hook is part of onboarding (never blocks a commit; SETUP-GUIDE 1.12).
        I.install_hooks(Path(__file__).resolve().parents[3], Path(args.repo_root))
    cfg = C.load_config(written)
    print(f"\nNext: review and commit the files above (with .githooks/), then apply the settings.")
    args.config, args.resolve = str(written), not args.apply
    return cmd_plan(args, cfg)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="repo-baseline", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="path to baseline.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("plan", help="dry run (default) or --apply")
    p.add_argument("--repo", required=True, help="owner/name. There is no default.")
    p.add_argument("--apply", action="store_true", help="make the changes. Without it nothing is changed.")
    p.add_argument("--yes", action="store_true", help="skip the typed confirmation (with --apply)")
    p.add_argument("--allow-weaker", action="store_true",
                   help="with --apply: allow a change that weakens a ruleset (shown as WEAKER in the plan). The floor "
                        "still holds.")
    p.add_argument("--drop-unknown-rules", action="store_true",
                   help="with --apply: allow the PUT to drop live ruleset rules this tool does not manage")
    p.add_argument("--resolve", action="store_true",
                   help="dry run with read-only GET lookups (real default branch, ruleset ids, reviewer ids)")

    v = sub.add_parser("verify", help="read-only drift report")
    v.add_argument("--repo", required=True)
    v.add_argument("--result-file", help="harness result file (default out/results/<CHECK_ID>.result)")
    v.add_argument("--check-id", help="override check_id from config")

    g = sub.add_parser("generate", help="write dependabot.yml and CODEOWNERS templates")
    g.add_argument("--out", help="output folder (default out/)")

    o = sub.add_parser("oidc", help="print federated-credential subjects (reads the exact subject prefix from GitHub)")
    o.add_argument("--repo", required=True)
    o.add_argument("--environment", help="only this environment (default: every environment in the config)")
    o.add_argument("--subject-only", action="store_true",
                   help="print only the subject for --environment (default harness-main), for scripts")
    o.add_argument("--offline", action="store_true", help="do not call GitHub; print the classic subject form")
    o.add_argument("--allow-assumed", action="store_true",
                   help="with --subject-only: print the classic form when the prefix cannot be read (exit 0)")
    co = sub.add_parser("code-owners", help="upgrade step: add or update only [code_owners] and the CODEOWNERS block")
    co.add_argument("--owners", required=True, help="GitHub user logins, comma or space separated (at least 1)")
    co.add_argument("--fallback", default="", help="one owner only: 'owner_bypass_review_ruleset' (default) or a "
                    "second reviewer's login")
    co.add_argument("--repo", default="", help="OWNER/REPO: check each login on GitHub first (read only)")
    co.add_argument("--repo-root", default=".", help="the repo checkout (default: current folder)")
    co.add_argument("--settings-dir", default=".harness", help="settings folder in the repo (default .harness)")
    ob = sub.add_parser("owners-block", help="write or check the generated integrity block in a CODEOWNERS file")
    ob.add_argument("--codeowners", required=True, help="the CODEOWNERS file (for example .github/CODEOWNERS)")
    ob.add_argument("--check", action="store_true", help="exit 1 when the file differs; write nothing")
    i = sub.add_parser("init", help="set up owners and reviewers (interactive, or --config ANSWERS.toml --yes)")
    i.add_argument("--repo", required=True, help="owner/name")
    i.add_argument("--config", dest="answers", help="answers file (TOML): dev_lead, security_owner, network_owner, "
                   "required_approvals, require_code_owner_review, require_last_push_approval, prod_reviewers, "
                   "prevent_self_review, tier, plan, test_repo")
    i.add_argument("--yes", action="store_true", help="no questions: write the files (needs --config); with --apply, "
                   "also skip the typed confirmation")
    i.add_argument("--apply", action="store_true", help="after writing, run plan --apply")
    i.add_argument("--rebuild", action="store_true", help="rebuild an existing baseline.toml from the template (your "
                   "other edits in it are lost; to add the code owners only, use code-owners)")
    i.add_argument("--repo-root", default=".", help="the product repo checkout (default: current folder)")
    i.add_argument("--settings-dir", default=".harness", help="settings folder in the repo (default .harness)")
    i.add_argument("--template", default=str(DEFAULT_CONFIG), help="baseline template (default: the shipped baseline.toml)")
    i.add_argument("--no-hooks", action="store_true", help="do not write the local secret hook (.githooks/ and the "
                   "Directory.Build.targets import); written by default, and it never blocks a commit")
    i.add_argument("--harness-source", default="", help="owner/repo of the harness (default: the origin remote of the "
                   "harness release checkout this runs from); added to actions.patterns_allowed as "
                   "OWNER/REPO/.github/workflows/*@*")
    for sp in (p, v):
        sp.add_argument("--tier", choices=C.TIERS, help="override tier from config")
        sp.add_argument("--plan", dest="gh_plan", choices=C.PLANS, help="override plan from config")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "init":
            return cmd_init(args, None)
        if args.cmd == "code-owners":
            return cmd_code_owners(args, None)
        cfg = C.load_config(args.config)
        if getattr(args, "tier", None):
            cfg["tier"] = args.tier
        if getattr(args, "gh_plan", None):
            cfg["plan"] = args.gh_plan
        return {"plan": cmd_plan, "verify": cmd_verify, "generate": cmd_generate,
                "oidc": cmd_oidc, "owners-block": cmd_owners_block,
                "code-owners": cmd_code_owners}[args.cmd](args, cfg)
    except C.ConfigError as exc:
        if args.cmd == "verify":
            floor = [ln.strip()[2:] for ln in str(exc).splitlines() if ln.strip().startswith("- floor:")]
            if floor:
                # A committed baseline below the floor is drift, not "could not read": the result
                # is FAIL (never the ERROR check_started left on disk), and the exit stays non-zero.
                check_id = args.check_id or C.DEFAULTS["check_id"]
                path = Path(args.result_file) if args.result_file else DEFAULT_OUT / "results" / f"{check_id}.result"
                V.write_result(path, check_id, V.FAIL, "config_below_floor", 0, len(floor), len(floor),
                               detail="; ".join(floor))
                print(f"STATUS=FAIL: baseline.toml is below the floor\nresult file: {path}")
        return _err(str(exc), 3)
