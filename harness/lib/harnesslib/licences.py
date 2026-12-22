"""PR-11: licence scan from the build's SBOM (row 4): denied, copyleft and unknown licences in
NuGet and npm (config/licences.yml).

The SBOM comes from harnesslib.sbom (CycloneDX, written as the build's artefact with --sbom-out).
Each component's licence is judged against the central licence policy, harness/config/licences.yml
(a repo cannot override it):

- denied (network copyleft, source-available, non-commercial): a new finding.
- copyleft: a new finding.
- unknown (no licence, a licence in a file, a URL the policy does not know, free text, an id in no
  list): a backlog finding; it warns under block-new and is never a pass.
- A finding in a build-only package (npm devDependencies, packages only test projects use) is
  always backlog: it is not shipped with the app.
  (The finding kinds are set in licences.yml `findings`.)

SPDX expressions: "A OR B" takes the better side, "A AND B" the worse, "A WITH exception" is judged
as A. Order, best first: allowed, unknown, copyleft, denied.

Exceptions: suppressions.yml entries with `check: PR-11` and `finding: nuget:<id>` or `npm:<name>`
(optionally `@<version>`), with owner, approved_by (someone else), reason, severity, created and
expires. Severity must not understate the finding (denied high, copyleft medium, unknown low); life
by severity as for the other suppressions. An expired or invalid entry is never applied and is
itself a new finding.

No NuGet or npm package at all: NOT_RUN not_configured. A lock or assets file that cannot be read,
or NuGet packages none of which is in the packages folder (the restore did not run): ERROR, never a
pass. The scan reads only files; it starts no process and reaches no network.
"""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import paths, policy, result, sbom

CHECK_ID = "PR-11"
POLICY_FILE = "licences.yml"
KINDS = ("allowed", "unknown", "copyleft", "denied")         # best first
_RANK = {k: i for i, k in enumerate(KINDS)}
SEVERITY = {"denied": "high", "copyleft": "medium", "unknown": "low"}
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_FINDING = re.compile(r"^(?P<eco>nuget|npm):(?P<name>@?[A-Za-z0-9._~/-]+?)(?:@(?P<ver>[A-Za-z0-9.+_-]+))?$")
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+:_-]+)")


@dataclass
class Policy:
    allowed: tuple = ()
    copyleft: tuple = ()
    denied: tuple = ()
    findings: dict = field(default_factory=lambda: {"denied": "new", "copyleft": "new", "unknown": "backlog"})
    urls: dict = field(default_factory=dict)


def _norm_url(url: str) -> str:
    u = re.sub(r"^[a-z]+://", "", str(url).strip().lower())
    return u.rstrip("/")


def load_policy(path: Path | None = None) -> Policy:
    """The central licence policy. A malformed file is a configuration error (PolicyError)."""
    p = Path(path) if path else paths.central_config() / POLICY_FILE
    if not p.is_file():
        raise policy.PolicyError(f"{POLICY_FILE} is missing from the harness config ({p})")
    data = policy.load_yaml(p)
    extra = set(data) - {"version", "allowed", "copyleft", "denied", "findings", "urls"}
    if extra:
        raise policy.PolicyError(f"{POLICY_FILE}: unknown keys {', '.join(sorted(extra))}")
    if data.get("version") != 1:
        raise policy.PolicyError(f"{POLICY_FILE}: version must be 1")
    lists = {}
    for k in ("allowed", "copyleft", "denied"):
        v = data.get(k) or []
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            raise policy.PolicyError(f"{POLICY_FILE}: {k} must be a list of SPDX ids or patterns")
        lists[k] = tuple(x.strip() for x in v)
    f = data.get("findings") or {}
    if not isinstance(f, dict) or set(f) - {"denied", "copyleft", "unknown"} or \
            any(v not in ("new", "backlog") for v in f.values()):
        raise policy.PolicyError(f"{POLICY_FILE}: findings maps denied, copyleft and unknown to new or backlog")
    if f.get("denied", "new") != "new":
        raise policy.PolicyError(f"{POLICY_FILE}: a denied licence is always a new finding")
    urls = data.get("urls") or {}
    if not isinstance(urls, dict) or not all(isinstance(v, str) for v in urls.values()):
        raise policy.PolicyError(f"{POLICY_FILE}: urls maps a URL to an SPDX id")
    return Policy(allowed=lists["allowed"], copyleft=lists["copyleft"], denied=lists["denied"],
                  findings={"denied": "new", "copyleft": "new", "unknown": "backlog", **f},
                  urls={_norm_url(k): v.strip() for k, v in urls.items()})


# --------------------------------------------------------------------------- judging a licence


def classify_id(lic_id: str, pol: Policy) -> str:
    """allowed, copyleft, denied or unknown for one SPDX id (patterns, case ignored)."""
    x = lic_id.strip().casefold()
    for kind in ("denied", "copyleft", "allowed"):
        if any(fnmatch.fnmatchcase(x, pat.casefold()) for pat in getattr(pol, kind)):
            return kind
    return "unknown"


class _Parser:
    def __init__(self, text: str, pol: Policy):
        self.toks, self.i, self.pol = self._tokens(text), 0, pol

    @staticmethod
    def _tokens(text: str) -> list[str]:
        out, pos = [], 0
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if not m:
                if text[pos:].strip() == "":
                    break
                raise ValueError("not a licence expression")
            out.append(m.group(1))
            pos = m.end()
        return out

    def peek(self) -> str:
        return self.toks[self.i] if self.i < len(self.toks) else ""

    def take(self) -> str:
        t = self.peek()
        self.i += 1
        return t

    def parse(self) -> str:
        if not self.toks:
            raise ValueError("empty")
        kind = self.or_expr()
        if self.i != len(self.toks):
            raise ValueError("not a licence expression")
        return kind

    def or_expr(self) -> str:
        kind = self.and_expr()
        while self.peek().upper() == "OR":
            self.take()
            other = self.and_expr()
            kind = min(kind, other, key=_RANK.get)
        return kind

    def and_expr(self) -> str:
        kind = self.atom()
        while self.peek().upper() == "AND":
            self.take()
            other = self.atom()
            kind = max(kind, other, key=_RANK.get)
        return kind

    def atom(self) -> str:
        t = self.take()
        if t == "(":
            kind = self.or_expr()
            if self.take() != ")":
                raise ValueError("unbalanced brackets")
            return kind
        if t in ("", ")") or t.upper() in ("AND", "OR", "WITH"):
            raise ValueError("not a licence expression")
        kind = classify_id(t, self.pol)
        if self.peek().upper() == "WITH":
            self.take()
            exc = self.take()
            if exc in ("", "(", ")") or exc.upper() in ("AND", "OR", "WITH"):
                raise ValueError("WITH needs an exception id")
        return kind


def classify(expression: str, pol: Policy) -> str:
    """The kind of an SPDX expression; anything that does not parse is unknown."""
    try:
        return _Parser(str(expression or ""), pol).parse()
    except ValueError:
        return "unknown"


def judge_component(item: dict, pol: Policy) -> tuple[str, str]:
    """(kind, licence as shown) for one CycloneDX component written by harnesslib.sbom."""
    shown, kinds = [], []
    for entry in item.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("expression"):
            shown.append(str(entry["expression"]))
            kinds.append(classify(str(entry["expression"]), pol))
            continue
        lic = entry.get("license") or {}
        if lic.get("id"):
            shown.append(str(lic["id"]))
            kinds.append(classify_id(str(lic["id"]), pol))
        elif lic.get("url"):
            mapped = pol.urls.get(_norm_url(lic["url"]))
            shown.append(f"{mapped} (from {lic['url']})" if mapped else f"URL {lic['url']}")
            kinds.append(classify(mapped, pol) if mapped else "unknown")
        elif lic.get("name"):
            shown.append(str(lic["name"]))
            kinds.append("unknown")
    if not kinds:
        note = sbom.prop(item, sbom.PROP_NOTE)
        return "unknown", f"no licence ({note})" if note else "no licence"
    # Several licence entries on one component all apply (CycloneDX): the worst decides.
    return max(kinds, key=_RANK.get), " AND ".join(shown)


# --------------------------------------------------------------------------- suppressions


@dataclass
class Finding:
    kind: str                     # denied, copyleft, unknown, suppression
    package: str                  # nuget:Name@1.0.0 (or the suppressions file)
    file: str
    message: str
    blocks: bool
    version: str = ""

    def sidecar(self) -> dict:
        d = {"file": self.file or None, "line": None, "message": self.message[:300]}
        if self.kind in SEVERITY:
            d.update(package=self.package, version=self.version, severity=SEVERITY[self.kind])
        return d


@dataclass
class Suppressions:
    active: dict = field(default_factory=dict)     # (eco, name, version or "") -> policy.Suppression
    problems: list = field(default_factory=list)
    expiring_soon: list = field(default_factory=list)


def finding_problem(finding: str) -> str:
    """'' when a PR-11 suppression's finding names one package: nuget:<id> or npm:<name>, optionally @<version>."""
    if not _FINDING.match(str(finding or "").strip()):
        return (f"a PR-11 suppression names one package as nuget:<id> or npm:<name> (optionally @<version>), "
                f"not {str(finding)[:60]!r}")
    return ""


def _finding_key(finding: str) -> tuple:
    m = _FINDING.match(finding.strip())
    eco, name, ver = m.group("eco"), m.group("name"), (m.group("ver") or "")
    return (eco, name.lower() if eco == "nuget" else name, ver.lower())


def load_suppressions(path: Path, today: date, soon_days: int = 14) -> Suppressions:
    """The PR-11 entries of suppressions.yml, held to the rules of the other suppressions: required
    keys, approved_by someone other than the owner, created not in the future, life by severity, not
    expired, one entry per package. A broken entry is never applied and is a new finding."""
    out = Suppressions()
    p = Path(path)
    if not p.is_file():
        return out
    data = policy.load_yaml(p)
    entries = data.get("suppressions") or []
    if not isinstance(entries, list):
        raise policy.PolicyError("suppressions.yml: 'suppressions' must be a list")

    def bad(sid, msg):
        out.problems.append(Finding("suppression", "suppressions.yml", "suppressions.yml",
                                    f"suppression {sid}: {msg}", blocks=True))

    for e in entries:
        if not isinstance(e, dict) or str(e.get("check", "")).strip() != CHECK_ID:
            continue
        sid = str(e.get("id") or "?")
        missing = [k for k in policy.REQUIRED + ("approved_by",) if not str(e.get(k) or "").strip()]
        if missing:
            bad(sid, f"missing {', '.join(missing)}")
            continue
        try:
            created = policy.to_date(e["created"], f"suppression {sid} created")
            expires = policy.to_date(e["expires"], f"suppression {sid} expires")
        except policy.PolicyError as exc:
            bad(sid, str(exc))
            continue
        s = policy.Suppression(id=sid, check=CHECK_ID, finding=str(e["finding"]).strip(), reason=str(e["reason"]),
                               owner=str(e["owner"]), expires=expires, severity=str(e["severity"]).strip().lower(),
                               created=created, approved_by=str(e["approved_by"]).strip())
        problem = finding_problem(s.finding)
        if problem:
            bad(sid, problem)
        elif s.severity not in policy.SEVERITIES:
            bad(sid, f"severity must be one of {', '.join(policy.SEVERITIES)}, not {s.severity!r}")
        elif s.approved_by.casefold() == s.owner.strip().casefold():
            bad(sid, "approver must not be the owner")
        elif created > today:
            bad(sid, f"created {created} is in the future; use the day the entry is added")
        elif created > expires:
            bad(sid, f"created {created} is after expires {expires}")
        elif (life := policy.max_life_days(CHECK_ID, s.severity)) is not None and (expires - created).days > life:
            bad(sid, f"a {s.severity} exception may last at most {life} days ({created} to {expires})")
        elif expires < today:
            bad(sid, f"({s.finding}) expired on {expires}; owner {s.owner}. Replace the package, or renew the entry "
                     "with a reviewed change")
        elif _finding_key(s.finding) in out.active:
            bad(sid, f"a second suppression for {s.finding}")
        else:
            out.active[_finding_key(s.finding)] = s
            if (expires - today).days <= soon_days:
                out.expiring_soon.append(f"{sid} ({s.finding}) expires {expires}")
    return out


def _suppression_for(sup: Suppressions, eco: str, name: str, version: str):
    n = name.lower() if eco == "nuget" else name
    return sup.active.get((eco, n, version.lower())) or sup.active.get((eco, n, ""))


# --------------------------------------------------------------------------- the check


@dataclass
class Report:
    status: str
    reason: str
    findings: list = field(default_factory=list)
    packages: int = 0
    suppressed: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    detail: str = ""

    @property
    def new(self) -> int:
        return sum(1 for f in self.findings if f.blocks)

    @property
    def backlog(self) -> int:
        return sum(1 for f in self.findings if not f.blocks)


def _short(items, n=4) -> str:
    items = list(items)
    more = f" (+{len(items) - n} more)" if len(items) > n else ""
    return "; ".join(items[:n]) + more


def _eco(item: dict) -> str:
    purl = str(item.get("purl") or "")
    return "npm" if purl.startswith("pkg:npm/") else "nuget"


def scan(bom: dict, pol: Policy, sup: Suppressions | None = None) -> Report:
    """Judge every component of a CycloneDX SBOM written by harnesslib.sbom."""
    sup = sup or Suppressions()
    comps = [c for c in (bom.get("components") or []) if isinstance(c, dict)]
    if not comps:
        return Report("NOT_RUN", result.NOT_CONFIGURED, detail="no NuGet or npm packages found (no packages.lock.json, "
                      "project.assets.json, package-lock.json or yarn.lock under the app root)")
    meta = {p.get("name"): p.get("value") for p in ((bom.get("metadata") or {}).get("properties") or [])
            if isinstance(p, dict)}
    nuget_total = int(meta.get("harness:nuget-packages") or 0)
    not_restored = int(meta.get("harness:nuget-not-restored") or 0)
    if nuget_total and not_restored == nuget_total:
        return Report("ERROR", "packages_not_restored", packages=len(comps),
                      detail=f"none of the {nuget_total} NuGet packages is in the NuGet packages folder: run after dotnet "
                             "restore (could not read their licences; not a pass)")
    rep = Report("PASS", "ok", findings=list(sup.problems), packages=len(comps))
    for item in comps:
        eco, name, version = _eco(item), str(item.get("name", "")), str(item.get("version", ""))
        kind, shown = judge_component(item, pol)
        if kind == "allowed":
            continue
        label = f"{eco}:{name}@{version}"
        s = _suppression_for(sup, eco, name, version)
        if s is not None and _SEV_RANK.get(s.severity, 0) >= _SEV_RANK[SEVERITY[kind]]:
            rep.suppressed.append(f"{label} by {s.id}")
            continue
        if s is not None:
            rep.notes.append(f"suppression {s.id} says severity {s.severity} but {label} is {kind} "
                             f"({SEVERITY[kind]}): not applied")
        shipped = item.get("scope", "required") != "optional"
        blocks = shipped and pol.findings.get(kind) == "new"
        where = "" if shipped else " (build-only)"
        rep.findings.append(Finding(kind, f"{eco}:{name}", sbom.prop(item, sbom.PROP_FOUND_IN),
                                    f"{kind} licence{where}: {label}: {shown}", blocks=blocks, version=version))
    rep.notes += [f"expiring: {x}" for x in sup.expiring_soon]
    if not_restored:
        rep.notes.append(f"{not_restored} NuGet package(s) not in the packages folder (licence unknown)")
    if rep.findings:
        rep.status = "FAIL"
        kinds = {f.kind for f in rep.findings if f.blocks} or {f.kind for f in rep.findings}
        rep.reason = next(f"licence_{k}" if k != "suppression" else "suppression_invalid"
                          for k in ("denied", "copyleft", "suppression", "unknown") if k in kinds)
        head = [f.message for f in sorted(rep.findings, key=lambda f: (not f.blocks, -_RANK.get(f.kind, 9)))]
        rep.detail = f"{rep.new} new, {rep.backlog} backlog of {rep.packages} packages: " + _short(head)
    else:
        rep.detail = f"{rep.packages} packages, every licence allowed" + \
            (f"; {len(rep.suppressed)} by exception" if rep.suppressed else "")
    if rep.notes:
        rep.detail += "; " + _short(rep.notes, 2)
    return rep


def run(root: Path, app, suppressions_file: Path | None, today: date, pol: Policy | None = None,
        packages_dirs: list[str] | None = None, sbom_out: Path | None = None) -> Report:
    """Build the SBOM (written to sbom_out when given), then judge it."""
    pol = pol or load_policy()
    try:
        bom = sbom.build(root, app, packages_dirs=packages_dirs)
    except sbom.SbomError as exc:
        return Report("ERROR", "sbom_could_not_build", detail=str(exc)[:300])
    if sbom_out:
        sbom.write(bom, sbom_out)
    sup = load_suppressions(suppressions_file, today) if suppressions_file else Suppressions()
    return scan(bom, pol, sup)


def write(rep: Report, results_dir: Path, findings_dir: Path | None) -> result.Result:
    if findings_dir is not None:
        result.write_findings(findings_dir, CHECK_ID, [f.sidecar() for f in rep.findings])
    if rep.status == "NOT_RUN":
        return result.not_configured(results_dir, CHECK_ID, detail=rep.detail)
    total = rep.packages if rep.status == "PASS" else 1
    passed = total if rep.status == "PASS" else 0
    return result.finish(results_dir, CHECK_ID, rep.status, rep.reason, passed=passed, total=max(total, 1),
                         new_findings=rep.new, backlog_findings=rep.backlog, detail=rep.detail[:400])


def _today() -> date:
    """Today as the other suppressions see it (the base commit's rollout offset on a pull request)."""
    from . import __main__ as cli
    return cli._today()


def _app():
    from . import __main__ as cli
    return cli._app()


def add_args(command: str, parser) -> None:
    parser.add_argument("--root", default="", help="the repo root (default: $HARNESS_REPO_ROOT or .)")
    parser.add_argument("--results-dir", default="", help="default: $HARNESS_RESULTS_DIR or harness-out/results")
    parser.add_argument("--findings-dir", default="", help="default: $HARNESS_FINDINGS_DIR or <results>/../findings")
    parser.add_argument("--packages-dir", action="append", default=[],
                        help="a NuGet packages folder to read nuspecs from (repeatable; $NUGET_PACKAGES and "
                             "~/.nuget/packages are always read)")


def main(a) -> int:
    """`python -m harnesslib licences`: builds the SBOM (--sbom-out, default harness-out/sbom/sbom.cdx.json)
    and writes the PR-11 result. Exit 0 when the result is written (the verdict decides)."""
    if getattr(a, "check", CHECK_ID) != CHECK_ID:
        raise policy.PolicyError(f"licences writes {CHECK_ID} only")
    results_dir = Path(getattr(a, "results_dir", "") or os.environ.get("HARNESS_RESULTS_DIR") or "harness-out/results")
    findings_dir = Path(getattr(a, "findings_dir", "") or os.environ.get("HARNESS_FINDINGS_DIR") or results_dir.parent / "findings")
    sbom_out = Path(getattr(a, "sbom_out", "") or results_dir.parent / "sbom" / "sbom.cdx.json")
    root = Path(getattr(a, "root", "") or paths.repo())
    result.start(results_dir, CHECK_ID)
    try:
        rep = run(root, _app(), paths.setting("suppressions.yml"), _today(),
                  packages_dirs=list(getattr(a, "packages_dir", []) or []), sbom_out=sbom_out)
    except policy.PolicyError as exc:
        rep = Report("ERROR", "configuration_error", detail=str(exc)[:300])
    except Exception as exc:  # noqa: BLE001 - anything unexpected stays ERROR, never PASS
        rep = Report("ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    r = write(rep, results_dir, findings_dir)
    print(f"{CHECK_ID}: {r.status} {r.reason} new={r.new_findings} backlog={r.backlog_findings} {r.detail[:300]}")
    if sbom_out.is_file():
        print(f"SBOM: {sbom_out}")
    return 0
