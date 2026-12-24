"""PR-01-CA (the .NET security analysers): what silences them, and proof that they ran.

Three parts (3.3.0, review I15):

- silencing_problems(): HX-SUPPRESS problems for every product-side way to take a security analyser
  finding out of the build: severities below warning in .editorconfig/.globalconfig (or any config
  file an MSBuild item adds), rule sets, NoWarn / WarningsNotAsErrors, `#pragma warning disable`,
  [SuppressMessage], and the MSBuild switches that turn the analysers or the security mode off.
  An exception goes through suppressions.yml (check PR-01-CA, finding `CAxxxx` or `CAxxxx:path`,
  owned, reasoned and dated); the switches and blanket forms have no exception.
- canary_props() / check_canaries(): the harness props file compiles two canary files into every C#
  project. Each fires one security rule that is a warning only in AnalysisModeSecurity All (the
  second file is marked generated, so a build whose analysers skip generated code is caught too).
  A project of the solution without both canary warnings in the build log did not run the security
  analysers: PR-01-CA is ERROR analysers_did_not_run, never "no findings".
- apply_suppressions(): drops build log warnings that an active PR-01-CA suppression covers.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from . import policy
from .scanners import Outcome, _SLN_PROJECT, _SLNX_PROJECT

CHECK = "PR-01-CA"
CANARY_DIR = Path("github") / "pr-gate" / "PR-01-CA-analysers" / "canary"
# canary file name -> the rule it must fire (both rules are off unless AnalysisModeSecurity is All).
CANARIES = {"HarnessAnalyserCanary.cs": "CA5351", "HarnessAnalyserCanaryGenerated.cs": "CA5350"}

# --------------------------------------------------------------------------- canary


def install_canaries(home: Path, dest: Path) -> dict[str, Path]:
    """Copy the canary sources from the harness tree to dest (the runner's temp folder, outside the
    product checkout, so no .editorconfig of the product applies to them). Returns name -> path."""
    dest.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in CANARIES:
        src = Path(home) / CANARY_DIR / name
        if not src.is_file():
            raise FileNotFoundError(f"harness canary {src} is missing")
        shutil.copyfile(src, dest / name)
        out[name] = (dest / name).resolve()
    return out


def canary_props(paths: dict[str, Path]) -> str:
    """MSBuild fragment (inside <Project>) for the harness props file: the canaries in every C#
    project, and their two rule ids kept warnings when the project treats warnings as errors (a
    target, so it runs after the project's own properties)."""
    items = "\n".join(f'    <Compile Include="{escape(str(p))}" Link="harness/{escape(n)}" Visible="false" />'
                      for n, p in paths.items())
    ids = ";".join(CANARIES[n] for n in paths)
    return f"""  <!-- PR-01-CA canary (harnesslib analysers): proof that the security analysers ran in every C# project. -->
  <ItemGroup Condition="'$(MSBuildProjectExtension)' == '.csproj'">
{items}
  </ItemGroup>
  <Target Name="HarnessAnalyserCanaryNotAsError" BeforeTargets="CoreCompile" Condition="'$(MSBuildProjectExtension)' == '.csproj'">
    <PropertyGroup>
      <WarningsNotAsErrors>$(WarningsNotAsErrors);{ids}</WarningsNotAsErrors>
    </PropertyGroup>
  </Target>
"""


def with_canary(props: str, fragment: str) -> str:
    """The harness props file with the canary fragment added before </Project>."""
    i = props.rstrip().rfind("</Project>")
    if i < 0:
        raise ValueError("props file has no </Project>")
    return props[:i] + fragment + props[i:]


def solution_projects(sln_text: str, sln_dir: str = "") -> list[str]:
    """Repo-relative .csproj paths listed in a .sln or .slnx (forward slashes)."""
    rx = _SLNX_PROJECT if sln_text.lstrip("\ufeff \r\n\t").startswith("<") else _SLN_PROJECT
    out = set()
    for m in rx.finditer(sln_text):
        p = m.group("path").replace("\\", "/")
        rel = (Path(sln_dir) / p).as_posix() if sln_dir not in ("", ".") else p
        out.add(_norm(rel))
    return sorted(out)


def _norm(p: str) -> str:
    parts = []
    for seg in p.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == ".." and parts:
            parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


# "<file>(line,col): warning CAxxxx: message [<project>.csproj]" or "[...csproj::TargetFramework=x]"
_DIAG = re.compile(r"^(?P<pre>\s*)(?P<file>[^\r\n(]+?)\((?P<line>\d+)[,\d]*\):\s*(?P<sev>warning|error)\s+(?P<code>CA\d{4}):"
                   r"(?P<msg>[^\r\n]*?)(?:\s*\[(?P<proj>[^\]\r\n]+?\.csproj)(?:::[^\]]*)?\])?\s*$", re.M)


def _is_canary(file: str, repo: str) -> str:
    """The canary name when this log path is a harness canary (outside the product checkout)."""
    f = file.strip().replace("\\", "/")
    name = f.rsplit("/", 1)[-1]
    if name not in CANARIES:
        return ""
    root = repo.replace("\\", "/").rstrip("/") + "/"
    if repo and f.startswith(root):
        return ""  # a product file with the canary's name is a product file
    return name


def split_canaries(text: str, repo: str) -> tuple[str, dict[str, set[str]]]:
    """(the log without the canary lines, project path from the log -> canary names that fired with
    their own rule)."""
    hits: dict[str, set[str]] = {}
    keep = []
    for line in text.splitlines(keepends=True):
        m = _DIAG.match(line.rstrip("\r\n"))
        name = _is_canary(m.group("file"), repo) if m else ""
        if not name:
            keep.append(line)
            continue
        if m.group("code") == CANARIES[name] and m.group("proj"):
            hits.setdefault(m.group("proj").strip().replace("\\", "/"), set()).add(name)
    return "".join(keep), hits


def missing_canaries(hits: dict[str, set[str]], projects: list[str]) -> list[str]:
    """Solution projects (repo-relative) without both canary warnings in the log, with what is missing."""
    out = []
    for rel in projects:
        got: set[str] = set()
        for proj, names in hits.items():
            if proj == rel or proj.endswith("/" + rel):
                got |= names
        lost = [n for n in CANARIES if n not in got]
        if lost:
            what = ("no security analyser warning at all" if len(lost) == len(CANARIES)
                    else "analysers skipped generated code" if lost == ["HarnessAnalyserCanaryGenerated.cs"]
                    else "missing " + ", ".join(f"{CANARIES[n]} ({n})" for n in lost))
            out.append(f"{rel}: {what}")
    return out


def check_canaries(outcome: Outcome, missing: list[str], projects: list[str]) -> Outcome:
    """PR-01-CA cannot pass (or report only some findings) when a project did not run the security
    analysers. A failed build stays as it is (it is ERROR already)."""
    if outcome.status == "ERROR":
        return outcome
    if not projects:
        return Outcome("ERROR", "analysers_did_not_run", detail="no C# project found in the solution, so no proof the analysers ran",
                       findings=list(outcome.findings))
    if not missing:
        return outcome
    detail = ("the security analysers did not run (AnalysisModeSecurity All) in " + "; ".join(missing[:5])
              + (f" (+{len(missing) - 5} more)" if len(missing) > 5 else "")
              + ". Look for EnableNETAnalyzers, RunAnalyzers, AnalysisModeSecurity, AnalysisLevel or a .globalconfig in the change "
              "(HX-SUPPRESS names them)")
    if outcome.status == "FAIL":
        detail += f"; findings from the rest: {outcome.detail}"
    return Outcome("ERROR", "analysers_did_not_run", detail=detail, new_findings=outcome.new_findings,
                   findings=list(outcome.findings))


# --------------------------------------------------------------------------- suppressions.yml (PR-01-CA)

_FINDING = policy._CA_FINDING
suppression_finding_problem = policy.ca_finding_problem


@dataclass(frozen=True)
class CaException:
    rule: str
    path: str  # repo-relative, "" for every file
    sid: str

    def covers(self, rule: str, file: str) -> bool:
        if rule.upper() != self.rule:
            return False
        if not self.path:
            return True
        f = file.replace("\\", "/")
        return f == self.path or f.endswith("/" + self.path)


def exceptions(active) -> list[CaException]:
    """Active PR-01-CA suppressions (policy.Suppression) as rule/path pairs."""
    out = []
    for s in active:
        if s.check != CHECK:
            continue
        m = _FINDING.match(s.finding.strip())
        if m:
            out.append(CaException(m.group("id").upper(), _norm(m.group("path") or ""), s.id))
    return out


def _in_repo(f: str, root: str) -> str | None:
    """A build log path as repo-relative, or None when it is outside the repo. Deterministic builds
    write /_/<repo path>; a relative path is relative to the repo."""
    if root and f.startswith(root):
        return f[len(root):]
    if f.startswith("/_/"):
        return f[3:]
    if f.startswith("/") or re.match(r"^[A-Za-z]:/", f):
        return None if root else f
    return f


def apply_suppressions(text: str, excepted: list[CaException], repo: str = "") -> tuple[str, list[str]]:
    """The build log without the analyser warnings an active suppression covers, and what was dropped."""
    if not excepted:
        return text, []
    keep, dropped = [], []
    root = repo.replace("\\", "/").rstrip("/") + "/" if repo else ""
    for line in text.splitlines(keepends=True):
        m = _DIAG.match(line.rstrip("\r\n"))
        if m:
            f = m.group("file").strip().replace("\\", "/")
            rel = _in_repo(f, root)
            # A file outside the repo (the harness canaries, a package's source) is never excepted:
            # a suppression path is repo-relative (3.3.1, G5).
            hit = next((e for e in excepted if e.covers(m.group("code"), rel)), None) if rel is not None else None
            if hit:
                dropped.append(f"{m.group('code')} {rel}:{m.group('line')} ({hit.sid})")
                continue
        keep.append(line)
    return "".join(keep), sorted(set(dropped))


# --------------------------------------------------------------------------- static audit (HX-SUPPRESS)

_BELOW_WARNING = {"none", "silent", "suggestion", "default", "hidden", "info"}
_SWITCHES = ("EnableNETAnalyzers", "RunAnalyzers", "RunAnalyzersDuringBuild")
_ANALYSER_PROPS = ("EnableNETAnalyzers", "RunAnalyzers", "RunAnalyzersDuringBuild", "AnalysisMode", "AnalysisModeSecurity",
                   "AnalysisLevel", "AnalysisLevelSecurity", "CodeAnalysisRuleSet", "NoWarn", "WarningsNotAsErrors",
                   "WarningLevel", "TreatWarningsAsErrors")
MSBUILD_EXT = (".csproj", ".vbproj", ".fsproj", ".props", ".targets")
SOURCE_EXT = (".cs", ".vb")

_KV = re.compile(r"^[ \t]*(?P<key>[A-Za-z0-9_.\-]+)[ \t]*=[ \t]*(?P<val>[^\r\n#;]*)", re.M)
_PROP = re.compile(r"<(?P<name>EnableNETAnalyzers|RunAnalyzers|RunAnalyzersDuringBuild|AnalysisModeSecurity|AnalysisLevel|"
                   r"AnalysisLevelSecurity|WarningLevel|CodeAnalysisRuleSet)\b[^>]*>(?P<val>[^<]*)<", re.I)
_LIST_PROP = re.compile(r"<(?P<name>NoWarn|WarningsNotAsErrors)\b[^>]*>(?P<val>[^<]*)<", re.I)
_LIST_ATTR = re.compile(r"\b(?P<name>NoWarn|WarningsNotAsErrors)\s*=\s*\"(?P<val>[^\"]*)\"", re.I)
_LOCAL = re.compile(r"TreatAsLocalProperty\s*=\s*\"(?P<val>[^\"]*)\"", re.I)
_CONFIG_ITEM = re.compile(r"<(?P<name>GlobalAnalyzerConfigFiles|EditorConfigFiles)\b[^>]*\bInclude\s*=\s*\"(?P<val>[^\"]*)\"", re.I)
_ANALYZER_REMOVE = re.compile(r"<Analyzer\b[^>]*\bRemove\s*=", re.I)
_RULESET_RULE = re.compile(r"<Rule\b[^>]*\bId\s*=\s*\"(?P<id>CA\d{4})\"[^>]*\bAction\s*=\s*\"(?P<act>\w+)\"", re.I)
_RULESET_RULE2 = re.compile(r"<Rule\b[^>]*\bAction\s*=\s*\"(?P<act>\w+)\"[^>]*\bId\s*=\s*\"(?P<id>CA\d{4})\"", re.I)
_RULESET_ALL = re.compile(r"<IncludeAll\b[^>]*\bAction\s*=\s*\"(?P<act>\w+)\"", re.I)
_PRAGMA = re.compile(r"^[ \t]*#[ \t]*pragma[ \t]+warning[ \t]+disable\b(?P<rest>[^\r\n]*)", re.M | re.I)
_VB_DISABLE = re.compile(r"^[ \t]*#[ \t]*Disable[ \t]+Warning\b(?P<rest>[^\r\n]*)", re.M | re.I)
_SUPPRESS_ATTR = re.compile(r"\b(?:Unconditional)?SuppressMessage(?:Attribute)?\s*\(", re.S)
# One C# string literal and nothing else: "...", @"..." or a raw """...""" (no interpolation: $"..."
# is not a literal the audit can read).
_CS_LITERAL = re.compile(r'\s*(?:@"(?:[^"]|"")*"|"(?:[^"\\\r\n]|\\.)*"|"{3,}[\s\S]*?"{3,})\s*')
# A property value the audit cannot read: a reference other than to the list's own previous value.
_MSBUILD_REF = re.compile(r"[$@%]\(\s*(?P<name>[^)]*?)\s*\)")
_CA_ID = re.compile(r"\bCA\d{4}\b", re.I)
_RSP_ANALYSER = re.compile(r"(EnableNETAnalyzers|RunAnalyzers\w*|AnalysisMode\w*|AnalysisLevel\w*|CodeAnalysisRuleSet|"
                           r"WarningLevel|warnaserror|GlobalAnalyzerConfigFiles|EditorConfigFiles)", re.I)


# AnalysisLevel the gate accepts: latest or preview, alone or with a mode other than none or
# minimum. A version number (5, 6.0, 8-recommended) pins an older rule set: the rules added since
# then never run (3.3.0 fix A2; H's audit caught none and -minimum only).
_LEVEL_OK = re.compile(r"^(latest|preview)(-(default|recommended|all))?$")


def _analysis_level_ok(low: str) -> bool:
    return bool(_LEVEL_OK.match(low.strip()))


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _strip_comments(text: str) -> str:
    """XML comments blanked (newlines kept, so line numbers stay right)."""
    return re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)


class _Audit:
    def __init__(self, ca_pattern: str, excepted: list[CaException]):
        self.rx = re.compile(ca_pattern)
        self.excepted = excepted
        self.out: list[str] = []

    def security(self, ids) -> list[str]:
        return sorted({i.upper() for i in ids if self.rx.match(i.upper())})

    def add(self, path: str, line: int, ids: list[str], what: str, how_to_fix: str = "") -> None:
        """A problem for each security id no active PR-01-CA suppression covers here."""
        left = [i for i in ids if not any(e.covers(i, path) for e in self.excepted)]
        if left:
            self.out.append(f"{path}:{line} {what} {', '.join(left)}; " + (how_to_fix or
                            "remove it, or add a PR-01-CA suppression (finding `CAxxxx:path`) to suppressions.yml"))

    def unreadable(self, path: str, line: int, what: str, how_to_fix: str) -> None:
        """A problem no suppression can cover: the audit cannot read which rules the setting silences."""
        self.out.append(f"{path}:{line} {what}: the audit cannot read which analyser rules it silences; {how_to_fix}")

    def hard(self, path: str, line: int, what: str) -> None:
        """A problem no suppression can cover (the analysers or the security mode switched off)."""
        self.out.append(f"{path}:{line} {what}; the security analysers must run in every project (no exception)")


def _config(a: _Audit, path: str, text: str) -> None:
    for m in _KV.finditer(text):
        key, val = m.group("key").strip(), m.group("val").strip().lower()
        k = key.lower()
        ln = _line(text, m.start())
        val1 = val.split(":")[0].strip()
        if k.startswith("dotnet_diagnostic.") and k.endswith(".severity"):
            rule = key[len("dotnet_diagnostic."):-len(".severity")]
            if val1 in _BELOW_WARNING:
                a.add(path, ln, a.security([rule]), f"sets severity {val1} for")
        elif k == "dotnet_analyzer_diagnostic.severity" and val1 in _BELOW_WARNING - {"default"}:
            a.hard(path, ln, f"sets every analyser rule to {val1}")
        elif k == "dotnet_analyzer_diagnostic.category-security.severity" and val1 in _BELOW_WARNING:
            a.hard(path, ln, f"sets the Security category to {val1}")
        elif k.startswith("dotnet_code_quality.") and (k.endswith(".excluded_symbol_names")
                                                       or k.endswith(".excluded_type_names_with_derived_types")):
            scope = key.split(".")[1] if k.count(".") >= 2 else ""
            if scope.lower() in ("excluded_symbol_names", "excluded_type_names_with_derived_types", "category-security"):
                a.hard(path, ln, "excludes symbols from every security analyser rule (dotnet_code_quality)")
            else:
                a.add(path, ln, a.security([scope]), "excludes symbols from")
        elif k == "generated_code" and val1 == "true":
            a.hard(path, ln, "marks source files as generated code (generated_code = true)")


def _msbuild(a: _Audit, path: str, raw: str) -> None:
    text = _strip_comments(raw)
    for m in _PROP.finditer(text):
        name, val, ln = m.group("name"), m.group("val").strip(), _line(text, m.start())
        low, n = val.lower(), name.lower()
        if n in ("enablenetanalyzers", "runanalyzers", "runanalyzersduringbuild") and low != "true":
            a.hard(path, ln, f"sets {name} to {val or 'empty'}")
        elif n == "analysismodesecurity" and low not in ("all", "allenabledbydefault"):
            a.hard(path, ln, f"sets AnalysisModeSecurity to {val or 'empty'} (the gate needs All)")
        elif n == "analysislevelsecurity" and low not in ("latest", "preview", "latest-all", "preview-all"):
            a.hard(path, ln, f"sets AnalysisLevelSecurity to {val or 'empty'}")
        elif n == "analysislevel" and not _analysis_level_ok(low):
            a.hard(path, ln, f"sets AnalysisLevel to {val or 'empty'} (the gate needs latest or preview, "
                             "with no -none or -minimum mode)")
        elif n == "warninglevel" and low.strip() == "0":
            a.hard(path, ln, "sets WarningLevel to 0 (no warnings, analyser warnings included)")
        elif n == "codeanalysisruleset":
            a.hard(path, ln, f"sets CodeAnalysisRuleSet ({val}); use suppressions.yml for a PR-01-CA exception")
    for rx in (_LIST_PROP, _LIST_ATTR):
        for m in rx.finditer(text):
            name, val, ln = m.group("name"), m.group("val"), _line(text, m.start())
            refs = [r.group(0) for r in _MSBUILD_REF.finditer(val) if r.group(0)[0] != "$" or r.group("name").lower() != name.lower()]
            if refs:
                a.unreadable(path, ln, f"{name} holds {', '.join(refs[:3])}",
                             f"list the rule ids in {name} literally (only $({name}) itself may be referenced)")
            ids = a.security(_CA_ID.findall(val))
            a.add(path, ln, ids, f"puts security analyser rules in {name}:")
    for m in _LOCAL.finditer(text):
        names = [x.strip() for x in re.split(r"[;,]", m.group("val"))]
        hit = [x for x in names if x.lower() in {p.lower() for p in _ANALYSER_PROPS}]
        if hit:
            a.hard(path, _line(text, m.start()), f"overrides the harness's analyser properties ({', '.join(hit)}) with TreatAsLocalProperty")
    for m in _CONFIG_ITEM.finditer(text):
        inc = m.group("val")
        if not re.search(r"\.(globalconfig|editorconfig)$", inc.strip(), re.I):
            a.hard(path, _line(text, m.start()), f"adds {m.group('name')} {inc!r}, an analyser config file the audit cannot read "
                   "(name it *.globalconfig or .editorconfig)")
    for m in _ANALYZER_REMOVE.finditer(text):
        a.hard(path, _line(text, m.start()), "removes analysers (<Analyzer Remove>)")


def _ruleset(a: _Audit, path: str, text: str) -> None:
    for rx in (_RULESET_RULE, _RULESET_RULE2):
        for m in rx.finditer(text):
            if m.group("act").lower() in _BELOW_WARNING:
                a.add(path, _line(text, m.start()), a.security([m.group("id")]), f"sets rule set action {m.group('act')} for")
    for m in _RULESET_ALL.finditer(text):
        if m.group("act").lower() in _BELOW_WARNING:
            a.hard(path, _line(text, m.start()), f"sets every rule to {m.group('act')} (IncludeAll)")


def _source(a: _Audit, path: str, text: str) -> None:
    for rx in (_PRAGMA, _VB_DISABLE):
        for m in rx.finditer(text):
            rest = re.split(r"//|'", m.group("rest"), maxsplit=1)[0].strip()
            ln = _line(text, m.start())
            if not rest:
                a.hard(path, ln, "disables every warning (#pragma warning disable with no rule ids), analyser warnings included; "
                       "name the ids it needs instead (for example `#pragma warning disable CS0162`)")
                continue
            a.add(path, ln, a.security(_CA_ID.findall(rest)), "disables")
    for m in _SUPPRESS_ATTR.finditer(text):
        ln = _line(text, m.start())
        args = _attribute_args(text, m.end())
        check_id = _check_id_arg(args) if args is not None else None
        if check_id is None or not _CS_LITERAL.fullmatch(check_id):
            # nameof(...), a constant, a concatenation or an interpolated string: the audit cannot tell
            # which rule it silences, so it fails closed (3.3.0 final fix B-04, R1-M1).
            a.unreadable(path, ln, "a SuppressMessage whose rule id is not a string literal",
                         'name the rule id as a literal (for example "CA2100:Review SQL queries")')
            continue
        ids = a.security(_CA_ID.findall(check_id))
        a.add(path, ln, ids, "suppresses (SuppressMessage)")


def _attribute_args(text: str, start: int, limit: int = 4000) -> list[str] | None:
    """The top-level arguments of the call whose "(" ends just before start, split on commas outside
    strings and brackets. None when the list does not close within limit characters."""
    args, cur, depth, i, end = [], [], 0, start, min(len(text), start + limit)
    while i < end:
        lit = _CS_LITERAL.match(text, i) if text[i] in '@"' or text[i].isspace() else None
        if lit and lit.end() > i and '"' in lit.group(0):
            cur.append(lit.group(0))
            i = lit.end()
            continue
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                args.append("".join(cur))
                return [x for x in args if x.strip()] if any(x.strip() for x in args) else []
            depth -= 1
        elif c == "," and depth == 0:
            args.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    return None


_NAMED_ARG = re.compile(r"^\s*(?P<name>[A-Za-z_]\w*)\s*(?P<op>:|=(?!=))")


def _check_id_arg(args: list[str]) -> str | None:
    """SuppressMessage(category, checkId, ...): the checkId argument, positional or `checkId:`."""
    positional, named_category = [], False
    for arg in args:
        nm = _NAMED_ARG.match(arg)
        if nm and nm.group("op") == ":" and nm.group("name") == "checkId":
            return arg[nm.end():]
        if nm:   # another named argument (category:) or a property (Justification = ...)
            named_category = named_category or nm.group("name") == "category"
            continue
        positional.append(arg)
    idx = 0 if named_category else 1
    return positional[idx] if len(positional) > idx else None


def _rsp(a: _Audit, path: str, text: str) -> None:
    for m in _RSP_ANALYSER.finditer(text):
        a.hard(path, _line(text, m.start()), f"sets {m.group(1)} on every build from a response file")
    ids = a.security(_CA_ID.findall(text))
    if ids and re.search(r"nowarn", text, re.I):
        a.add(path, 1, ids, "puts security analyser rules in a response file NoWarn:")


def is_config_candidate(path: str) -> bool:
    """Files the audit reads as analyser config: *.editorconfig and *.globalconfig. An MSBuild item
    that adds a config file with any other name is a problem of its own (_CONFIG_ITEM)."""
    name = path.rsplit("/", 1)[-1].lower()
    return name.endswith((".editorconfig", ".globalconfig"))


def wanted(path: str) -> bool:
    """Tracked files the audit needs the text of."""
    low = path.lower()
    return (is_config_candidate(path) or low.endswith(MSBUILD_EXT) or low.endswith(SOURCE_EXT)
            or low.endswith((".ruleset", ".rsp")))


def silencing_problems(files: dict[str, str], ca_pattern: str, excepted: list[CaException]) -> list[str]:
    """HX-SUPPRESS problems for security analyser rules silenced in the product's files.

    files: repo-relative path -> text (the wanted() files). ca_pattern: guard.yml ca_security_rule_pattern (the harness's own copy)."""
    a = _Audit(ca_pattern, excepted)
    for path, text in sorted(files.items()):
        low = path.lower()
        if low.endswith(SOURCE_EXT):
            _source(a, path, text)
        elif low.endswith(MSBUILD_EXT):
            _msbuild(a, path, text)
        elif low.endswith(".ruleset"):
            _ruleset(a, path, text)
        elif low.endswith(".rsp"):
            _rsp(a, path, text)
        elif is_config_candidate(path):
            _config(a, path, text)
    return a.out


# --------------------------------------------------------------------------- anonymous endpoints (PR-05, review M33)

anonymous_finding_problem = policy.method_finding_problem


def anonymous_allowed(active) -> dict[str, str]:
    """Method -> suppression id, from the active PR-05 suppressions (anonymous endpoints)."""
    return {s.finding.strip(): s.id for s in active if s.check == "PR-05"}


def allowlist_problems(path: str, text: str, allowed: dict[str, str]) -> list[str]:
    """HX-SUPPRESS problems for login allowlist lines (app.yml anonymous_allowlist_file, which the
    security tests read too) that no active PR-05 suppression backs. The allowlist alone is an
    exception with no owner, approver or expiry; suppressions.yml is where those live."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if entry and entry not in allowed:
            out.append(f"{path}:{n} allows {entry} without a login but no active PR-05 suppression in suppressions.yml names it "
                       "(owner, reason, expiry); add one, or remove the line")
    return out
