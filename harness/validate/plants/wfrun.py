#!/usr/bin/env python3
"""Run jobs of a harness reusable workflow (pr-gate.yml) locally against a product checkout.

Faithful enough for reproducers: it executes the workflow's own `run:` steps from the harness
tree under test, with GITHUB_ENV / GITHUB_OUTPUT handling, a fake harness image (the tree is
"extracted" by a docker shim), a dotnet shim (sdk:10.0 container) and local artifacts.

  wfrun.py --tree <harness repo checkout> --repo <product dir> --work <dir> --event push job [job...]
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

FAKE_IMAGE = "fake-harness:local@sha256:" + "0" * 64
HERE = Path(__file__).resolve().parent


def ev_expr(expr: str, ctx: dict) -> str:
    """Evaluate the small subset of ${{ }} the harness workflows use. Returns a string."""
    e = expr.strip()

    def val(tok):
        tok = tok.strip()
        if tok.startswith("'") and tok.endswith("'"):
            return tok[1:-1]
        return str(lookup(tok, ctx))
    v = ev_bool_or_val(e, ctx)
    return v


def lookup(name: str, ctx: dict):
    name = name.strip()
    if name.startswith("env."):
        return ctx["env"].get(name[4:], "")
    if name.startswith("vars."):
        # 3.4.0: repo variables the scenario sets (--var); every other one is unset, as on GitHub.
        return ctx.get("vars", {}).get(name[5:], "")
    if name.startswith("secrets."):
        return ""
    if name.startswith("inputs."):
        return ctx["inputs"].get(name[7:], "")
    if name.startswith("steps."):
        parts = name.split(".")
        st = ctx["steps"].get(parts[1], {})
        if parts[2] == "outputs":
            return st.get("outputs", {}).get(parts[3], "")
        return st.get(parts[2], "")
    if name.startswith("needs."):
        parts = name.split(".")
        j = ctx["needs"].get(parts[1], {})
        if parts[2] == "outputs":
            return j.get("outputs", {}).get(parts[3], "")
        return j.get(parts[2], "")
    if name.startswith("github."):
        return ctx["github"].get(name[7:], "")
    if name.startswith("job."):
        return {"workflow_repository": ctx["wf_repo"]}.get(name[4:], "")
    if name.startswith("runner."):
        return {"temp": ctx["env"]["RUNNER_TEMP"]}.get(name[7:], "")
    return ""


_TOK = re.compile(r"\s*(\|\||&&|==|!=|!|\(|\)|'[^']*'|[A-Za-z_][\w.\-]*\([^()]*\)|[A-Za-z_][\w.\-]*|\d+)")


def ev_bool_or_val(e: str, ctx: dict):
    toks = []
    pos = 0
    while pos < len(e):
        m = _TOK.match(e, pos)
        if not m:
            raise ValueError(f"cannot parse expression {e!r} at {pos}")
        toks.append(m.group(1))
        pos = m.end()
        while pos < len(e) and e[pos].isspace():
            pos += 1
    py = []
    for t in toks:
        if t == "&&":
            py.append(" and ")
        elif t == "||":
            py.append(" or ")
        elif t == "!":
            py.append(" not ")
        elif t in ("==", "!=", "(", ")"):
            py.append(f" {t} ")
        elif t.startswith("'"):
            py.append(repr(t[1:-1]))
        elif re.fullmatch(r"\d+", t):
            py.append(repr(t))
        elif t in ("true", "false"):
            py.append(repr(t))
        elif t.startswith("always("):
            py.append("True")
        elif t.startswith("cancelled("):
            py.append("False")
        elif t.startswith("success("):
            py.append("True")
        elif t.startswith("hashFiles("):
            arg = re.search(r"'([^']*)'", t).group(1)
            hit = list(Path(ctx["env"]["GITHUB_WORKSPACE"]).glob(arg))
            py.append(repr("h" if hit else ""))
        elif t.startswith(("startsWith(", "endsWith(")):
            # GitHub's string functions, case-insensitive (3.4.0: the caller's verdict name uses startsWith).
            # An unknown function must never read as "" here: that would silently give the wrong branch.
            args = [x.strip() for x in t[t.index("(") + 1:-1].split(",")]
            if len(args) != 2:
                raise ValueError(f"cannot parse {t!r}")
            s, pre = (a[1:-1] if a.startswith("'") else str(lookup(a, ctx)) for a in args)
            fn = str.startswith if t.startswith("startsWith(") else str.endswith
            py.append(repr(fn(s.lower(), pre.lower())))
        elif t.startswith("format(") or t.startswith("toJSON("):
            py.append(repr(""))
        elif re.fullmatch(r"[A-Za-z_][\w.\-]*\(.*\)", t):
            raise ValueError(f"wfrun.py does not know the function in {t!r}")
        else:
            v = lookup(t, ctx)
            py.append(repr(v) if isinstance(v, bool) else repr(str(v)))
    code = "".join(py)
    # JS-like "a || b": python 'or' returns the first truthy operand, which matches for strings.
    return eval(code, {"__builtins__": {}}, {})  # noqa: S307


def interp(text, ctx):
    if not isinstance(text, str):
        return text
    def rep(m):
        v = ev_bool_or_val(m.group(1), ctx)
        if v is True:
            return "true"
        if v is False:
            return "false"
        return str(v)
    return re.sub(r"\$\{\{(.*?)\}\}", rep, text, flags=re.S)


def cond(text, ctx) -> bool:
    if text is None:
        return True
    t = str(text).strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", t, flags=re.S)
    if m:
        t = m.group(1)
    v = ev_bool_or_val(t, ctx)
    return bool(v) and v != "false"


def parse_env_file(p: Path) -> dict:
    out = {}
    if not p.exists():
        return out
    lines = p.read_text(encoding="utf-8").split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([A-Za-z_][\w\-]*)<<(.+)$", line)
        if m:
            name, eof = m.group(1), m.group(2)
            buf = []
            i += 1
            while i < len(lines) and lines[i] != eof:
                buf.append(lines[i]); i += 1
            out[name] = "\n".join(buf)
        elif "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
        i += 1
    return out


def copy_into(src: Path, dst: Path):
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    elif src.exists():
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst / src.name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--event", default="push")
    ap.add_argument("--workflow", default=".github/workflows/pr-gate.yml")
    ap.add_argument("--source", default="example-owner/dotnet-azure-security-harness")
    ap.add_argument("--repository", default="OWNER/product")
    ap.add_argument("--attempt", default="1")
    ap.add_argument("--wf-repo", default="", help="job.workflow_repository (default: --source)")
    ap.add_argument("--pr-draft", choices=["true", "false"], default=None,
                    help="3.2.1: simulate a pull_request event with this draft flag; job-level if: is evaluated")
    ap.add_argument("--base-sha", default="", help="3.3.1: the pull request's base commit (github.event.pull_request.base.sha)")
    ap.add_argument("--input", action="append", default=[], help="KEY=true|false|value: a workflow_call input")
    ap.add_argument("--base-ref", default="main",
                    help="3.4.0: the pull request's base branch (github.event.pull_request.base.ref; the mode job reads it)")
    ap.add_argument("--default-branch", default="main", help="3.4.0: github.event.repository.default_branch")
    ap.add_argument("--var", action="append", default=[], help="3.4.0: KEY=value, a repo variable (vars.KEY); unset otherwise")
    ap.add_argument("--pr-title", default="Planted change", help="3.3.1 K1: the pull request title in the event payload")
    ap.add_argument("--pr-body", default="", help="3.3.1 K1: the pull request body in the event payload")
    ap.add_argument("--head-ref", default="change", help="4.0.0-beta.5: the pull request's head branch in the event payload "
                    "(gate.py's fake GitHub lists pull request #1 from it)")
    ap.add_argument("--pr-author", default="dev-person", help="4.0.0: the pull request author (a person) in the event payload")
    ap.add_argument("--fakegh", default="", help="4.0.0 REL: a fake GitHub state file (HARNESS_SI_FAKEGH) for the steps "
                                                 "that read GitHub (WF-01's release pins, HX-BOTPR); offline only")
    ap.add_argument("jobs", nargs="+")
    a = ap.parse_args()
    tree, repo, work = Path(a.tree).resolve(), Path(a.repo).resolve(), Path(a.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    arts = work / "artifacts"
    arts.mkdir(exist_ok=True)
    wf = yaml.safe_load((tree / a.workflow).read_text(encoding="utf-8"))
    # The fake image: the harness tree, with SOURCE written as a release would.
    img = work / "image" / "harness"
    if img.exists():
        shutil.rmtree(img)
    shutil.copytree(tree / "harness", img, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    (img / "SOURCE").write_text(a.source + "\n", encoding="utf-8")
    needs_state = {}
    if (work / "needs.yml").exists():
        needs_state = yaml.safe_load((work / "needs.yml").read_text()) or {}
    overall = 0
    for jname in a.jobs:
        job = wf["jobs"][jname]
        # A fresh checkout per job, as on GitHub: planted changes must be committed. scan-prep's
        # neutral .git/info/attributes (4.0.0-beta.5) belongs to the job that wrote it: removed, and
        # every tracked file written again, so the next job sees the attributes a fresh checkout has.
        subprocess.run(["git", "-C", str(repo), "clean", "-fdxq"], check=True)
        info_attrs = Path(subprocess.run(["git", "-C", str(repo), "rev-parse", "--absolute-git-dir"], capture_output=True,
                                         text=True, check=True).stdout.strip()) / "info" / "attributes"
        if info_attrs.exists():
            info_attrs.unlink()
            for f in subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True,
                                    check=True).stdout.decode("utf-8", "surrogateescape").split("\0"):
                if f and (repo / f).is_file() and not (repo / f).is_symlink():
                    (repo / f).unlink()
        subprocess.run(["git", "-C", str(repo), "checkout", "-q", "--", "."], check=True)
        rt = work / f"rt-{jname}"
        if rt.exists():
            shutil.rmtree(rt)
        rt.mkdir(parents=True)
        genv = rt / "github_env"; genv.touch()
        gpath = rt / "github_path"; gpath.touch()
        summary = rt / "summary.md"; summary.touch()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "APP_")) and k not in ("PYTHONPATH",)}
        env.update({
            "PATH": f"{HERE / 'shims'}:{Path(sys.executable).parent}:{env['PATH']}",
            "GITHUB_WORKSPACE": str(repo), "RUNNER_TEMP": str(rt / "tmp"), "GITHUB_ENV": str(genv),
            "GITHUB_PATH": str(gpath), "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_REPOSITORY": a.repository,
            "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": a.attempt, "GITHUB_SHA": subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
            "GITHUB_EVENT_NAME": a.event, "GITHUB_ACTOR": "local", "WFRUN_FAKE_IMAGE": FAKE_IMAGE, "WFRUN_IMAGE_TREE": str(img),
            "WFRUN_SCRATCH": str(work.parent), "GITHUB_JOB": jname, "BASH_ENV": str(HERE / "bashenv.sh"),
        })
        # 4.0.0 REL: one host NuGet packages folder for the dotnet shim and the job's own steps (PR-11).
        nuget = os.environ.get("WFRUN_NUGET_DIR") or str(Path.home() / ".cache" / "harness-plants" / "nuget")
        env["WFRUN_NUGET_DIR"] = env["NUGET_PACKAGES"] = nuget
        if a.fakegh:
            # The fake GitHub is refused inside GitHub Actions (gh.client): a simulated job is not one.
            env["HARNESS_SI_FAKEGH"] = str(Path(a.fakegh).resolve())
            env.pop("GITHUB_ACTIONS", None)
        (rt / "tmp").mkdir()
        # The event payload (GITHUB_EVENT_PATH), as GitHub writes it: on a pull request its title, body,
        # base and head (3.3.1 K1: WF-01 reads them for skip-CI markers), and the repository's full name and
        # the head branch (4.0.0-beta.5: prclass.classify fails closed without them, as HX-BOTPR and PR-06
        # read the pull request's class). Never the host's own event file.
        env.pop("GITHUB_EVENT_PATH", None)
        if a.event == "pull_request":
            evf = rt / "event.json"
            evf.write_text(json.dumps({"action": "synchronize", "pull_request": {
                "number": 1, "title": a.pr_title, "body": a.pr_body, "draft": a.pr_draft == "true",
                "user": {"login": a.pr_author, "type": "Bot" if a.pr_author.endswith("[bot]") else "User"},
                "base": {"sha": a.base_sha, "ref": a.base_ref},
                "head": {"sha": env["GITHUB_SHA"], "ref": a.head_ref, "repo": {"full_name": a.repository}}},
                "repository": {"full_name": a.repository, "default_branch": a.default_branch}}), encoding="utf-8")
            env["GITHUB_EVENT_PATH"] = str(evf)
        inputs = {"harness-image": "", "settings-dir": ".harness"}
        for kv in a.input:
            k, _, v = kv.partition("=")
            inputs[k] = {"true": True, "false": False}.get(v, v)
        ctx = {"env": env, "inputs": inputs,
               "github": {"event_name": a.event, "sha": env["GITHUB_SHA"], "run_id": "1", "run_attempt": a.attempt,
                          "repository": a.repository, "token": "", "workflow": "pr-gate", "actor": "local",
                          "event.before": "", "event.pull_request.number": "", "ref": "refs/heads/main",
                          "event.repository.default_branch": a.default_branch},
               "steps": {}, "needs": needs_state, "wf_repo": a.wf_repo or a.source,
               "vars": dict(kv.partition("=")[::2] for kv in a.var)}
        if a.event == "pull_request":
            ctx["github"]["event.pull_request.base.ref"] = a.base_ref
            ctx["github"]["event.pull_request.head.ref"] = a.head_ref
        if a.base_sha:
            ctx["github"]["event.pull_request.base.sha"] = a.base_sha
            ctx["github"]["event.pull_request.head.sha"] = env["GITHUB_SHA"]
        if a.pr_draft is not None:
            ctx["github"]["event.pull_request.draft"] = a.pr_draft == "true"
            if job.get("if") is not None and not cond(job["if"], ctx):
                print(f"=== job {jname}: skipped (job if)", flush=True)
                needs_state[jname] = {"result": "skipped", "outputs": {}}
                continue
        # workflow env then job env
        for k, v in (wf.get("env") or {}).items():
            env[k] = interp(str(v), ctx)
        for k, v in (job.get("env") or {}).items():
            env[k] = interp(str(v), ctx)
        # Always the fake image, built from the tree under test with SOURCE = --source. On a release
        # commit pin-image.sh has pinned the real registry image; pulling it would need the network and
        # would bring that image's own SOURCE, which the plants' caller templates do not name (item 24).
        env["HARNESS_IMAGE"] = FAKE_IMAGE
        print(f"=== job {jname}", flush=True)
        failed = False
        for i, step in enumerate(job.get("steps") or []):
            sname = step.get("name") or step.get("uses") or step.get("run", "")[:40]
            sid = step.get("id") or f"s{i}"
            # merge GITHUB_ENV
            env.update(parse_env_file(genv))
            ifc = step.get("if")
            run_it = cond(ifc, ctx) if ifc is not None else not failed
            if ifc is not None and failed and "always()" not in str(ifc):
                run_it = False
            if not run_it:
                print(f"--- skip: {sname}")
                ctx["steps"][sid] = {"outcome": "skipped", "conclusion": "skipped", "outputs": {}}
                continue
            senv = dict(env)
            for k, v in (step.get("env") or {}).items():
                senv[k] = interp(str(v), ctx)
            outputs = {}
            ok = True
            uses = str(step.get("uses", ""))
            if uses:
                w = {k: interp(str(v), ctx) for k, v in (step.get("with") or {}).items()}
                if "upload-artifact" in uses:
                    name = w["name"]
                    paths = [p.strip() for p in w["path"].split("\n") if p.strip()]
                    dest = arts / name
                    if dest.exists() and str(w.get("overwrite", "false")).lower() != "true":
                        print(f"--- upload {name}: exists (409 conflict)"); ok = False
                    else:
                        if dest.exists():
                            shutil.rmtree(dest)
                        dest.mkdir(parents=True)
                        absps = [(repo / p) for p in paths]
                        if not any(f.is_file() for ap in absps if ap.exists() for f in ([ap] if ap.is_file() else ap.rglob("*"))):
                            # As actions/upload-artifact does: no files, no artifact (if-no-files-found warn/ignore).
                            shutil.rmtree(dest)
                            print(f"--- upload {name}: no files, no artifact")
                            absps = []
                        if not absps:
                            pass
                        elif len(absps) == 1:
                            copy_into(absps[0], dest)
                        else:
                            common = Path(os.path.commonpath([str(p) for p in absps]))
                            for p in absps:
                                if p.exists():
                                    copy_into(p, dest / p.relative_to(common))
                        print(f"--- upload {name}")
                elif "download-artifact" in uses:
                    path = repo / w.get("path", ".")
                    if w.get("name"):
                        src = arts / w["name"]
                        if not src.exists():
                            print(f"--- download {w['name']}: not found"); ok = False
                        else:
                            copy_into(src, path)
                    else:
                        hits = [d for d in sorted(arts.iterdir()) if fnmatch.fnmatch(d.name, w.get("pattern", "*"))]
                        for d in hits:
                            # As actions/download-artifact does: a single matching artifact is
                            # extracted flat into the path (no subfolder), even without merge-multiple.
                            flat = str(w.get("merge-multiple")).lower() == "true" or len(hits) == 1
                            copy_into(d, path if flat else path / d.name)
                    print(f"--- download {w.get('name') or w.get('pattern')} -> {path}")
                elif "setup-python" in uses:
                    outputs = {"python-path": sys.executable}
                    print("--- setup-python (local venv)")
                else:
                    print(f"--- skip uses: {uses.split('@')[0]}")
                if not ok and step.get("continue-on-error"):
                    ok = True
            else:
                script = interp(step["run"], ctx)
                gout = rt / f"out-{i}"; gout.touch()
                senv["GITHUB_OUTPUT"] = str(gout)
                print(f"--- run: {sname}", flush=True)
                shell = step.get("shell") or job.get("defaults", {}).get("run", {}).get("shell")
                if shell and "{0}" in str(shell):
                    sf = rt / f"step-{i}.sh"; sf.write_text(script, encoding="utf-8")
                    argv = [x.replace("{0}", str(sf)) for x in str(shell).split()]
                else:
                    argv = ["bash", "--noprofile", "--norc", "-e", "-c", script]
                p = subprocess.run(argv, cwd=str(repo / interp(str(step.get("working-directory", ".")), ctx)), env=senv)
                outputs = parse_env_file(gout)
                if p.returncode != 0:
                    print(f"--- step failed (exit {p.returncode}): {sname}")
                    ok = bool(step.get("continue-on-error"))
            ctx["steps"][sid] = {"outcome": "success" if ok else "failure", "conclusion": "success" if ok else "failure", "outputs": outputs}
            if not ok:
                failed = True
            env.update(parse_env_file(genv))
        jout = {k: interp(str(v), ctx) for k, v in (job.get("outputs") or {}).items()}
        needs_state[jname] = {"result": "failure" if failed else "success", "outputs": jout}
        print(f"=== job {jname}: {'failure' if failed else 'success'}")
        overall |= int(failed)
    (work / "needs.yml").write_text(yaml.safe_dump(needs_state), encoding="utf-8")
    return overall


if __name__ == "__main__":
    sys.exit(main())
