#!/usr/bin/env python3
"""Write the setup progress that the local guide (index.html) shows live, and read it back.

The harness-setup skill calls this after every action. It writes setup-progress.js next to
index.html (ignored by git); the open guide re-loads it every few seconds. Only allow-listed fields
are written, and a value that looks like a contact detail, a secret or a link outside the Azure
portal or GitHub is refused, so the file can never carry one.

    progress.py step STEP STATE [--message TEXT]   STATE: pending, explaining, waiting-for-yes,
                                                    running, done, failed, skipped
    progress.py link LABEL URL                      a dashboard or result link (portal or GitHub)
    progress.py access ROLE SCOPE                   a temporary role the admin should remove
    progress.py note TEXT                           a line in the log, no state change
    progress.py show                                print the progress as JSON (to resume)
    progress.py reset                               start again (deletes the progress file)
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
DEFAULT_FILE = HERE / "setup-progress.js"
QUESTIONS = REPO / "harness" / "azure" / "setup-questions.json"
JOURNEY = HERE / "journey.json"
SETUP_ENV = REPO / "harness" / "azure" / "setup.env"
PREFIX = "window.HARNESS_PROGRESS = "

STATES = ("pending", "explaining", "waiting-for-yes", "running", "done", "failed", "skipped")
TOP_KEYS = {"schema", "updated", "current", "message", "waiting_for_yes", "steps", "links", "access_to_remove", "log"}
STEP_KEYS = {"state", "started", "finished", "message"}
LINK_KEYS = {"label", "url"}
ACCESS_KEYS = {"role", "scope", "command"}
LOG_KEYS = {"time", "step", "message"}
LINK_PREFIXES = ("https://portal.azure.com/", "https://github.com/")
MAX_TEXT = 300
MAX_LOG = 200
STEP_ID = re.compile(r"[a-z][a-z0-9-]{0,40}")
ROLE = re.compile(r"[A-Za-z0-9 ()._-]{1,80}")
SCOPE = re.compile(r"/subscriptions/[0-9a-fA-F-]{36}(/resourceGroups/[A-Za-z0-9._()-]{1,90})?|[a-z ]{1,40}")
# Never written, whatever the caller passes: mail addresses, phone numbers in setup.env form or
# with a +, tokens, keys, signatures and webhook addresses.
FORBIDDEN = [
    (re.compile(r"@"), "an e-mail address"),
    (re.compile(r"\b\d{1,3}:\d{4,}"), "a phone number"),
    (re.compile(r"\+\d[\d ]{6,}"), "a phone number"),
    (re.compile(r"\b(gh[pousr]_|github_pat_)", re.I), "a GitHub token"),
    (re.compile(r"(sig|key|token|password|secret)=", re.I), "a secret"),
    (re.compile(r"webhook", re.I), "a webhook address"),
    (re.compile(r"[A-Za-z0-9+/]{40,}"), "something that looks like a key"),
]


class Refused(ValueError):
    pass


def now() -> str:
    return _dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")


def known_steps() -> set[str] | None:
    """The Azure steps (setup-questions.json) and the GitHub and proof steps of the journey (journey.json)."""
    try:
        ids = {s["id"] for s in json.loads(QUESTIONS.read_text(encoding="utf-8")).get("steps", [])}
    except (OSError, ValueError, KeyError, TypeError):
        return None
    try:
        j = json.loads(JOURNEY.read_text(encoding="utf-8"))
        ids |= {j["prep"]["id"], "start", "finish"} | {s["id"] for s in j["github"] + j.get("azure_more", []) + j["prove"]}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return ids


def contact_values() -> list[str]:
    """The contact answers in setup.env, so that none of them can reach the progress file."""
    try:
        keys = {k["id"] for k in json.loads(QUESTIONS.read_text(encoding="utf-8")).get("keys", [])
                if k.get("sensitive") in ("contact", "secret")}
        text = SETUP_ENV.read_text(encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError):
        return []
    out = []
    for line in text.splitlines():
        m = re.fullmatch(r"([A-Z0-9_]+)='([^']*)'", line.strip())
        if m and m.group(1) in keys:
            out.extend(v.strip() for v in m.group(2).split(",") if len(v.strip()) >= 4)
    return out


def clean_text(value: object, what: str, contacts: list[str], allow_link: bool = False) -> str:
    text = str(value if value is not None else "")
    if len(text) > MAX_TEXT:
        raise Refused(f"{what} is longer than {MAX_TEXT} characters.")
    if "\n" in text or "\r" in text:
        raise Refused(f"{what} has a line break.")
    checks = FORBIDDEN
    if allow_link:
        # a portal link holds the subscription id and resource names, never contacts or secrets
        checks = [c for c in FORBIDDEN if c[1] not in ("something that looks like a key",)]
    for rx, name in checks:
        if rx.search(text):
            raise Refused(f"{what} looks like it holds {name}. The progress file never holds one.")
    for c in contacts:
        if c and c in text:
            raise Refused(f"{what} holds one of the contact answers from setup.env. Leave it out.")
    if not allow_link and re.search(r"https?://", text):
        raise Refused(f"{what} holds a link. Add links with: progress.py link LABEL URL")
    return text


def validate(progress: dict, contacts: list[str] | None = None) -> dict:
    """Return the progress with only allow-listed fields; refuse anything that may be private."""
    contacts = contact_values() if contacts is None else contacts
    if not isinstance(progress, dict):
        raise Refused("progress must be an object.")
    extra = set(progress) - TOP_KEYS
    if extra:
        raise Refused(f"unknown fields: {', '.join(sorted(extra))}.")
    steps_known = known_steps()
    out: dict = {"schema": 1}
    out["updated"] = clean_text(progress.get("updated", ""), "updated", contacts)
    cur = progress.get("current", "")
    if cur and (not STEP_ID.fullmatch(cur) or (steps_known is not None and cur not in steps_known)):
        raise Refused(f"current step {cur!r} is not a step in setup-questions.json or journey.json.")
    out["current"] = cur
    out["message"] = clean_text(progress.get("message", ""), "message", contacts)
    out["waiting_for_yes"] = bool(progress.get("waiting_for_yes", False))
    out["steps"] = {}
    for sid, st in (progress.get("steps") or {}).items():
        if not STEP_ID.fullmatch(sid) or (steps_known is not None and sid not in steps_known):
            raise Refused(f"step {sid!r} is not a step in setup-questions.json or journey.json.")
        if not isinstance(st, dict) or set(st) - STEP_KEYS:
            raise Refused(f"step {sid}: only {', '.join(sorted(STEP_KEYS))} may be written.")
        if st.get("state") not in STATES:
            raise Refused(f"step {sid}: state must be one of {', '.join(STATES)}.")
        out["steps"][sid] = {k: clean_text(st.get(k, ""), f"step {sid} {k}", contacts) for k in sorted(STEP_KEYS) if k in st}
    out["links"] = []
    for link in progress.get("links") or []:
        if not isinstance(link, dict) or set(link) - LINK_KEYS:
            raise Refused("a link has only a label and a url.")
        # setup.sh prints portal links as https://portal.azure.com/#@<tenant>/resource/...: drop the
        # tenant part (the portal uses the signed-in tenant), which also keeps "@" out of the file.
        url = re.sub(r"^(https://portal\.azure\.com/#)@[^/]+/", r"\1", str(link.get("url", "")))
        url = clean_text(url, "link", contacts, allow_link=True)
        if not url.startswith(LINK_PREFIXES) or any(ch in url for ch in " \"'<>"):
            raise Refused("links must start with " + " or ".join(LINK_PREFIXES) + ".")
        out["links"].append({"label": clean_text(link.get("label", ""), "link label", contacts), "url": url})
    out["access_to_remove"] = []
    for acc in progress.get("access_to_remove") or []:
        if not isinstance(acc, dict) or set(acc) - ACCESS_KEYS:
            raise Refused("an access entry has only role, scope and command.")
        role, scope = str(acc.get("role", "")), str(acc.get("scope", ""))
        if not ROLE.fullmatch(role) or not SCOPE.fullmatch(scope):
            raise Refused("an access entry needs a role name and a scope (/subscriptions/ID[/resourceGroups/NAME]).")
        out["access_to_remove"].append({"role": role, "scope": scope, "command": remove_command(role, scope)})
    out["log"] = []
    for entry in (progress.get("log") or [])[-MAX_LOG:]:
        if not isinstance(entry, dict) or set(entry) - LOG_KEYS:
            raise Refused("a log line has only time, step and message.")
        out["log"].append({k: clean_text(entry.get(k, ""), "log " + k, contacts) for k in ("time", "step", "message")})
    return out


def remove_command(role: str, scope: str) -> str:
    if not scope.startswith("/subscriptions/"):
        return f"# {role} on {scope}: remove it where it was granted."
    return f'az role assignment delete --assignee <object id of the person> --role "{role}" --scope "{scope}"'


def read(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return {}
    if not text.startswith(PREFIX):
        raise Refused(f"{path} is not a progress file.")
    return json.loads(text[len(PREFIX):].rstrip(";"))


def write(path: Path, progress: dict) -> dict:
    clean = validate(progress)
    body = PREFIX + json.dumps(clean, indent=1, sort_keys=True) + ";\n"
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".setup-progress.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return clean


def apply(progress: dict, args: argparse.Namespace) -> dict:
    p = dict(progress)
    p.setdefault("steps", {})
    p.setdefault("log", [])
    t = now()
    p["updated"] = t
    if args.cmd == "step":
        st = dict(p["steps"].get(args.step, {}))
        st["state"] = args.state
        if args.state in ("explaining", "running") and not st.get("started"):
            st["started"] = t
        if args.state in ("done", "failed", "skipped"):
            st["finished"] = t
        st["message"] = args.message or ""
        p["steps"][args.step] = st
        p["current"] = args.step
        p["message"] = args.message or ""
        p["waiting_for_yes"] = args.state == "waiting-for-yes"
        p["log"].append({"time": t, "step": args.step, "message": f"{args.state}. {args.message or ''}".strip()})
    elif args.cmd == "link":
        p.setdefault("links", [])
        p["links"] = [l for l in p["links"] if l.get("url") != args.url] + [{"label": args.label, "url": args.url}]
    elif args.cmd == "access":
        p.setdefault("access_to_remove", [])
        entry = {"role": args.role, "scope": args.scope}
        if entry not in [{"role": a.get("role"), "scope": a.get("scope")} for a in p["access_to_remove"]]:
            p["access_to_remove"].append(entry)
    elif args.cmd == "note":
        p["log"].append({"time": t, "step": p.get("current", ""), "message": args.text})
    return p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", type=Path, default=DEFAULT_FILE, help="progress file (default: next to index.html)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("step")
    s.add_argument("step")
    s.add_argument("state", choices=STATES)
    s.add_argument("--message", default="")
    s = sub.add_parser("link")
    s.add_argument("label")
    s.add_argument("url")
    s = sub.add_parser("access")
    s.add_argument("role")
    s.add_argument("scope")
    s = sub.add_parser("note")
    s.add_argument("text")
    sub.add_parser("show")
    sub.add_parser("reset")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "reset":
            if args.file.exists():
                args.file.unlink()
            print("Progress cleared.")
            return 0
        current = read(args.file)
        if args.cmd == "show":
            print(json.dumps(current, indent=1, sort_keys=True))
            return 0
        write(args.file, apply(current, args))
    except Refused as exc:
        print(f"progress.py: refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
