#!/usr/bin/env python3
"""Reads harness/azure/setup-questions.json, the one definition of the Azure setup's steps, keys,
settings and rule lists (3.4.0, decision D13), and emits what each consumer needs:

  questions.py --bash               shell assignments for setup.sh (eval'd once at start; bash 3.2 safe)
  questions.py --example            the text of setup.env.example
  questions.py --write-example      writes harness/azure/setup.env.example
  questions.py --check              validates the file (structure, patterns, valid/invalid examples); exit 1 on a problem
  questions.py --update-revisions   raises a step's revision when the hash of its template files changed (D12)
  questions.py --json               the file, validated, on stdout (for the guide builder)

Standard library only. Never reads setup.env.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

AZURE = Path(__file__).resolve().parent.parent
ROOT = AZURE.parent.parent
FILE = AZURE / "setup-questions.json"
EXAMPLE = AZURE / "setup.env.example"

ASK = ("always", "advanced", "never", "recorded")
SENSITIVE = ("no", "contact", "secret")
PARTS = ("core", "github", "estate", "")
KEY_FIELDS = ("id", "step", "ask", "question", "help", "pattern", "check_on_load", "default", "sensitive", "saved",
              "valid", "invalid", "example", "comment", "targets", "when", "default_from")
STEP_FIELDS = ("id", "number", "part", "kind", "optional", "title", "what", "why", "needs", "roles", "deployment",
               "template_files", "revision", "template_hash", "commands", "by_hand", "side_effects", "pages_w4", "tools")


def load(path: Path = FILE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fn(step_id: str) -> str:
    """Step id to the shell function infix: github-alerts -> github_alerts."""
    return step_id.replace("-", "_")


def problems(doc: dict) -> list[str]:
    out: list[str] = []
    steps = doc.get("steps") or []
    ids = [s.get("id") for s in steps]
    if len(ids) != len(set(ids)):
        out.append("duplicate step id")
    for s in steps:
        miss = [f for f in STEP_FIELDS if f not in s]
        if miss:
            out.append(f"step {s.get('id')}: missing {miss}")
        if s.get("part") not in PARTS:
            out.append(f"step {s.get('id')}: part {s.get('part')!r}")
        for n in s.get("needs") or []:
            if n not in ids:
                out.append(f"step {s['id']}: needs unknown step {n}")
        if s.get("kind") == "step" and not (s.get("why") and s.get("by_hand")):
            out.append(f"step {s.get('id')}: why and by_hand are needed (the guide's do-it-myself path)")
        if not re.fullmatch(r"[a-z][a-z-]*", s.get("id") or ""):
            out.append(f"step id {s.get('id')!r}: lower case letters and '-' only")
    for r in doc.get("run_order") or []:
        if r not in ids:
            out.append(f"run_order: unknown step {r}")
    keys = doc.get("keys") or []
    kids = [k.get("id") for k in keys]
    if len(kids) != len(set(kids)):
        out.append("duplicate key id")
    step_ids = set(ids) | {"common", "place"}   # place: subscription, group, region, workspace (collect_place)
    for k in keys:
        kid = k.get("id")
        miss = [f for f in KEY_FIELDS if f not in k]
        if miss:
            out.append(f"key {kid}: missing {miss}")
            continue
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", kid):
            out.append(f"key {kid}: not an upper-case shell name")
        if k["step"] not in step_ids:
            out.append(f"key {kid}: unknown step {k['step']}")
        if k["ask"] not in ASK:
            out.append(f"key {kid}: ask {k['ask']!r}")
        if k["sensitive"] not in SENSITIVE:
            out.append(f"key {kid}: sensitive {k['sensitive']!r}")
        if k["sensitive"] == "secret" and (k["saved"] or k["ask"] != "never"):
            out.append(f"key {kid}: a secret is never saved and never asked")
        if "'" in k["pattern"]:
            out.append(f"key {kid}: pattern holds a single quote")
        if k["pattern"]:
            try:
                rx = re.compile(k["pattern"])
            except re.error as e:
                out.append(f"key {kid}: pattern does not compile: {e}")
                continue
            for v in k["valid"]:
                if not rx.search(v):
                    out.append(f"key {kid}: valid example {v!r} is refused")
            for v in k["invalid"]:
                if rx.search(v):
                    out.append(f"key {kid}: invalid example {v!r} is accepted")
            ex = k["example"]
            if k["saved"] and ex and not rx.search(ex) and kid not in ("EMAILS",):
                out.append(f"key {kid}: example {ex!r} does not match its pattern")
        elif k["check_on_load"]:
            out.append(f"key {kid}: check_on_load without a pattern")
        for tg in k["targets"]:
            if tg.get("target") not in (doc.get("targets") or {}):
                out.append(f"key {kid}: unknown target {tg.get('target')!r}")
        if k["when"]:
            m = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(\S+)", k["when"])
            if not m or m.group(1) not in kids:
                out.append(f"key {kid}: when {k['when']!r} is not KEY=value of a known key")
    rules = doc.get("rules") or {}
    seen: dict[str, str] = {}
    for part, names in rules.items():
        for n in names:
            if n in seen:
                out.append(f"rule {n} in both rules.{seen[n]} and rules.{part}")
            seen[n] = part
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", n):
                out.append(f"rule {n}: lower case, digits and '-' only")
    return out


def sq(v: str) -> str:
    """Single-quoted for the shell."""
    return "'" + str(v).replace("'", "'\\''") + "'"


def bash(doc: dict) -> str:
    keys = doc["keys"]
    saved = [k["id"] for k in keys if k["saved"]]
    lines = [
        "# generated by harness/azure/lib/questions.py --bash from setup-questions.json",
        f"KEYS={sq(' '.join(saved))}",
        f"KEYS_CHECKED={sq(' '.join(k['id'] for k in keys if k['check_on_load']))}",
        f"KEYS_SECRET={sq(' '.join(k['id'] for k in keys if k['sensitive'] == 'secret'))}",
        f"KEYS_CONTACT={sq(' '.join(k['id'] for k in keys if k['sensitive'] == 'contact'))}",
    ]
    for k in keys:
        i = k["id"]
        lines += [f"KRE_{i}={sq(k['pattern'])}", f"KQ_{i}={sq(k['question'])}", f"KHELP_{i}={sq(k['help'])}",
                  f"KDEF_{i}={sq(k['default'])}", f"KSTEP_{i}={sq(k['step'])}", f"KASK_{i}={sq(k['ask'])}",
                  f"KWHEN_{i}={sq(k['when'])}", f"KFROM_{i}={sq(k['default_from'])}"]
    steps = doc["steps"]
    lines += [f"STEPS_RUN_ORDER={sq(' '.join(doc['run_order']))}",
              f"STEPS_ALL={sq(' '.join(s['id'] for s in steps if s['kind'] == 'step'))}",
              f"STEPS_OPTIONAL={sq(' '.join(s['id'] for s in steps if s['kind'] == 'step' and s['optional']))}",
              f"COMMANDS={sq(' '.join(s['id'] for s in steps if s['kind'] == 'command'))}"]
    for s in steps:
        f = fn(s["id"])
        lines += [f"SPART_{f}={sq(s['part'])}", f"SNEEDS_{f}={sq(' '.join(s['needs']))}", f"SDEPLOY_{f}={sq(s['deployment'])}",
                  f"SREV_{f}={sq(s['revision'])}", f"STITLE_{f}={sq(s['title'])}", f"SWHAT_{f}={sq(s['what'])}",
                  f"SPAGES_{f}={sq('yes' if s.get('pages_w4') else 'no')}",
                  f"SSIDE_{f}={sq(chr(10).join(s['side_effects']))}", f"STOOLS_{f}={sq(' '.join(s['tools']))}"]
    for part, names in doc["rules"].items():
        lines.append(f"RULES_{part.upper()}={sq(' '.join(names))}")
    for d in doc["dashboards"]:
        lines.append(f"DASH_SUFFIX_{fn(d['key']).upper()}={sq(d['suffix'])}")
    return "\n".join(lines) + "\n"


def example(doc: dict) -> str:
    out = list(doc["example_header"])
    for k in doc["keys"]:
        if not k["saved"]:
            continue
        out += k["comment"]
        out.append(f"{k['id']}='{k['example']}'")
    return "\n".join(out) + "\n"


def template_hash(files: list[str]) -> str:
    h = hashlib.sha256()
    for f in files:
        p = ROOT / f
        h.update(f.encode() + b"\0")
        h.update(p.read_bytes() if p.exists() else b"(missing)")
        h.update(b"\0")
    return h.hexdigest()[:16]


def stale_revisions(doc: dict) -> list[str]:
    return [s["id"] for s in doc["steps"] if s["template_files"] and s["template_hash"] != template_hash(s["template_files"])]


def update_revisions(doc: dict) -> list[str]:
    changed = []
    for s in doc["steps"]:
        if not s["template_files"]:
            continue
        h = template_hash(s["template_files"])
        if s["template_hash"] != h:
            if s["template_hash"]:
                s["revision"] = int(s["revision"]) + 1
            s["template_hash"] = h
            changed.append(s["id"])
    return changed


def main(argv: list[str]) -> int:
    args = argv[1:] or ["--check"]
    doc = load()
    bad = problems(doc)
    if bad:
        for b in bad:
            print(f"setup-questions.json: {b}", file=sys.stderr)
        return 1
    a = args[0]
    if a == "--bash":
        sys.stdout.write(bash(doc))
    elif a == "--example":
        sys.stdout.write(example(doc))
    elif a == "--write-example":
        EXAMPLE.write_text(example(doc), encoding="utf-8")
    elif a == "--json":
        sys.stdout.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    elif a == "--check":
        cur = EXAMPLE.read_text(encoding="utf-8") if EXAMPLE.exists() else ""
        if cur != example(doc):
            print("setup.env.example is not the generator output: run python3 harness/azure/lib/questions.py --write-example", file=sys.stderr)
            return 1
        print("setup-questions.json: ok")
    elif a == "--update-revisions":
        changed = update_revisions(doc)
        FILE.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("revisions raised or hashed: " + (", ".join(changed) or "none"))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
