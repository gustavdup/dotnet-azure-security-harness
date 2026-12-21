"""3.4.0 (review S8): every `setup.sh WORD` a person reads (fix hints, check registry, workflows,
harnesslib messages, docs, the skill) names a step or command setup.sh knows. Text that sends someone
to `setup.sh estate-reader` (renamed core-reader) answers "unknown command"."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
Q = json.loads((ROOT / "harness" / "azure" / "setup-questions.json").read_text())
KNOWN = {s["id"] for s in Q["steps"]} | {"all", "plan", "help"}
# Prose after the word setup.sh, never a command.
PROSE = {"commands", "has", "to", "prints", "uses", "refuses", "after", "answers", "and", "asks", "is", "does",
         "writes", "reads", "sets", "never", "can", "creates", "the", "then", "itself", "step", "steps", "run",
         "without", "also", "when"}
SOURCES = ([ROOT / "README.md", ROOT / "harness" / "README.md"] + sorted((ROOT / "harness" / "config").glob("*.yml"))
           + sorted((ROOT / ".github" / "workflows").glob("*.yml")) + sorted((ROOT / ".harness").glob("*.yml"))
           + sorted((ROOT / "harness" / "lib" / "harnesslib").glob("*.py"))
           + [p for p in sorted((ROOT / "harness" / "docs").glob("*.md")) if p.name not in ("BUILD-NOTES.md",)]
           + sorted((ROOT / ".claude" / "skills").rglob("*.md")) + [ROOT / "harness" / "azure" / "setup-questions.json"])
WORD = re.compile(r"setup\.sh(?: --config \S+| --(?!config)[a-z-]+)*(?: plan)? ([a-z][a-z-]*[a-z])\b")


def test_every_setup_command_named_in_text_exists():
    assert {"core-reader", "estate-logs", "teardown", "status"} <= KNOWN
    bad = []
    for f in SOURCES:
        text = f.read_text(encoding="utf-8")
        if f.name in ("CHANGELOG.md", "TODO.md"):         # history, and commands proposed but not built
            continue
        for m in WORD.finditer(text):
            w = m.group(1)
            if w not in KNOWN and w not in PROSE:
                line = text.count("\n", 0, m.start()) + 1
                bad.append(f"{f.relative_to(ROOT)}:{line}: setup.sh {w}")
    assert not bad, "\n".join(bad)
