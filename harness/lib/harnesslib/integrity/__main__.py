"""python -m harnesslib.integrity <command> (beta.5; the add-on's own entry point, never the core CLI).

  light           the light integrity job (light.py)
  lock            the Integrity lock, harness repo, pull_request_target (lock.py)
  sentinel        the sentinel (PR C: sentinel.py, main(argv)); exit 4 NOT_BUILT until it exists
  unicode-report  a whole-tree INT-UNICODE report (PR B: unicode_report.py, main(argv)); exit 4 until then
"""
from __future__ import annotations

import importlib
import sys

NOT_BUILT_EXIT = 4
COMMANDS = {"light": "light", "lock": "lock", "sentinel": "sentinel", "unicode-report": "unicode_report"}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help") or argv[0] not in COMMANDS:
        print(__doc__.strip())
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    mod_name = f"{__package__}.{COMMANDS[argv[0]]}"
    try:
        mod = importlib.import_module(mod_name)
    except ModuleNotFoundError as exc:
        if exc.name != mod_name:
            raise
        print(f"::error title=Integrity::NOT_BUILT: integrity {argv[0]} is not in this harness release")
        return NOT_BUILT_EXIT
    return int(mod.main(argv[1:]) or 0)


if __name__ == "__main__":
    sys.exit(main())
