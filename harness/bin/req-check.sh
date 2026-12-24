#!/usr/bin/env bash
# A pip requirements file names versions and hashes only (SEC10-6). Run before every `pip install -r`.
#   req-check.sh <requirements file>...
# Refused, before pip reads the file:
#   - anything but plain ASCII text: a byte over 0x7f (a BOM, a no-break space, U+0085, U+2028), and
#     every control character but tab and line feed (form feed, vertical tab, \x1c-\x1e, carriage
#     return): pip splits and strips lines on more characters than grep does;
#   - a `coding:` or `coding=` in any line: pip honours a PEP 263 coding comment in the first two lines,
#     and unicode_escape or utf-7 can turn the text of a comment into an option line;
#   - an option line (an index, find-links, a trusted host, an include, an editable install) other than
#     a `--hash=sha256:<64 hex>` continuation, and a URL or path requirement;
#   - an option after a requirement other than `--hash=sha256:<64 hex>`.
# Lines are read as pip reads them (FR12-9): a line ending in a backslash (not a comment line) is joined
# with the next one first, so `--hash=... \` followed by `  x -r evil.txt` is one line holding `-r`.
# Agent-locked (harnesslib/agentpaths.py). Self-contained: bash, grep and od only. Exit 0: every file is
# plain; 3: refused (the reason on stdout as a GitHub error annotation); 2: usage.
set -euo pipefail
export LC_ALL=C
[ "$#" -gt 0 ] || { echo "usage: req-check.sh <requirements file>..." >&2; exit 2; }
for req in "$@"; do
  [ -f "$req" ] || { echo "::error title=harness::$req: no such requirements file"; exit 3; }
  # Bytes outside tab, line feed and printable ASCII (od, so no locale or NUL handling matters).
  # Captured, not od | ... | grep -q: under pipefail an early grep exit gave the writer SIGPIPE, and a file with
  # many such bytes passed (review r13 I1). A file od cannot read is refused.
  bytes=$(od -An -v -tu1 "$req") || { echo "::error title=harness::$req could not be read; nothing is installed"; exit 3; }
  bad=$(tr -s ' ' '\n' <<< "$bytes" | grep -vE '^$|^(9|10|3[2-9]|[4-9][0-9]|1[01][0-9]|12[0-6])$' || true)
  if [ -n "$bad" ]; then
    echo "::error title=harness::$req is not plain ASCII text (a BOM, a non-ASCII or a control character); nothing is installed"; exit 3
  fi
  if grep -qiE 'coding[[:space:]]*[:=]' "$req"; then
    echo "::error title=harness::$req holds a coding declaration (pip would re-read the file in another encoding); nothing is installed"; exit 3
  fi
  # pip's join_lines: a line ending in a backslash, unless it is a comment line, takes the next line on
  # (the backslash dropped, nothing put between). Every check below reads the joined lines.
  joined="" buf=""
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" == *\\ ]] && ! [[ "$line" =~ ^[[:space:]]*# ]]; then
      buf+="${line%\\}"
      continue
    fi
    joined+="${buf}${line}"$'\n'
    buf=""
  done < "$req"
  [ -z "$buf" ] || joined+="${buf}"$'\n'
  # Captured first, then tested with here-strings: no grep -q at the end of a pipe (SIGPIPE under pipefail).
  lines=$(grep -vE '^[[:space:]]*(#.*)?$' <<< "$joined" || true)
  opts=$(grep -E '^[[:space:]]*-' <<< "$lines" || true)
  if [ -n "$(grep -vE '^[[:space:]]*(--hash=sha256:[0-9a-f]{64}[[:space:]]*)+(#.*)?$' <<< "$opts" | grep -v '^$' || true)" ]; then
    echo "::error title=harness::$req holds an option line (only name==version and --hash=sha256: lines); nothing is installed"; exit 3
  fi
  # After a requirement, every option word is a --hash=sha256:<64 hex> (pip reads any other, -r and -i too).
  set -f
  while IFS= read -r line; do
    first=1
    for tok in $line; do
      [[ "$tok" == \#* ]] && break
      if [ "$first" = 1 ]; then first=0; continue; fi
      if [[ "$tok" == -* ]] && ! [[ "$tok" =~ ^--hash=sha256:[0-9a-f]{64}$ ]]; then
        set +f
        echo "::error title=harness::$req holds an option after a requirement (only --hash=sha256: may follow one); nothing is installed"; exit 3
      fi
    done
  done < <(grep -vE '^[[:space:]]*-' <<< "$lines" || true)
  set +f
  if [ -n "$(grep -E '://|@|^[[:space:]]*[./~]' <<< "$lines" || true)" ]; then
    echo "::error title=harness::$req holds a URL or path requirement (only name==version and --hash=sha256: lines); nothing is installed"; exit 3
  fi
  # A trailing backslash on a comment line joins the next line into the comment for grep but not
  # always for pip: refused.
  if grep -qE '^[[:space:]]*#.*\\$' "$req"; then
    echo "::error title=harness::$req has a comment line ending in a backslash; nothing is installed"; exit 3
  fi
done
