#!/usr/bin/env bash
# sha256 over a pr-gate run archive: every file under results/, findings/ and archive/ of the given
# folder (names and bytes, sorted). The verdict job publishes it as a job output before it uploads the
# archive; the comment and notify jobs recompute it after the download and refuse an archive that does
# not match (3.3.0 fix M34): an artifact replaced by anything else in the run is never rendered.
#   archive-digest.sh <folder holding results/ findings/ archive/>
set -euo pipefail
cd "${1:?folder}"
# Names are read NUL-separated, so a name with a line break is hashed as itself (3.3.0 final fix
# R3-19). Every step's failure fails the script (pipefail, and the loop's own check below), and a
# caller treats a failed run as a mismatch.
for d in results findings archive; do if [ -d "$d" ]; then find "$d" -type f -print0; fi; done | LC_ALL=C sort -z | {
  while IFS= read -r -d '' f; do
    printf '%s\0' "$f"; h=$(sha256sum < "$f") || exit 1; printf '%s\n' "${h%% *}"
  done
} | sha256sum | cut -d' ' -f1
