#!/usr/bin/env bash
# The ghcr.io copies of the Docker Hub scanner images (3.3.1 M), harness repo only.
#   mirror-images.sh copy    copy each pinned image to ghcr.io/<owner>/<repo>/scanners/<tool>:<tag>,
#                            byte for byte (the whole multi-arch index), unless that tag already
#                            serves the pinned digest (.github/workflows/mirror-scanners.yml)
#   mirror-images.sh check   only check that each tag serves the pinned digest (release.yml build)
# Both fail unless, at the end, every tag serves exactly the pinned digest (the sha256 of the
# manifest bytes the registry returns). Run from the repo root with HARNESS_PY set to a Python that
# has harness/requirements.txt installed, and GH_TOKEN, GITHUB_ACTOR, GITHUB_REPOSITORY set.
set -euo pipefail
mode="${1:-}"
[ "$mode" = copy ] || [ "$mode" = check ] || { echo "usage: mirror-images.sh copy|check" >&2; exit 2; }
: "${HARNESS_PY:?}" "${GH_TOKEN:?}" "${GITHUB_ACTOR:?}" "${GITHUB_REPOSITORY:?}"
list=$(PYTHONPATH=harness/lib "$HARNESS_PY" -P -m harnesslib image-sources --all --source "$GITHUB_REPOSITORY")
[ -n "$list" ] || { echo "::error::no Docker Hub scanner image pins found under harness/images"; exit 1; }
command -v skopeo >/dev/null || { sudo apt-get update -q && sudo apt-get install -y -q skopeo; }
# A throwaway auth file, removed when the script ends: the job token is not left on disk.
af=$(mktemp); raw=$(mktemp); trap 'rm -f "$af" "$raw"' EXIT
printf '{}' > "$af"   # skopeo refuses an empty auth file ("unexpected end of JSON input")
echo "$GH_TOKEN" | skopeo login ghcr.io --authfile "$af" -u "$GITHUB_ACTOR" --password-stdin >/dev/null
tr="docker:/"   # skopeo's transport prefix, joined below as "$tr/<ref>"
serves() {  # serves <tagged ref>: sha256 of the manifest bytes the tag returns, or ''
  if skopeo inspect --raw --authfile "$af" "$tr/$1" > "$raw" 2>/dev/null; then
    echo "sha256:$(sha256sum "$raw" | cut -d' ' -f1)"
  fi
}
bad=0
while read -r var hub mirror; do
  digest="${hub##*@}"
  dst="${mirror%@*}"                     # ghcr.io/<owner>/<repo>/scanners/<tool>:<tag>
  name="${hub%@*}"; name="${name%:*}"    # skopeo takes a tag or a digest, not both
  case "${name%%/*}" in *.*|*:*) src="$name@$digest";; *) src="docker.io/$name@$digest";; esac
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || [ "${mirror##*@}" != "$digest" ]; then
    echo "::error::$var: mirror $mirror and pin $hub do not have the same digest"; bad=1; continue
  fi
  got=$(serves "$dst")
  if [ "$got" != "$digest" ] && [ "$mode" = copy ]; then
    echo "$var: copying $src to $dst"
    if skopeo copy --all --preserve-digests --retry-times 3 --dest-authfile "$af" "$tr/$src" "$tr/$dst"; then
      got=$(serves "$dst")
    else
      echo "::error::$var: could not copy $src to $dst"
    fi
  fi
  if [ "$got" = "$digest" ]; then
    echo "$var: $dst is $digest"
  else
    echo "::error::$var: $dst serves ${got:-nothing}, not the pinned $digest.$([ "$mode" = check ] && echo " Run the workflow mirror-scanners.yml on main, then build again.")"
    bad=1
  fi
done <<< "$list"
exit "$bad"
