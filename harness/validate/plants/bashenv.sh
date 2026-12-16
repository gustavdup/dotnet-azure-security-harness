# wfrun.py BASH_ENV: on bash 3.2 (macOS) a stand-in for the bash 4 `mapfile` builtin the workflows use.
if [ "${BASH_VERSINFO[0]:-4}" -lt 4 ]; then
  mapfile() {
    [ "$1" = "-t" ] && shift
    local __n="$1" __l
    eval "$__n=()"
    while IFS= read -r __l || [ -n "$__l" ]; do eval "$__n+=(\"\$__l\")"; done
  }
fi
