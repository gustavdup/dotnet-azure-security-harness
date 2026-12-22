# shellcheck shell=bash
# Paging levels (3.4.0). Sourced by harness/azure/setup.sh; functions only.
#
# harness/config/alert-routes.yml gives each wake-up item a level: call (voice, SMS and e-mail, action
# group AG_PAGE_NAME) or text (SMS and e-mail, AG_PAGE_TEXT_NAME); every other item is notify
# (AG_NOTIFY_NAME). lib/paging_levels.py reads it (standard library only) and validates it; the rule
# steps (github-alerts, estate-alerts, estate-vpn) pass its map to their templates, so no template
# says on its own whether a rule pages.
#
# Recipients per level (owner, 21 Dec): CALL_VOICE and CALL_SMS (the page group), TEXT_SMS (the
# page-text group). Each is optional and uses PAGE_VOICE or PAGE_SMS when empty. With no text SMS
# number at all the page-text group is not created and text items page through the page group (call).
# Numbers are never printed in full: counts here; the notify plan shows them masked (last four digits hidden).

paging_routes() { printf '%s' "${HARNESS_ALERT_ROUTES:-$ROOT/harness/config/alert-routes.yml}"; }
paging_py() { python3 -I "$HERE/lib/paging_levels.py" --routes "$(paging_routes)" "$@"; }

call_voice() { local v; v="$(get CALL_VOICE)"; printf '%s' "${v:-$(get PAGE_VOICE)}"; }
call_sms() { local v; v="$(get CALL_SMS)"; printf '%s' "${v:-$(get PAGE_SMS)}"; }
text_sms() { local v; v="$(get TEXT_SMS)"; printf '%s' "${v:-$(get PAGE_SMS)}"; }
paging_count() { printf '%s' "$1" | tr ',' '\n' | awk 'NF' | wc -l | tr -d ' '; }  # paging_count "a,b": 2

paging_text_group() { [ -n "$(text_sms)" ]; }   # true: the page-text group is created
paging_text_ag() {  # the action group of the text level: the page-text group, else the page group
  if paging_text_group; then get AG_PAGE_TEXT_NAME; else get AG_PAGE_NAME; fi
}
paging_sms_flag() { paging_text_group || printf -- '--no-sms'; }

paging_levels_json() {  # the item -> level map for the rule templates (effective: text is call without a text number)
  # shellcheck disable=SC2046
  paging_py --json $(paging_sms_flag)
}

paging_has() { paging_py --has "$1" >/dev/null 2>&1; }   # paging_has call: some wake-up item has that level

paging_check() {  # REFUSED lines for an alert-routes.yml the levels cannot be read from
  local bad
  if ! bad="$(paging_py --check 2>&1)"; then
    refuse "$(paging_routes | sed "s|^$ROOT/||"): paging levels are not valid (every wake_up item needs level: call or text):
   $(printf '%s' "$bad" | sed '2,$s/^/   /')"
    return 1
  fi
}

paging_group_of() {  # paging_group_of LEVEL (effective): the action group name
  case "$1" in call) get AG_PAGE_NAME ;; text) paging_text_ag ;; *) get AG_NOTIFY_NAME ;; esac
}

paging_plan() {  # the level table for the plan and status: item, level, action group (numbers as counts)
  local rows item lvl eff
  # shellcheck disable=SC2046
  rows="$(paging_py --table $(paging_sms_flag) 2>/dev/null)" || return 0
  say "   Paging levels (harness/config/alert-routes.yml; change one by a reviewed pull request, then rerun the step of its rule):"
  say "     call: rings $(paging_count "$(call_voice)") voice and texts $(paging_count "$(call_sms)") SMS number(s), e-mail: $(get AG_PAGE_NAME)"
  if paging_text_group; then
    say "     text: texts $(paging_count "$(text_sms)") SMS number(s), e-mail, no call: $(get AG_PAGE_TEXT_NAME)"
  else
    say "     text: no SMS number (TEXT_SMS and PAGE_SMS empty), so $(get AG_PAGE_TEXT_NAME) is not created and text items page as call"
  fi
  say "     notify: every not_wake_up item, Teams and e-mail in working hours: $(get AG_NOTIFY_NAME)"
  while IFS="$(printf '\t')" read -r item lvl eff; do
    [ -n "$item" ] || continue
    if [ "$lvl" = "$eff" ]; then say "     $(printf '%-6s %-5s' "$item" "$lvl") -> $(paging_group_of "$eff")"
    else say "     $(printf '%-6s %-5s' "$item" "$lvl") -> $(paging_group_of "$eff") (falls back to call: no text SMS number)"; fi
  done <<< "$rows"
}

paging_rule_level() {  # paging_rule_level ITEM: "text (ag-...-page-text)", the effective level and its group, for plans
  local lvl
  # shellcheck disable=SC2046
  lvl="$(paging_py --json $(paging_sms_flag) 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], "notify"))' "$1" 2>/dev/null)"
  printf '%s (%s)' "${lvl:-notify}" "$(paging_group_of "${lvl:-notify}")"
}

paging_status() {  # status and doctor: the levels, who each reaches (counts), and the level each deployed paging rule has
  local f rc=0 rows
  paging_plan
  local a b c
  f="$(mktemp)"; a="$(mktemp)"; b="$(mktemp)"; c="$(mktemp)"; TMPFILES="${TMPFILES:-} $f $a $b $c"
  # Read only; a listing that fails counts as empty (status never stops on it).
  az monitor scheduled-query list $(S) -g "$RG" -o json > "$a" 2>/dev/null || printf '[]' > "$a"
  az monitor activity-log alert list $(S) -g "$RG" -o json > "$b" 2>/dev/null || printf '[]' > "$b"
  az monitor metrics alert list $(S) -g "$RG" -o json > "$c" 2>/dev/null || printf '[]' > "$c"
  python3 -I -c 'import json,sys
out = []
for n in sys.argv[2:]:
    try:
        v = json.load(open(n))
    except ValueError:
        v = []
    out += v if isinstance(v, list) else []
json.dump(out, open(sys.argv[1], "w"))' "$f" "$a" "$b" "$c" || printf '[]' > "$f"
  # shellcheck disable=SC2046
  rows="$(paging_py --deployed "$f" "$STEM" "call=$(get AG_PAGE_NAME)" "text=$(paging_text_ag)" "notify=$(get AG_NOTIFY_NAME)" $(paging_sms_flag) 2>/dev/null)" || rc=$?
  if [ -z "$rows" ]; then say "   Deployed paging rules: none found in $RG"; return 0; fi
  say "   Deployed paging rules (rule, item, level in alert-routes.yml, level deployed):"
  printf '%s\n' "$rows" | awk -F'\t' '{ printf "     %-58s %-5s %-6s %-6s %s\n", $1, $2, $3, $4, ($5 == "ok" ? "" : ($1 ~ /-w5-site-down-/ ? "MISMATCH: rerun estate-alerts --rule web-tests" : "MISMATCH: rerun the step of this rule")) }'
  [ "$rc" = 0 ] || say "   A rule pages at another level than alert-routes.yml says: rerun its step (github-alerts, estate-alerts --rule NAME, estate-vpn; a W-5 web test: estate-alerts --rule web-tests)."
}

paging_text_missing() {  # paging_text_missing STEP: true (and a reason in PAGING_TEXT_WHY) when the rules would point at
  # a page-text group that is not there yet. Bicep does not check an `existing` group: the rules would
  # deploy and their text-level alerts would reach nobody. notify in the same run creates it first.
  PAGING_TEXT_WHY=""
  paging_text_group || return 1
  case " ${STEP_LIST:-} " in *" notify "*) return 1 ;; esac
  if az monitor action-group show $(S) -g "$RG" -n "$(get AG_PAGE_TEXT_NAME)" -o none 2>/dev/null; then return 1; fi
  PAGING_TEXT_WHY="$1: text-level items go to $(get AG_PAGE_TEXT_NAME), which does not exist in $RG yet (or could not be read): run harness/azure/setup.sh notify first (it creates the page-text group)"
  return 0
}
