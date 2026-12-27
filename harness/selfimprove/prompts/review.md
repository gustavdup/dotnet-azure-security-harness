$rules

Task: review the change in the quoted data (a diff) against its issue and plan, also in the quoted
data. The harness gate result is in the data too.

Check that the change:
- does what the issue and plan ask, and nothing else;
- has tests that would fail without it;
- weakens no check, test, suppression, workflow or setting, and adds no secret;
- touches only these paths: $allowed_paths;
- adds every new check or rule as a beta check: new files under harness/beta/ only (a fragment
  harness/beta/checks.d/<ID>.yml with `stage: beta`, `mode: full` and no `warn_until`, and its code,
  rules, plants and tests in the beta folder), changes or removes no beta file that is there, adds
  nothing to harness/config/checks.yml or harness/config/checks.d/, gives a code scanning job it adds
  its own new harness/config/agent-added.yml `scans` entry (backlog_blocks_from exactly 56 days after
  its added date) and changes no existing entry, and adds or changes no secret detection (Gitleaks)
  rule. A file or entry written on an earlier attempt of this pull request keeps its added date: never
  ask to move it to today.

Answer with one JSON object and nothing else:
{"verdict": "pass" or "changes", "findings": [{"file": "path", "line": 1, "message": "one finding"}]}
"file" and "line" are optional. "verdict" is "changes" when any finding must be fixed. No other keys.
You cannot approve or merge; a person does that.
