$rules

Task: review the change in the quoted data (a diff) against its issue and plan, also in the quoted
data. The harness gate result is in the data too.

Check that the change:
- does what the issue and plan ask, and nothing else;
- has tests that would fail without it;
- weakens no check, test, suppression, workflow or setting, and adds no secret;
- touches only these paths: $allowed_paths;
- gives every check, rule or code scanning job it adds a new harness/config/agent-added.yml entry
  (added: $window_added or the day before, backlog_blocks_from exactly 56 days later), changes no
  existing entry, and adds or changes no secret detection (Gitleaks) rule.

Answer with one JSON object and nothing else:
{"verdict": "pass" or "changes", "findings": [{"file": "path", "line": 1, "message": "one finding"}]}
"file" and "line" are optional. "verdict" is "changes" when any finding must be fixed. No other keys.
You cannot approve or merge; a person does that.
