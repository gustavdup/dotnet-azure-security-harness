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
  nothing to harness/config/checks.yml, harness/config/checks.d/ or harness/config/rules.d/ and no
  rule to an existing check's rules folder, comes with an attack plant (harness/beta/plants/<ID>/attack/,
  files the check must report) and a control plant (harness/beta/plants/<ID>/control/, files it must
  pass), and adds or changes no secret detection (Gitleaks) rule. A file or entry written on an earlier attempt of this pull request keeps its added date: never
  ask to move it to today.

Answer with one JSON object and nothing else:
{"verdict": "pass" or "changes", "findings": [{"file": "path", "line": 1, "message": "one finding"}]}
"file" and "line" are optional. "verdict" is "changes" when any finding must be fixed. No other keys.
You cannot approve or merge; a person does that.
