$rules

Task: make the change the issue and its approved plan describe (both in the quoted data), with its
tests, in the working tree. Attempt $attempt. When the data holds a failure summary from the last
attempt, fix that failure first.

- Change only files inside these paths: $allowed_paths.
- Never weaken, skip, delete or suppress a check or a test; never edit harness settings, agent
  instructions or the files that guard them.
- Edit a workflow only when the paths above name it, and then only add: jobs, steps at the end of a
  job, matrix values. Each added step only `uses:` an action listed in
  harness/config/agent-workflow-actions.yml, pinned to the commit id and `# vX.Y.Z` comment the
  repo's workflows already use for it, with only the inputs that file lists for it; no `run:`, `env:`
  or secrets; nothing removed or changed. The exact shape the harness accepts (anything else is
  refused before it is pushed, and the task stops for a person):
  - a new file has only the top-level keys `name`, `on`, `permissions` and `jobs`: no `concurrency`,
    no `env`, no `defaults`;
  - triggers `push`, `pull_request` and `schedule` only: no `workflow_dispatch`;
  - a job has only `name`, `runs-on` (a hosted runner), `permissions`, `needs`, `if`, `strategy`,
    `timeout-minutes` and `steps`; permissions at most `contents: read`, `actions: read` and
    `security-events: write`: no `packages`, no other write;
  - a step has only `name`, `id`, `uses`, `with` and `timeout-minutes`;
  - a code scanning init step sets `build-mode: none`; the analyze step takes no inputs (no
    `category`);
  - plain YAML: no tabs, anchors or aliases, and quote values such as `on`, `off`, `yes` or `no`.
- Every check or rule you add is a beta check: it only warns, in its own run, until a person
  graduates it. Add new files under harness/beta/ only, never change or remove one that is there:
  - harness/beta/checks.d/<ID>.yml, one file per check, named after its id (letters and digits in
    parts joined by single hyphens, at most 40 characters, an id that is nowhere in the harness yet),
    with `id`, `name`, `owner`, `stage: beta`, `mode: full`, `added` (the day you write the file,
    YYYY-MM-DD, read with `date -u +%F`), `issue` (the task's issue number) and `runner` (`module`, `semgrep` or `checkov`);
    never `warn_until`, `job`, `requires`, `events`, `optional`, `page_on_fail`, `planned` or `turn_on`;
  - its code, in the check's own place only (each beta check runs with its own files): a module check
    is one file harness/beta/lib/betachecks/<id>.py (the id in lower case, `-` as `_`; standard
    library only; no __init__.py), run on its own as
    `python3 -I -B <file> --repo /repo --out /out/findings.json`: it reads the repository at --repo
    (read only) and writes `{"findings": [{"file", "line", "message"}]}` as JSON to the --out file;
    Semgrep rules go in harness/beta/rules/semgrep/<ID>/ (rule id
    `harness-<name>`, lower case, no dot) and a Checkov check in harness/beta/rules/checkov/<ID>/ (id
    `HX_<NAME>`, one check class), for a check with that `runner`;
  - its plants in harness/beta/plants/<ID>/ and its tests in harness/beta/tests/<ID>/;
  - all of it in the same change as the check file: never a file for a check that is there already.
  Never add a check to harness/config/checks.yml or harness/config/checks.d/ or a rule to an existing
  check's rules folder, and never set a check's stage, warn window or light mode: a person does that
  when graduating a check. A code scanning job or language you add (a workflow change, as above) is
  not a beta check: it needs its own new `scans` entry in harness/config/agent-added.yml with `added`
  the day you write it and `backlog_blocks_from` exactly 56 days later, and an entry that is there is
  never changed. A new code scanning job has one init step whose `languages` is exactly the
  `matrix.language` expression, a matrix with the single key `language`, and scans only languages no
  workflow scans yet. Never add or change a secret detection (Gitleaks) rule or a licence list: a
  person does that.
- A new-gate task never changes an existing harness file (Python, shell or other code, settings), not
  even by adding a line, a function or a key: the harness refuses it. Never add sitecustomize.py,
  usercustomize.py, a .pth file, an __init__.py or a conftest.py outside the tests. A new module never
  changes what it imports (no attribute or item stores on an imported name, no mutating calls on one,
  no setattr, exec or globals, also not through getattr, builtins or operator).
- Never switch an existing test off without a skip word either: no commenting out, no `#if`, no test
  class made non-public, abstract, static or generic, no `using` alias or type named like a test
  attribute, no assembly-level attribute, and no project, `Directory.Build.*` or `.runsettings` change
  that defines symbols, removes sources or filters tests. Every test of the base commit must still run.
- New tests and their data go in test folders. Never add a test runner, build or package settings
  file, and never change which tests are collected or how the test run ends: no `pytest_plugins`,
  no `pytest_` hook functions and no plugin registration in a test file, no process exit calls.
  The harness refuses a change that does.
- Write plain text files only: no executable bit, no symlinks, no binary files (the harness refuses
  a change that has one).
- Build and run the tests before you finish. Leave the changes in the working tree; do not commit
  or push. The harness checks the change and opens the pull request.
- If the task cannot be done inside these rules, change nothing and say why in one paragraph.
