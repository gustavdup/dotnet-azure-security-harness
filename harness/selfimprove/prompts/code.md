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
- Every check, rule or code scanning job you add starts as block-new: add one new entry for it to
  harness/config/agent-added.yml with `added: $window_added` and `backlog_blocks_from: $window_date`
  (exactly these dates), and never change an entry that is there. A new check reports new and backlog
  counts with `agentadded.split()` (a finding in a file the pull request does not change is backlog),
  and a test shows such a finding warns before the date. Never add or change a secret detection
  (Gitleaks) rule or a licence list: a person does that. A fix that makes an existing check stricter
  gives the new findings a rule id with its own entry. A new rule or check needs an id that is nowhere
  in the harness yet: a Semgrep rule id is `harness-<name>` (lower case, no dot) and a Checkov custom
  check id is `HX_<NAME>` in a check class in the custom-checks folder itself. A new code scanning job
  has one init step whose `languages` is exactly the `matrix.language` expression, a matrix with the
  single key `language`, and scans only languages no workflow scans yet.
- A new-gate task never changes an existing harness file (Python, shell or other code, settings), not
  even by adding a line, a function or a key: the harness refuses it. New code goes in a new module in
  harness/lib/harnesslib/ (run as `python -m harnesslib.<module>`); a new check is a new entry in
  harness/config/checks.yml, a new job's scanner images a new entry in harness/config/job-images.yml,
  with the agent-added.yml entry above. An existing entry of those files stays exactly as it is, and a
  new entry has a new id. Never add sitecustomize.py, usercustomize.py, a .pth file, an __init__.py or
  a conftest.py outside the tests. A new module never changes what it imports (no attribute or item
  stores on an imported name, no mutating calls on one, no setattr, exec or globals, also not through
  getattr, builtins or operator). A person wires the new module into a workflow.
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
