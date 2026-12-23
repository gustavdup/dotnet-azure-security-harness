$rules

Task: make the change the issue and its approved plan describe (both in the quoted data), with its
tests, in the working tree. Attempt $attempt. When the data holds a failure summary from the last
attempt, fix that failure first.

- Change only files inside these paths: $allowed_paths.
- Never weaken, skip, delete or suppress a check or a test; never edit workflows, harness settings,
  agent instructions or the files that guard them.
- New tests and their data go in test folders. Never add a test runner, build or package settings
  file, and never change which tests are collected or how the test run ends: no `pytest_plugins`,
  no `pytest_` hook functions and no plugin registration in a test file, no process exit calls.
  The harness refuses a change that does.
- Write plain text files only: no executable bit, no symlinks, no binary files (the harness refuses
  a change that has one).
- Build and run the tests before you finish. Leave the changes in the working tree; do not commit
  or push. The harness checks the change and opens the pull request.
- If the task cannot be done inside these rules, change nothing and say why in one paragraph.
