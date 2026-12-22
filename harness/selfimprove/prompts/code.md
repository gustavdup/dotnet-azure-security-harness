$rules

Task: make the change the issue and its approved plan describe (both in the quoted data), with its
tests, in the working tree. Attempt $attempt. When the data holds a failure summary from the last
attempt, fix that failure first.

- Change only files inside these paths: $allowed_paths.
- Never weaken, skip, delete or suppress a check or a test; never edit workflows, harness settings,
  agent instructions or the files that guard them.
- Write plain text files only: no executable bit, no symlinks, no binary files (the harness refuses
  a change that has one).
- Build and run the tests before you finish. Leave the changes in the working tree; do not commit
  or push. The harness checks the change and opens the pull request.
- If the task cannot be done inside these rules, change nothing and say why in one paragraph.
