# Tests pending the 3.4.0 Azure split (plan 5.2)

One file per owner group (`G4.txt`, `G5.txt`, ...; only the owner edits its file). Each line: the test id as pytest prints it (from
`harness/tests/`), two spaces, the reason and the owner group that ports or deletes it. A file name
alone marks every test in that file. `conftest.py` runs them as strict expected failures, so a test
that passes again fails until its line is removed. G10 deletes this folder before `VERSION` says
3.4.0; `test_340_cli.py` fails if it is still here then.
