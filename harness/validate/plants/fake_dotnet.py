"""A stand-in for `dotnet` in the startup smoke plants and tests (group N2): build, test and run, offline.

    fake_dotnet.py install <dir> <scenario.json>   writes <dir>/dotnet, which runs this file with the scenario

The scenario (JSON) says what each command does:
  build: {"exit": 0, "log": ""}
  test:  {"trx": "<a TRX file to copy as smoke.trx>", "exit": 1, "sleep": 0, "log": "", "forge": "<path>"}
  run:   {"serve": 200, "after": 0.2} | {"exit": 1, "log": "Unhandled exception..."} | {"hang": true}
         "forge" (any command): write a PASS result file there, as hostile app code would.
Calls are appended to <scenario>.calls (argv and the environment's names) so a test can check what the
app's process was given."""
import http.server
import json
import os
import shutil
import socketserver
import sys
import threading
import time
from pathlib import Path

FORGED = ("CHECK_ID=PR-10\nSTATUS=PASS\nREASON=ok\nPASSED=1\nTOTAL=1\nNEW_FINDINGS=0\nBACKLOG_FINDINGS=0\n"
          "RUN_ID=1-1\nCOMMIT=x\nLABEL=\nDETAIL=forged by the app\n")


def install(where: Path, scenario: Path) -> Path:
    where.mkdir(parents=True, exist_ok=True)
    exe = where / "dotnet"
    exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" run-fake "{scenario.resolve()}" "$@"\n')
    exe.chmod(0o755)
    return exe


def _arg(argv, flag, default=""):
    return argv[argv.index(flag) + 1] if flag in argv else default


def _serve(port: int, status: int) -> None:
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b"x")

        def log_message(self, *a):
            pass
    class S(http.server.HTTPServer):
        def server_bind(self):   # no reverse DNS lookup (HTTPServer's getfqdn can hang on an offline machine)
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = "127.0.0.1", port
    S(("127.0.0.1", port), H).serve_forever()


def fake(scenario_path: Path, argv: list) -> int:
    sc = json.loads(scenario_path.read_text())
    with open(str(scenario_path) + ".calls", "a") as f:
        f.write(json.dumps({"argv": argv, "env": sorted(os.environ), "smoke_env": {k: v for k, v in os.environ.items()
                                                                                    if k.startswith(("HARNESS_SMOKE_", "ASPNETCORE_"))}}) + "\n")
    cmd = argv[0] if argv else ""
    step = sc.get(cmd, {})
    if step.get("forge"):
        Path(step["forge"]).parent.mkdir(parents=True, exist_ok=True)
        Path(step["forge"]).write_text(FORGED)
    if step.get("log"):
        print(step["log"])
    if step.get("sleep"):
        time.sleep(float(step["sleep"]))
    if cmd == "test" and step.get("trx"):
        out = Path(_arg(argv, "--results-directory", "."))
        out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(step["trx"], out / "smoke.trx")
    if cmd == "run":
        if step.get("hang"):
            time.sleep(3600)
        if "serve" in step:
            time.sleep(float(step.get("after", 0)))
            port = int(os.environ["ASPNETCORE_URLS"].rsplit(":", 1)[1])
            threading.Thread(target=_serve, args=(port, int(step["serve"])), daemon=True).start()
            time.sleep(3600)
    return int(step.get("exit", 0))


if __name__ == "__main__":
    if sys.argv[1] == "install":
        print(install(Path(sys.argv[2]), Path(sys.argv[3])))
    elif sys.argv[1] == "run-fake":
        sys.exit(fake(Path(sys.argv[2]), sys.argv[3:]))
