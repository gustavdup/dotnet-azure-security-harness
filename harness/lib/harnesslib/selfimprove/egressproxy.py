"""The egress proxy of the self-improvement agent container (4.0.0-beta.5 PR F). Standard library only:
it runs alone in the egress-proxy image as `python -I /p/proxy.py --allow FILE --listen HOST:PORT --log FILE`.

The agent container sits on a Docker network with no route out; this proxy is its only exit.
- Accepted: `CONNECT host:443`, for a host on the allowlist (exact match, case-folded, trailing dot
  stripped). Every other method gets 405, so plain HTTP never leaves.
- Refused (403): a host not on the list, an IP literal, a port other than 443, and an allowed host that
  resolves to a private, loopback, link-local or otherwise non-public address (no DNS rebinding to the
  runner). Every address the name resolves to is checked, and the proxy connects to a vetted address
  itself, never resolving the name again.
- A tunnel: 10 s to connect, closed after 30 min with no bytes either way.
- The log: one JSON line per connection (time, host, port, allowed, status, reason, bytes up and down,
  seconds). The harness reads it after the AI step (egress.summarize).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import select
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import urlsplit

CONNECT_TIMEOUT_S = 10
IDLE_LIMIT_S = 30 * 60
HEAD_LIMIT = 8192
HEAD_TIMEOUT_S = 10
PORT = 443


def norm_host(host: str) -> str:
    return str(host or "").strip().lower().rstrip(".")


def is_ip(host: str) -> bool:
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                                 or ip.is_reserved or ip.is_unspecified)


def resolve(host: str) -> list:
    """[(family, address)] for host on port 443 (the default resolver; tests replace Handler.resolver)."""
    return [(fam, sa[0]) for fam, _t, _p, _c, sa in socket.getaddrinfo(host, PORT, type=socket.SOCK_STREAM)]


def parse_target(target: str) -> tuple:
    """(host, port) from a CONNECT target "host:port" ("[v6]:port" too); port -1 when missing or not a number."""
    t = str(target or "")
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = t.rpartition(":")
        if not host:
            host, port = t, ""
    ok = port.isascii() and port.isdigit() and len(port) <= 5
    return norm_host(host), int(port) if ok else -1


class Handler(socketserver.BaseRequestHandler):
    allow: frozenset = frozenset()
    log_path: str = ""
    lock = threading.Lock()
    resolver = staticmethod(resolve)
    connect = staticmethod(lambda addr, fam: socket.create_connection((addr, PORT), timeout=CONNECT_TIMEOUT_S))

    def log(self, **rec) -> None:
        rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **rec}
        line = json.dumps(rec, sort_keys=True) + "\n"
        with self.lock:
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line)
            else:
                sys.stdout.write(line)
                sys.stdout.flush()

    def reply(self, code: int, text: str) -> None:
        try:
            self.request.sendall(f"HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        except OSError:
            pass

    def read_head(self) -> bytes:
        self.request.settimeout(HEAD_TIMEOUT_S)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < HEAD_LIMIT:
            chunk = self.request.recv(HEAD_LIMIT - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def handle(self) -> None:
        start = time.monotonic()
        try:
            head = self.read_head()
        except OSError:
            return
        line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = line.split()
        method, target = (parts[0].upper(), parts[1]) if len(parts) >= 2 else ("", "")
        try:
            if method == "CONNECT":
                host, port = parse_target(target)
            else:   # plain HTTP: the host of the absolute URL, for the log only
                host, port = norm_host(urlsplit(target).hostname or ""), -1
        except Exception:   # a malformed request is answered and logged, never a crash
            self.reply(400, "Bad Request")
            return self.log(host=target.encode("ascii", "replace").decode()[:255], port=-1, method=method[:16],
                            allowed=False, status=400, reason="malformed", up=0, down=0, seconds=0)
        base = {"host": host[:255], "port": port, "method": method[:16]}
        if method != "CONNECT":
            self.reply(405, "Method Not Allowed")
            return self.log(**base, allowed=False, status=405, reason="method", up=0, down=0, seconds=0)
        why = ""
        if port != PORT:
            why = "port"
        elif not host or is_ip(host):
            why = "ip_literal" if host else "no_host"
        elif host not in self.allow:
            why = "not_allowed"
        addr = None
        if not why:
            try:
                found = self.resolver(host)
            except OSError:
                found = []
            if not found:
                why = "no_address"
            elif not all(public(a) for _f, a in found):
                why = "private_address"
            else:
                addr = found[0]
        if why:
            self.reply(403, "Forbidden")
            return self.log(**base, allowed=False, status=403, reason=why, up=0, down=0,
                            seconds=round(time.monotonic() - start, 3))
        try:
            upstream = self.connect(addr[1], addr[0])
        except OSError:
            self.reply(502, "Bad Gateway")
            return self.log(**base, allowed=True, status=502, reason="connect_failed", up=0, down=0,
                            seconds=round(time.monotonic() - start, 3))
        up = down = 0
        try:
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            rest = head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
            if rest:
                upstream.sendall(rest)
                up += len(rest)
            up, down = self.relay(upstream, up, down)
        except OSError:
            pass
        finally:
            upstream.close()
            self.log(**base, allowed=True, status=200, reason="", up=up, down=down,
                     seconds=round(time.monotonic() - start, 3))

    def relay(self, upstream, up: int, down: int) -> tuple:
        client = self.request
        client.settimeout(None)
        upstream.settimeout(None)
        while True:
            ready, _, _ = select.select([client, upstream], [], [], IDLE_LIMIT_S)
            if not ready:
                return up, down
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return up, down
                if s is client:
                    upstream.sendall(data)
                    up += len(data)
                else:
                    client.sendall(data)
                    down += len(data)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def read_allow(path: str) -> frozenset:
    hosts = set()
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            h = norm_host(ln.split("#", 1)[0])
            if h:
                hosts.add(h)
    return frozenset(hosts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="egressproxy")
    ap.add_argument("--allow", required=True)
    ap.add_argument("--listen", default="0.0.0.0:3128")
    ap.add_argument("--log", default="")
    a = ap.parse_args(argv)
    Handler.allow = read_allow(a.allow)
    Handler.log_path = a.log
    host, _, port = a.listen.rpartition(":")
    with Server((host or "0.0.0.0", int(port)), Handler) as srv:
        print(f"egress proxy on {a.listen}: {len(Handler.allow)} hosts allowed", flush=True)
        srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
