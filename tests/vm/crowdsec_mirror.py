# SPDX-License-Identifier: Apache-2.0
"""A local HTTPS stand-in for CrowdSec's servers, for rehearsal VMs.

The VM's /etc/hosts points every CrowdSec name at one guest-forwarded address
(see crowdsec_offline.py); this server answers there, on the host's loopback,
and nothing it does touches the internet.

    hub-cdn / cdn-hub   the hub snapshot in the cache (index and item files),
                        whatever branch the client asks for
    version.crowdsec.net/latest   the snapshot's own version, so cscli picks
                        the hub branch without asking CrowdSec
    anything else       403 and a log line. api.crowdsec.net is the one that
                        matters: a rehearsal VM is configured never to call it
                        (online_api_credentials.yaml), so a request is a bug.

Run detached by crowdsec_offline.py: `crowdsec_mirror.py serve CACHE RUN_DIR`.
"""

from __future__ import annotations

import json
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HUB_HOSTS = ("hub-cdn.crowdsec.net", "cdn-hub.crowdsec.net")
VERSION_HOST = "version.crowdsec.net"
HOSTS = (*HUB_HOSTS, VERSION_HOST, "api.crowdsec.net", "hub-data.crowdsec.net")
PROBE_PATH = "/__mirror_ok"
PROBE_BODY = b"boxmunge-rehearsal-crowdsec-mirror\n"


def _handler(cache_root: Path, log: Path):
    hub = (cache_root / "hub").resolve()
    manifest = json.loads((cache_root / "manifest.json").read_text())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence stderr; we keep our own log
            pass

        def _reply(self, status: int, body: bytes, ctype: str = "application/json") -> None:
            with log.open("a") as f:
                f.write(f"{status} {self.headers.get('Host', '?')}{self.path}\n")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            host = (self.headers.get("Host") or "").split(":")[0].lower()
            path = self.path.split("?")[0]
            if path == PROBE_PATH:
                return self._reply(200, PROBE_BODY, "text/plain")
            if host == VERSION_HOST and path == "/latest":
                return self._reply(200, json.dumps({"name": manifest["branch"]}).encode())
            if host in HUB_HOSTS:
                # /<branch>/<hub-relative path>
                parts = path.lstrip("/").split("/", 1)
                f = (hub / parts[1]).resolve() if len(parts) == 2 else None
                if f is not None and hub in f.parents and f.is_file():
                    return self._reply(200, f.read_bytes(), "application/octet-stream")
                return self._reply(404, b'{"message": "not in the rehearsal hub cache"}')
            self._reply(403, json.dumps(
                {"message": "blocked: rehearsal VMs never contact CrowdSec"}).encode())

    return Handler


def make_server(cache_root: Path, log: Path, host: str = "127.0.0.1", port: int = 0,
                tls: tuple[Path, Path] | None = None) -> ThreadingHTTPServer:
    """The mirror, bound but not yet serving; tls is (cert chain, key)."""
    server = ThreadingHTTPServer((host, port), _handler(cache_root, log))
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(tls[0]), str(tls[1]))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return t


# -- throwaway CA -----------------------------------------------------------

def _openssl(*args: str) -> None:
    r = subprocess.run(["openssl", *args], capture_output=True, text=True, check=False)
    if r.returncode:
        raise RuntimeError(f"openssl {args[0]} failed: {r.stderr.strip()}")


def make_certs(directory: Path, names: tuple[str, ...]) -> tuple[Path, Path, Path]:
    """A per-run CA and a server certificate for names: (ca.pem, chain, key).

    The CA key is deleted here: nothing can sign another certificate with it,
    and only ca.pem (public) is ever given to a VM.
    """
    d = directory
    san = ",".join(f"DNS:{n}" for n in names)
    (d / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                              "[dn]\nCN=boxmunge rehearsal mirror CA\n"
                              "[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n")
    (d / "leaf.cnf").write_text(f"[ext]\nsubjectAltName={san}\nextendedKeyUsage=serverAuth\n"
                                "basicConstraints=CA:FALSE\n")
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "ca.key"),
             "-out", str(d / "ca.pem"), "-days", "7", "-config", str(d / "ca.cnf"))
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "leaf.key"),
             "-out", str(d / "leaf.csr"), "-subj", "/CN=crowdsec-mirror")
    _openssl("x509", "-req", "-in", str(d / "leaf.csr"), "-CA", str(d / "ca.pem"),
             "-CAkey", str(d / "ca.key"), "-CAcreateserial", "-out", str(d / "leaf.pem"),
             "-days", "7", "-extfile", str(d / "leaf.cnf"), "-extensions", "ext")
    (d / "chain.pem").write_text((d / "leaf.pem").read_text() + (d / "ca.pem").read_text())
    for junk in ("ca.key", "ca.srl", "leaf.csr", "ca.cnf", "leaf.cnf", "leaf.pem"):
        (d / junk).unlink(missing_ok=True)
    (d / "leaf.key").chmod(0o600)
    return d / "ca.pem", d / "chain.pem", d / "leaf.key"


def _serve(cache_root: Path, run_dir: Path) -> None:
    """Entry point of the detached process: serve until killed."""
    server = make_server(cache_root, run_dir / "mirror.log",
                         tls=(run_dir / "chain.pem", run_dir / "leaf.key"))
    (run_dir / "port").write_text(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "serve":
        raise SystemExit("usage: crowdsec_mirror.py serve CACHE_ROOT RUN_DIR")
    _serve(Path(sys.argv[2]), Path(sys.argv[3]))
