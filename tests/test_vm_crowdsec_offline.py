# SPDX-License-Identifier: Apache-2.0
"""The VM harness keeps a rehearsal VM off CrowdSec's servers: the local
mirror, the Debian-derived hub cache, the cloud-config, and the guard on the
one script that may contact CrowdSec."""
from __future__ import annotations

import hashlib
import io
import json
import lzma
import shutil
import socket
import ssl
import sys
import tarfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent / "vm"))
import crowdsec_hub_cache as hc  # noqa: E402
import crowdsec_mirror as mirror  # noqa: E402
import crowdsec_offline as offline  # noqa: E402
import fetch_crowdsec_hub_cache as fetch  # noqa: E402

VM_DIR = Path(__file__).resolve().parent / "vm"


# -- a tiny hub: linux (-> syslog parser), sshd, caddy ----------------------

def _hub() -> tuple[dict[str, bytes], dict]:
    files = {
        "collections/crowdsecurity/linux.yaml": b"linux", "collections/crowdsecurity/sshd.yaml": b"sshd",
        "collections/crowdsecurity/caddy.yaml": b"caddy", "parsers/s00-raw/crowdsecurity/syslog.yaml": b"sys",
        "scenarios/crowdsecurity/ssh-bf.yaml": b"bf", "parsers/s01-parse/crowdsecurity/other.yaml": b"x",
    }

    def entry(path, **kids):
        return {"path": path, "version": "0.1", **kids,
                "versions": {"0.1": {"digest": hashlib.sha256(files[path]).hexdigest()}}}
    c = "collections/crowdsecurity/"
    index = {"collections": {
        "crowdsecurity/linux": entry(c + "linux.yaml", parsers=["crowdsecurity/syslog"]),
        "crowdsecurity/sshd": entry(c + "sshd.yaml", scenarios=["crowdsecurity/ssh-bf"]),
        "crowdsecurity/caddy": entry(c + "caddy.yaml", collections=["crowdsecurity/linux"])},
        "parsers": {"crowdsecurity/syslog": entry("parsers/s00-raw/crowdsecurity/syslog.yaml"),
                    "crowdsecurity/other": entry("parsers/s01-parse/crowdsecurity/other.yaml")},
        "scenarios": {"crowdsecurity/ssh-bf": entry("scenarios/crowdsecurity/ssh-bf.yaml")}}
    return files, index


def _write_hub(root: Path, patch: dict[str, bytes] | None = None) -> None:
    files, index = _hub()
    hub = root / "hub"
    for rel, body in {**files, **(patch or {})}.items():
        (hub / rel).parent.mkdir(parents=True, exist_ok=True)
        (hub / rel).write_bytes(body)
    (hub / ".index.json").write_text(json.dumps(index))
    (root / "manifest.json").write_text(json.dumps({"branch": "v1.4.6", "version": "1.4.6-10"}))


# -- hub cache from the Debian package ---------------------------------------

def _deb(hub_files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for rel, body in hub_files.items():
            ti = tarfile.TarInfo("./usr/share/crowdsec/hub/" + rel)
            ti.size = len(body)
            tar.addfile(ti, io.BytesIO(body))
    data = lzma.compress(buf.getvalue(), format=lzma.FORMAT_XZ)
    out = b"!<arch>\n"
    for name, body in (("debian-binary", b"2.0\n"), ("data.tar.xz", data)):
        out += f"{name + '/':<16}0           0     0     100644  {len(body):<10}`\n".encode() + body
        out += b"\n" if len(body) % 2 else b""
    return out


def test_build_from_debian_uses_only_debian_and_reconciles_patched_items(tmp_path) -> None:
    files, index = _hub()
    # Debian patched the ssh scenario: the index still carries upstream's digest.
    shipped = {**files, "scenarios/crowdsecurity/ssh-bf.yaml": b"debian-patched", ".index.json": json.dumps(index).encode()}
    deb = _deb(shipped)
    packages = (f"Package: other\nVersion: 1\n\nPackage: crowdsec\nVersion: 1.4.6-10+b5\n"
                f"Filename: pool/c/crowdsec/c.deb\nSHA256: {hashlib.sha256(deb).hexdigest()}\n")
    asked: list[str] = []

    def download(url: str) -> bytes:
        asked.append(url)
        return lzma.compress(packages.encode()) if url.endswith("Packages.xz") else deb

    manifest = hc.build_from_debian(tmp_path / "cache", download)
    assert all(u.startswith("https://deb.debian.org/") for u in asked)
    assert manifest["branch"] == "v1.4.6" and manifest["patched"] == ["scenarios/crowdsecurity/ssh-bf.yaml"]
    new = json.loads((tmp_path / "cache/hub/.index.json").read_text())
    assert new["scenarios"]["crowdsecurity/ssh-bf"]["versions"]["0.1"]["digest"] == \
        hashlib.sha256(b"debian-patched").hexdigest()


def test_a_deb_that_does_not_match_debians_index_is_refused(tmp_path) -> None:
    packages = "Package: crowdsec\nVersion: 1.4.6-10\nFilename: p.deb\nSHA256: " + "0" * 64 + "\n"
    with pytest.raises(RuntimeError, match="SHA256"):
        hc.build_from_debian(tmp_path, lambda u: lzma.compress(packages.encode())
                             if u.endswith("xz") and "Packages" in u else b"deb")


def test_the_downloader_refuses_a_crowdsec_host() -> None:
    with pytest.raises(RuntimeError, match="refusing to contact CrowdSec"):
        hc._download("https://hub-cdn.crowdsec.net/x")


# -- the mirror --------------------------------------------------------------

def _get(port: int, host: str, path: str, ctx: ssl.SSLContext | None = None) -> tuple[int, bytes]:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock = ctx.wrap_socket(raw, server_hostname=host) if ctx else raw
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), body


@pytest.fixture
def served(tmp_path):
    _write_hub(tmp_path / "cache")
    log = tmp_path / "mirror.log"
    server = mirror.make_server(tmp_path / "cache", log)
    mirror.serve_in_thread(server)
    yield server.server_address[1], log
    server.shutdown()


def test_the_mirror_serves_the_hub_for_any_branch_and_nothing_else(served) -> None:
    port, log = served
    assert _get(port, "hub-cdn.crowdsec.net", "/v1.4.6/collections/crowdsecurity/caddy.yaml") == (200, b"caddy")
    assert _get(port, "cdn-hub.crowdsec.net", "/master/.index.json")[0] == 200
    assert _get(port, "hub-cdn.crowdsec.net", "/master/collections/nope.yaml")[0] == 404
    assert _get(port, "hub-cdn.crowdsec.net", "/master/../manifest.json")[0] == 404
    assert json.loads(_get(port, "version.crowdsec.net", "/latest")[1]) == {"name": "v1.4.6"}
    assert _get(port, "api.crowdsec.net", "/v2/watchers")[0] == 403
    assert _get(port, "hub-data.crowdsec.net", "/x")[0] == 403
    assert "403 api.crowdsec.net/v2/watchers" in log.read_text()


def test_the_vm_trusts_the_mirrors_certificate_for_every_name(tmp_path, served) -> None:
    pytest.importorskip("yaml")
    if not shutil.which("openssl"):
        pytest.skip("no openssl")
    certs = tmp_path / "certs"
    certs.mkdir()
    ca, chain, key = mirror.make_certs(certs, mirror.HOSTS)
    assert not (certs / "ca.key").exists()
    _write_hub(tmp_path / "c2")
    server = mirror.make_server(tmp_path / "c2", tmp_path / "l", tls=(chain, key))
    mirror.serve_in_thread(server)
    try:
        ctx = ssl.create_default_context(cafile=str(ca))  # what the guest's trust store does
        for host in mirror.HOSTS:
            assert _get(server.server_address[1], host, mirror.PROBE_PATH, ctx) == (200, mirror.PROBE_BODY)
        with pytest.raises(ssl.SSLCertVerificationError):
            _get(server.server_address[1], "example.com", mirror.PROBE_PATH, ctx)
    finally:
        server.shutdown()


# -- cloud-config ------------------------------------------------------------

def test_cloud_config_opts_out_of_capi_and_routes_every_name(tmp_path) -> None:
    block = offline.cloud_init_block("-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n")
    doc = yaml.safe_load(block)
    files = {f["path"]: f["content"] for f in doc["write_files"]}
    assert files[offline.CAPI_CREDENTIALS].startswith("#")  # postinst skips `capi register`
    assert "BEGIN CERTIFICATE" in files[offline.CA_PATH]
    hosts_cmd = doc["runcmd"][0][2]
    assert hosts_cmd.startswith("echo '10.0.2.100 ") and all(h in hosts_cmd for h in mirror.HOSTS)
    assert ["update-ca-certificates"] in doc["runcmd"]


def test_user_data_template_takes_the_block_once() -> None:
    template = (VM_DIR / "cloud-init" / "user-data").read_text()
    assert template.count("__OFFLINE_CROWDSEC_CONFIG__") == 1
    text = template.replace("__OFFLINE_CROWDSEC_CONFIG__", offline.cloud_init_block("pem\n"))
    for key in ("write_files:", "runcmd:"):
        assert text.count("\n" + key) == 1  # a duplicate key would silently drop the first
    doc = yaml.safe_load(text.replace("__SSH_PUBLIC_KEY__", "ssh-ed25519 AAAA").replace("__HOST_KEY_CONFIG__", ""))
    assert doc["write_files"] and doc["runcmd"]


def test_qemu_forwards_the_gateway_to_the_mirror_port(tmp_path) -> None:
    (offline.run_dir(tmp_path)).mkdir()
    (offline.run_dir(tmp_path) / "port").write_text("43210")
    assert offline.nic_option(tmp_path) == "guestfwd=tcp:10.0.2.100:443-cmd:nc 127.0.0.1 43210"


# -- the guarded fetch: the only code that may contact CrowdSec --------------

class _Hub(BaseHTTPRequestHandler):
    seen: list[str] = []
    fail_on: str | None = None
    files, index = _hub()

    def log_message(self, *a) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        type(self).seen.append(self.path)
        rel = self.path.split("/", 2)[2]
        if self.fail_on and self.fail_on in self.path:
            self.send_response(403)
            self.end_headers()
            return
        body = json.dumps(self.index).encode() if rel == ".index.json" else self.files[rel]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def fake_cdn():
    _Hub.seen, _Hub.fail_on = [], None
    srv = HTTPServer(("127.0.0.1", 0), _Hub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield _Hub, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


ALLOW = {fetch.ALLOW_ENV: "1"}
T0 = 1_800_000_000.0


def test_without_the_allow_variable_no_request_is_made(tmp_path, fake_cdn) -> None:
    hub, url = fake_cdn
    with pytest.raises(fetch.Refused, match=fetch.ALLOW_ENV):
        fetch.Fetcher(tmp_path, url, clock=lambda: T0).run("v1.4.6", {})
    assert hub.seen == [] and not (tmp_path / "crowdsec-hub-fetch.log").exists()


def test_a_recent_previous_attempt_means_no_request(tmp_path, fake_cdn) -> None:
    hub, url = fake_cdn
    (tmp_path / "crowdsec-hub-fetch.log").write_text(f"{fetch._ts(T0 - 89 * 60)}\tGET\thttps://x/y\n")
    with pytest.raises(fetch.Refused, match="wait 2 more minutes"):
        fetch.Fetcher(tmp_path, url, clock=lambda: T0).run("v1.4.6", ALLOW)
    assert hub.seen == []


def test_after_90_minutes_it_fetches_each_url_once_and_fills_the_cache(tmp_path, fake_cdn) -> None:
    hub, url = fake_cdn
    (tmp_path / "crowdsec-hub-fetch.log").write_text(f"{fetch._ts(T0 - 91 * 60)}\tGET\thttps://x/y\n")
    fetch.Fetcher(tmp_path, url, clock=lambda: T0).run("v1.4.6", ALLOW)
    assert len(hub.seen) == len(set(hub.seen)) == 6  # index + 5 items; `other` is not wanted
    log = (tmp_path / "crowdsec-hub-fetch.log").read_text().splitlines()
    assert len(log) == 1 + 6  # every request logged
    assert (tmp_path / "crowdsec-hub/hub/collections/crowdsecurity/caddy.yaml").read_bytes() == b"caddy"
    assert json.loads((tmp_path / "crowdsec-hub/manifest.json").read_text())["branch"] == "v1.4.6"


def test_the_first_403_stops_the_run_with_no_retry_and_later_runs_skip_what_was_fetched(tmp_path, fake_cdn) -> None:
    hub, url = fake_cdn
    hub.fail_on = "crowdsecurity/sshd.yaml"
    with pytest.raises(urllib.error.HTTPError):
        fetch.Fetcher(tmp_path, url, clock=lambda: T0).run("v1.4.6", ALLOW)
    assert hub.seen[-1].endswith("collections/crowdsecurity/sshd.yaml")
    assert len(hub.seen) == len(set(hub.seen))  # no URL asked for twice, so no retry
    n_first = len(hub.seen)
    assert "HTTP 403" in (tmp_path / "crowdsec-hub-fetch.log").read_text()
    # Within 90 minutes: refused outright.
    with pytest.raises(fetch.Refused):
        fetch.Fetcher(tmp_path, url, clock=lambda: T0 + 3600).run("v1.4.6", ALLOW)
    assert len(hub.seen) == n_first
    # Later, with the block over: only the URLs never fetched are requested.
    hub.fail_on = None
    fetch.Fetcher(tmp_path, url, clock=lambda: T0 + 7200).run("v1.4.6", ALLOW)
    assert len(hub.seen) == len(set(hub.seen)) + 1  # only the URL that was refused is asked for again
