# SPDX-License-Identifier: Apache-2.0
"""Keep every CrowdSec request of a rehearsal VM off the internet.

Fresh installs from one workstation IP got it rate-limited by CrowdSec's CDN
(HTTP 403, and continued requests prolong the block). A rehearsal VM therefore
never reaches a crowdsec.net host:

 * Central API: cloud-init writes /etc/crowdsec/online_api_credentials.yaml
   as a comment (the Debian package's documented opt-out). The package's
   postinst then skips `cscli capi register`, and crowdsec starts with "push
   and pull to Central API disabled": no community blocklist, no signals.
 * Hub: cloud-init maps hub-cdn, cdn-hub, version, hub-data and api.crowdsec.net
   to 10.0.2.100 in the guest's /etc/hosts. QEMU forwards 10.0.2.100:443 to a
   mirror on the host's loopback (crowdsec_mirror.py) serving the hub snapshot
   from Debian's crowdsec package (crowdsec_hub_cache.py). A throwaway CA,
   made per run, is installed in the guest so cscli's TLS check passes.
   Anything the mirror does not serve is answered 403 and logged.

A driver gets all of this from vm-test.py's build_cloud_init_iso, launch_qemu,
check_guest_egress and kill_qemu. Nothing here has a switch back to the
internet: a missing cache is built from Debian's archive, a broken mirror
stops the run.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import crowdsec_hub_cache as hub_cache
import crowdsec_mirror as mirror

GATEWAY = "10.0.2.100"  # inside QEMU's 10.0.2.0/24, free of its own services
CA_PATH = "/usr/local/share/ca-certificates/boxmunge-rehearsal-mirror.crt"
CAPI_CREDENTIALS = "/etc/crowdsec/online_api_credentials.yaml"
CAPI_OPT_OUT = "# no thanks: rehearsal VMs never register with the CrowdSec Central API\n"


def cache_root(cache_dir: Path) -> Path:
    return Path(os.environ.get("BOXMUNGE_VM_CROWDSEC_CACHE", cache_dir / "crowdsec-hub"))


def run_dir(cache_dir: Path) -> Path:
    return cache_dir / "crowdsec-mirror"


def _indent(text: str, n: int = 6) -> str:
    return "".join(" " * n + line + "\n" for line in text.splitlines())


def cloud_init_block(ca_pem: str) -> str:
    """cloud-config that opts out of the Central API and routes the names."""
    hosts = f"{GATEWAY} {' '.join(mirror.HOSTS)}"
    return (
        "write_files:\n"
        f"  - path: {CA_PATH}\n"
        "    permissions: '0644'\n"
        "    content: |\n" + _indent(ca_pem) +
        f"  - path: {CAPI_CREDENTIALS}\n"
        "    permissions: '0600'\n"
        "    content: |\n" + _indent(CAPI_OPT_OUT) +
        "runcmd:\n"
        f"  - [sh, -c, \"echo '{hosts}' >> /etc/hosts\"]\n"
        "  - [update-ca-certificates]\n"
    )


def start(cache_dir: Path) -> str:
    """Start the mirror for a VM and return the cloud-config block for it."""
    stop(cache_dir)
    root = cache_root(cache_dir)
    hub_cache.ensure(root)
    rd = run_dir(cache_dir)
    rd.mkdir(parents=True, mode=0o700)
    ca, _chain, _key = mirror.make_certs(rd, mirror.HOSTS)
    proc = subprocess.Popen(
        [sys.executable, str(Path(mirror.__file__).resolve()), "serve", str(root), str(rd)],
        stdout=(rd / "serve.out").open("w"), stderr=subprocess.STDOUT, start_new_session=True)
    (rd / "pid").write_text(str(proc.pid))
    for _ in range(50):
        if (rd / "port").is_file():
            return cloud_init_block(ca.read_text())
        if proc.poll() is not None:
            raise RuntimeError(f"CrowdSec mirror exited:\n{(rd / 'serve.out').read_text()}")
        time.sleep(0.1)
    raise RuntimeError("CrowdSec mirror did not come up in 5s")


def nic_option(cache_dir: Path) -> str:
    """The `-nic user,...` option that forwards GATEWAY:443 to the mirror."""
    port = (run_dir(cache_dir) / "port").read_text().strip()
    return f"guestfwd=tcp:{GATEWAY}:443-cmd:nc 127.0.0.1 {port}"


def stop(cache_dir: Path) -> None:
    """Stop the mirror and delete its run directory (and the leaf key)."""
    rd = run_dir(cache_dir)
    pid_file = rd / "pid"
    if pid_file.is_file():
        try:
            os.kill(int(pid_file.read_text()), signal.SIGTERM)
        except (ValueError, OSError):
            pass
    if rd.is_dir():
        for f in rd.iterdir():
            f.unlink()
        rd.rmdir()


def check_guest(ssh_run, port: int, cache_dir: Path) -> None:
    """Fail unless the guest reaches the mirror, not CrowdSec, by every name."""
    cmd = (f"for h in {' '.join(mirror.HOSTS)}; do "
           "[ \"$(getent hosts $h | cut -d' ' -f1)\" = " + GATEWAY + " ] || { echo \"$h not routed\"; exit 1; }; done; "
           f"curl -fsS https://hub-cdn.crowdsec.net{mirror.PROBE_PATH}; "
           f"test -s {CAPI_CREDENTIALS}")
    r = ssh_run("test", port, cmd, check=False)
    if r.returncode or mirror.PROBE_BODY.decode().strip() not in r.stdout:
        raise RuntimeError(
            "The VM does not reach the local CrowdSec mirror (the VM must never contact "
            "CrowdSec's servers).\n"
            f"{r.stdout}{r.stderr}\n"
            f"Check {run_dir(cache_dir)}/mirror.log and that `nc` is on the host's PATH "
            "(QEMU's guestfwd runs it).")
