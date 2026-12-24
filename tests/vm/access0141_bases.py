# SPDX-License-Identifier: Apache-2.0
"""The snapshots vm-access-0141.py's rows start from, each built from its parent.

raw -> s132 (0.13.2, two projects, a plugin, off-site store, alert receiver)
    -> s140 (0.14.0, probation closed) -> s141 (0.14.1, probation closed)
raw -> fresh141a (0.14.1 installed directly) -> fresh141 (with this test's services)
raw -> plain140, plain132 (0.14.0 or 0.13.2 installed directly, one project, none of
       this test's systemd units, and an AIDE database made after all that)
"""
from __future__ import annotations

import time

import access0141_box as box
import access0141_guest as inside
import vm_guest_access as guest


def boot_raw() -> None:
    box.create()
    box.start(box.FIRST_SSH)

    def ssh_run(user, port, command, check=True):
        done = box.ssh(user, command, port=port)
        if check and done.returncode:
            raise box.BoxError(done.stderr)
        return done

    guest.check_cloud_init(ssh_run, box.FIRST_SSH)
    guest.pin_tsc_clocksource(ssh_run, box.FIRST_SSH, box.wait_ssh)
    guest.check_guest_egress(ssh_run, box.FIRST_SSH)
    box.snapshot("raw")


def install(version: str, *, user: str = "test", port: int = box.FIRST_SSH) -> None:
    """install.sh of a local release on the raw VM; leaves it on port 922."""
    inside.upload_release(version, port=port, place="/root/vm-install")
    began = time.time()
    done = box.ssh(user, box.root_command(
        f"cd /root && tar xzf vm-install/{version}/boxmunge-{version}.tar.gz && bash boxmunge/install.sh "
        f"--hostname {box.DOMAIN} --ssh-key '{box.public('owner')}' --ssh-port 922 "
        "--self-signed-tls --no-crowdsec </dev/null"), port=port, timeout=3000)
    (box.EVIDENCE / f"install-{version}.log").write_text(done.stdout + done.stderr)
    print(f"install {version}: exit {done.returncode}, {time.time() - began:.0f} s")
    if done.returncode:
        raise box.BoxError((done.stdout + done.stderr)[-3000:])
    box.wait_ssh()


def _logged(name: str, script: str, *, user: str = "root", timeout: int = 3000) -> str:
    done = (box.ssh("supervisor", box.root_command(script), timeout=timeout) if user == "root"
            else box.ssh(user, script, timeout=timeout))
    text = done.stdout + done.stderr
    with (box.EVIDENCE / f"base-{name}.log").open("a") as log:
        log.write(f"$ [{user}] {script}\n{text}\nexit {done.returncode}\n\n")
    if done.returncode:
        raise box.BoxError(f"exit {done.returncode}: {script}\n{text[-3000:]}")
    return text


def _s132() -> None:
    box.restore("raw")
    install(inside.OLD)
    inside.install_services()
    for version in (inside.BASE, inside.NEW):
        inside.upload_release(version)
    inside.configure_box()
    grants = {"plugins": {"allow": {"*": "observe", inside.PLUGIN: "operate"}}}
    for project, extra in (("alpha", grants), ("bravo", {})):
        _logged("s132", f"boxmunge-server project-add {project}")
        ref = inside.put_bundle(project, 1, manifest=extra)
        _logged("s132", f"prod-deploy {project} --ref {ref}", user="deploy")
    box.push(inside.plugin_bundle(), "/opt/boxmunge/inbox/ops.tar.gz", mode="0644")
    server = "boxmunge-server"
    _logged("s132", f"{server} plugin install --source /opt/boxmunge/inbox/ops.tar.gz --host {inside.PLUGIN_HOST} "
                    f"--auth-host {inside.AUTH} --yes")
    for command in (f"add {inside.PLUGIN} --project bravo --level manage",
                    f"add {inside.PLUGIN} --project '*' --level manage",
                    f"sensitive add {inside.PLUGIN} --read logs --project alpha",
                    f"security {inside.PLUGIN} on"):
        _logged("s132", inside.plugin_access(command))
    # Project by project: 0.13.2's own `backup-sync` stops at the directory a
    # plugin install leaves in projects/ (filtered out since 0.14.0).
    for project in ("alpha", "bravo"):
        _logged("s132", f"backup {project}", user="deploy")
        _logged("s132", f"backup-sync {project}", user="deploy")


def _upgraded(parent: str, name: str, version: str) -> None:
    box.restore(parent)
    _logged(name, inside.upgrade(version))
    _logged(name, inside.END_PROBATION)
    inside.wrap_tools()


def _s140() -> None:
    _upgraded("s132", "s140", inside.BASE)


def _s141() -> None:
    _upgraded("s140", "s141", inside.NEW)


def _fresh141a() -> None:
    box.restore("raw")
    install(inside.NEW)


def _plain(name: str, version: str) -> None:
    box.restore("raw")
    install(version)
    inside.upload_release(inside.NEW)
    inside.wrap_tools()
    inside.offer(None)
    _logged(name, "boxmunge-server project-add alpha")
    ref = inside.put_bundle("alpha", 1)
    _logged(name, f"prod-deploy alpha --ref {ref}", user="deploy")
    inside.version_service_file()
    _logged(name, "rm -rf /root/vm-install /root/boxmunge; aideinit -y -f; ls -la /var/lib/aide; cat /opt/boxmunge/upgrade-root/aide-rules-written || echo no marker")


def _plain140() -> None:
    _plain("plain140", inside.BASE)


def moved_s140() -> None:
    """An s140 made when this test still kept its files in /root and /usr/local: move them."""
    box.restore("s140")
    box.root(f"set -e; systemctl stop vm-version-service vm-alert-receiver; mkdir -p {inside.SCRATCH}; "
             f"mv /usr/local/lib/vm-staging {inside.SCRATCH}/staging; cd /root; "
             f"for f in vm-*; do mv $f {inside.SCRATCH}/${{f#vm-}}; done")
    inside.install_services()
    inside.upload_release(inside.NEW)
    box.root("systemctl restart vm-version-service vm-alert-receiver; ! ls -d /root/vm-*")
    box.snapshot("s140")


def _plain132() -> None:
    _plain("plain132", inside.OLD)


def _fresh141() -> None:
    box.restore("fresh141a")
    inside.install_services()
    inside.configure_box()


BUILDERS = {"s132": _s132, "s140": _s140, "s141": _s141, "fresh141a": _fresh141a, "fresh141": _fresh141,
            "plain140": _plain140, "plain132": _plain132}


def prepare(name: str) -> None:
    BUILDERS[name]()
    box.snapshot(name)
    print(f"snapshot {name} is ready")
