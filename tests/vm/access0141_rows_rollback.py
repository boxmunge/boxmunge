# SPDX-License-Identifier: Apache-2.0
"""B rows: an older release takes over, and the way back up.

B.1-B.4 start from s141p (0.14.1 in probation), B.5 and B.6 from s140, the
rest from s141q (0.14.1 with everything the Q rows left)."""
from __future__ import annotations

import json
import os
import subprocess
import time

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps

row = box.row
# health of the live slot fails from here on; a second failed check rolls the box back
FAIL_PROBATION = (
    "s=$(readlink -f /opt/boxmunge/env-active)/bin/boxmunge-server && mv \"$s\" \"$s.real\" && "
    "{ echo '#!/bin/sh'; echo '[ \"$1\" = health ] && exit 2'; echo \"exec $s.real \\\"\\$@\\\"\"; } > \"$s\" "
    f"&& chmod +x \"$s\"; for n in 1 2 3; do BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL} {inside.SHIM} "
    "check-probation; done; cat /opt/boxmunge/upgrade-state/active-slot")
# A socket path may have 104 characters at most, so it is given relative to where this runs.
MASTER = os.path.relpath(box.CACHE / "tmp/cm")


def shared(name: str, *extra: str) -> tuple[str, ...]:
    return ("-o", f"ControlPath={MASTER}-{name}", *extra)


def open_shared(name: str) -> None:
    subprocess.run(box.ssh_argv("deploy", None, identity=name,
                                options=shared(name, "-o", "ControlMaster=yes", "-o", "ControlPersist=900", "-fN")),
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def older_release(r, project_key: str, owner_gone: str | None) -> None:
    """On 0.14.0: the owner works, the project key and a revoked owner key get nothing."""
    r.deploy("version", say=inside.BASE)
    r.deploy("status", say="alpha")
    r.deploy("status", identity=project_key, expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    if owner_gone:
        r.deploy("status", identity=owner_gone, expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    r.root("cat ~deploy/.ssh/authorized_keys", say=box.public("owner").split()[1],
           not_say=(box.public(project_key).split()[1], *([box.public(owner_gone).split()[1]] if owner_gone else ())))


def up_again(r, keys: int = 1) -> None:
    r.deploy("version", say=inside.BASE)
    inside.wrap_tools()
    r.root(f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}", timeout=3000,
           say=f"Access: {keys} owner key")
    r.deploy("version", say=inside.NEW)
    r.root(f"grep -vc '^#' {steps.OWNER_KEYS}", say=str(keys))
    r.deploy("health", expect=(0, 1))


@row("B.1", "rollback out of probation: later revocations hold, project keys are out, the owner is in", base="s141p",
     source="G5, p1 rows 1, 2, p2 row 2")
def probation(r):
    steps.issue(r, "alpha", "rolled")
    asked = steps.request(r, "rolled", "project bravo")
    r.run("supervisor", f"sudo -n boxmunge-server access requests | grep {asked}", say=asked)
    line = next(x for x in r.deploy("access whoami").splitlines() if box.fingerprint("owner2") in x)
    r.deploy(f"access revoke {steps.found(r'cr_[0-9a-z]{26}', line, r)} --reason vm", say="are refused from now on")
    r.deploy("status", identity="owner2", expect=(1, 2, 126, 255), quiet=True)
    for project in ("bravo", "'*'"):
        r.root(inside.plugin_access(f"remove {inside.PLUGIN} --project {project}"), say="Plugin access updated.")
    steps.record_decisions(r, "before-rollback")
    open_shared("rolled")
    r.deploy("check alpha", identity="rolled", options=shared("rolled"))
    r.root(FAIL_PROBATION, expect=None, timeout=1800)
    older_release(r, "rolled", "owner2")
    r.deploy("status", identity="rolled", options=shared("rolled"), expect=(1, 2, 126, 255), quiet=True,
             not_say="alpha")
    steps.record_decisions(r, "after-rollback")
    r.root(f"cmp {steps.DECIDED}.before-rollback {steps.DECIDED}.after-rollback && echo same decisions", say="same")
    steps.keep("rolled_request", asked)


@row("B.2", "0.14.0 after the rollback: sshd's leftover settings warn and do not fail; sign-in keeps working",
     base="after B.1", source="extra rows, p2 rows 2, 10")
def leftovers(r):
    r.deploy("version", say=inside.BASE)
    out = r.deploy("health", expect=(0, 1), say="WARN")
    r.check("sshd" in out, "health has a line about sshd")
    r.run("supervisor", "sudo -n -iu deploy status </dev/null", expect=None)
    r.deploy("backup alpha")
    r.deploy("jobs")


@row("B.3", "upgraded again: owner keys enrolled once, what was revoked stays out, an old request is unusable",
     base="after B.2", source="G5, p2 row 5, p5 row 10")
def again(r):
    up_again(r)
    r.deploy("status", identity="owner2", expect=(1, 2, 126, 255), quiet=True)
    r.deploy("status", identity="rolled", expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    steps.record_decisions(r, "again")
    r.root(f"cmp {steps.DECIDED}.before-rollback {steps.DECIDED}.again && echo same decisions", say="same")
    r.run("supervisor", f"sudo -n boxmunge-server access approve {steps.kept('rolled_request')} </dev/null",
          expect=(1, 2), not_say="The change is made")
    steps.issue(r, "alpha", "rolled2")
    r.deploy("check alpha", identity="rolled2")


@row("B.4", "the same rollback with its hook killed: the project key is refused all the same", base="s141p",
     source="p2 row 2")
def hook_killed(r):
    steps.issue(r, "alpha", "rolled")
    open_shared("rolled")
    box.root("""s=$(readlink -f /opt/boxmunge/env-active)/bin/boxmunge-server; cp -p "$s" "$s.hook"
cat > "$s" <<END
#!/bin/sh
[ "\\$1" = staging-teardown-all ] && kill -9 \\$\\$
exec $s.hook "\\$@"
END
chmod +x "$s" """)
    r.root(FAIL_PROBATION, expect=None, timeout=1800)
    r.deploy("version", say=inside.BASE)
    r.deploy("status", identity="rolled", expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    r.deploy("status", identity="rolled", options=shared("rolled"), expect=(1, 2, 126, 255), quiet=True,
             not_say="alpha")
    r.deploy("health", expect=None)
    told = steps.alerts()
    r.note(str(told[-3:]))
    r.check("authorized_keys" in str(told) or "staging-teardown" in str(told), "a notice names what was left undone")


# What a health run with an error of its own prints: the upgrade judges only a whole report.
SICK = json.dumps({"exit_code": 2, "checks": [{"name": "vm-test", "status": "error", "detail": "made to fail"}]})


def wrap_when_installed(condition: str, says: str) -> None:
    """Make the named call fail in the standby slot. The installer writes the server there
    twice, so this goes on until the row stops it."""
    wrapper = (f"#!/bin/sh\n# made to fail by the VM test\n{condition} && {{ echo '{says}'; exit 2; }}\n"
               'exec "$0.real" "$@"\n')
    box.push(wrapper.encode(), "/opt/boxmunge/vm-test/wrapper", mode="0755")
    script = """#!/bin/sh
live=$(readlink -f /opt/boxmunge/env-active)
case $live in *env-a) s=/opt/boxmunge/env-b ;; *) s=/opt/boxmunge/env-a ;; esac
while sleep 0.2; do
ls -d $s/lib/python*/site-packages/boxmunge_server-0.14.1*.dist-info >/dev/null 2>&1 || continue
[ -f $s/bin/boxmunge-server ] || continue
grep -q 'made to fail' $s/bin/boxmunge-server && continue
mv $s/bin/boxmunge-server $s/bin/boxmunge-server.real
cp -p /opt/boxmunge/vm-test/wrapper $s/bin/boxmunge-server.new
mv $s/bin/boxmunge-server.new $s/bin/boxmunge-server
echo wrapped
done
"""
    box.push(script.encode(), "/opt/boxmunge/vm-test/wrap.sh", mode="0755")
    box.root("systemctl reset-failed vm-wrap 2>/dev/null; systemd-run --unit=vm-wrap --collect /opt/boxmunge/vm-test/wrap.sh")


def failed_upgrade(r, condition: str, where: str, says: str = "made to fail") -> None:
    box.root(f"echo '{box.public('owner2')}' >> ~deploy/.ssh/authorized_keys")
    steps.record_decisions(r, "before-fail")
    wrap_when_installed(condition, says)
    r.root(inside.upgrade(inside.NEW), expect=None, timeout=3000,
           say=f"Rollback complete: reverted to {inside.BASE}")
    r.root("systemctl stop vm-wrap; journalctl -u vm-wrap --no-pager -o cat | grep -m1 wrapped; cat /opt/boxmunge/upgrade-state/blocklist.json",
           say=("wrapped", inside.NEW))
    r.note(f"meant to fail at: {where}")
    r.deploy("version", say=inside.BASE)
    for name in ("owner", "owner2"):
        r.deploy("status", identity=name, say="alpha")
    steps.record_decisions(r, "after-fail")
    r.root(f"cmp {steps.DECIDED}.before-fail {steps.DECIDED}.after-fail && echo same decisions", say="same")
    r.deploy("health", expect=(0, 1))


@row("B.5", "the upgrade fails at its last step: back on 0.14.0 with every grant and owner key", base="s140",
     source="extra rows, p2 row 3")
def fail_apply(r):
    failed_upgrade(r, '[ "$1" = upgrade ] && [ "$2" = --apply ]', "apply")


@row("B.6", "the upgrade fails its first health check: back on 0.14.0 with every grant and owner key", base="s140",
     source="extra rows, p2 row 3")
def fail_health(r):
    failed_upgrade(r, '[ "$1" = health ] && [ "$2" != "" ] && [ "$(readlink -f /opt/boxmunge/env-active)" = '
                      '"$(dirname $(dirname $(readlink -f "$0")))" ]', "health_immediate", SICK)
    steps.settled(r)
    inside.wrap_tools()
    r.root(f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}", timeout=3000,
           say="Access: 2 owner keys")
    r.deploy("version", identity="owner2", say=inside.NEW)


FORCE = f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL} {inside.SHIM} force-target {inside.BASE}"


@row("B.7", "owner's force-target to 0.14.0: keys written, the last line names loginctl, and it closes what is open",
     base="s141q", source="G5, p2 row 4")
def force(r):
    steps.issue(r, "alpha", "forced")
    open_shared("forced")
    steps.record_decisions(r, "before-force")
    out = r.root(FORCE, timeout=3000, say=("project key", "sudo loginctl terminate-user deploy"))
    r.check("loginctl" in "\n".join(out.strip().splitlines()[-4:]), "the command is among the last lines")
    inside.wrap_tools()
    older_release(r, "forced", None)
    r.run("supervisor", "sudo loginctl terminate-user deploy", quiet=True)
    time.sleep(2)
    r.deploy("status", identity="forced", options=(*shared("forced"), "-o", "ControlMaster=no"),
             expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    steps.record_decisions(r, "after-force")
    r.root(f"cmp {steps.DECIDED}.before-force {steps.DECIDED}.after-force && echo same decisions", say="same")
    r.deploy("health", expect=(0, 1))
    r.deploy("job list", expect=(0, 1, 2))


@row("B.8", "and up again after the force-target", base="after B.7", source="G5, p2 row 5")
def force_again(r):
    r.root(inside.END_PROBATION)
    up_again(r, keys=2)
    r.deploy("status", identity="forced", expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    r.root(inside.END_PROBATION)


@row("B.9", "power cut in the middle of a force-target: the owner still signs in and the second try finishes",
     base="s141q", source="p1 row 3")
def force_cut(r):
    steps.issue(r, "alpha", "forced")
    r.root(f"BOXMUNGE_TEST_CRASH_AT=access-downgrade-put-aside {FORCE}; echo exit $?; "
           "ls -la /opt/boxmunge/config /var/lib/boxmunge/access; tail -30 /opt/boxmunge/logs/*upgrade*", expect=None,
           timeout=3000)
    box.power_off(cut=True)
    box.start()
    r.deploy("version")
    r.deploy("status", say="alpha")
    r.root(FORCE, timeout=3000)
    older_release(r, "forced", None)


@row("B.10", "a credential of someone else with a field this release does not know: inert, kept, the owner works",
     base="s141q", source="G9")
def newer_row(r):
    stranger = "cr_" + "0" * 25 + "z"
    script = (
        "import re, yaml, pathlib; f = pathlib.Path('/opt/boxmunge/config/access.yml'); d = yaml.safe_load(f.read_text()); "
        "c = d['credentials']; rows = c if isinstance(c, list) else list(c.values()); "
        "import copy; row = copy.deepcopy(next(x for x in rows if x['principal'] != d['owner'])); "
        f"row['from_later'] = 'x'; row['label'] = 'fromlater'; "
        f"row['fingerprint'] = '{box.fingerprint('later')}'; row['public_key'] = '{' '.join(box.public('later').split()[:2])}'; "
        f"(c.append(row) if isinstance(c, list) else c.__setitem__('{stranger}', row)); "
        "f.write_text(yaml.safe_dump(d, sort_keys=False)); print(yaml.safe_dump(row))")
    r.root(f"{steps.PYTHON} -c {box.shlex.quote(script)}", say="from_later")
    r.deploy("status", say="alpha")
    steps.issue(r, "alpha", "afterlater")
    r.root(f"cat {steps.ACCESS}", say=("from_later", "fromlater"))
    r.deploy("health", expect=(0, 1))


@row("B.11", "rolled back all the way to 0.13.2: the owner signs in; the lasting sshd line and what clears it",
     base="s141q", source="extra rows, G1")
def oldest(r):
    steps.issue(r, "alpha", "forced")
    r.root(FORCE.replace(inside.BASE, inside.OLD), timeout=3000, expect=None)
    inside.wrap_tools()
    r.deploy("version", say=inside.OLD)
    r.deploy("status", identity="forced", expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
    out = r.deploy("health", expect=(0, 1, 2))
    r.note("sshd lines: " + "; ".join(x.strip() for x in out.splitlines() if "sshd" in x))


@row("B.12", "init-host and then install.sh of 0.14.0 after a rollback: the owner's key works after each", base="after B.9",
     source="p2 row 7")
def reinstall(r):
    r.root("boxmunge-server init-host --help >/dev/null 2>&1; boxmunge-server init-host", expect=None, timeout=1800)
    r.deploy("version", say=inside.BASE)
    r.root(f"rm -rf /opt/boxmunge/vm-test/again; mkdir /opt/boxmunge/vm-test/again; cd /opt/boxmunge/vm-test/again; "
           f"tar xzf /opt/boxmunge/vm-test/release/{inside.BASE}/boxmunge-{inside.BASE}.tar.gz; "
           "bash boxmunge/install.sh </dev/null", expect=None, timeout=3000)
    r.deploy("version", say=inside.BASE)
    r.deploy("status", identity="forced", expect=(1, 2, 126, 255), quiet=True, not_say="alpha")
