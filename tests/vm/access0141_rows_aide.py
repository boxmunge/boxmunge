# SPDX-License-Identifier: Apache-2.0
"""A rows: AIDE's database after an install and an upgrade, a name another project
holds, and `ui enroll --wait`.

A.1 starts from fresh141a and A.2-A.6 from plain140: boxes without this test's own
systemd units, which would be changes the rebuild refuses for."""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from collections import Counter

import yaml

import access0141_box as box
import access0141_guest as inside
import access0141_steps as steps
from access0141_rows_rollback import SICK, wrap_when_installed
from access0141_rows_scope import GRANTS

row = box.row
MARKER = "/opt/boxmunge/upgrade-root/aide-rules-written"
RECORD = "/opt/boxmunge/upgrade-root/aide-rebaseline.json"
JOB = "boxmunge-aide-rebaseline.service"
ACCEPT, OWN = "sudo aideinit -y -f", "/etc/vm-owner-file"
OURS = ("/etc/boxmunge", "/var/lib/boxmunge")
DAILY = "apt-daily.service apt-daily-upgrade.service dpkg-db-backup.service logrotate.service man-db.service"
HOLD_BACK = "/run/vm-hold-back"
APT_ENDED = "while systemctl is-active -q apt-daily apt-daily-upgrade; do sleep 3; done"
JOB_ENDED = f"while [ \"$(systemctl show -P LoadState {JOB})\" = loaded ]; do sleep 3; done"
# One line whenever something changes: the job, aide itself, the marker, and who holds the upgrade
# lock (the kernel's own line). Ends a little after the job has run. It writes nothing on the box.
WATCH = f"""lock={steps.UPGRADE_LOCK}; was=; seen=; left=20
for n in $(seq 5000); do
  held=$(grep ":$(stat -c %i $lock) " /proc/locks | tr '\\n' ';')
  pid=$(echo "$held" | awk '{{print $5}}'); by=$(cat /proc/${{pid:-none}}/comm 2>/dev/null || echo -)
  job=$(systemctl show -P ActiveState {JOB}); aide=$(pgrep -xc aide)
  now="job=$job aide=$aide marker=$(cat {MARKER} 2>/dev/null || echo none) slot=$(readlink /opt/boxmunge/env-active) by=$by lock=[$held]"
  [ "$now" = "$was" ] || echo "$(date -u +%T.%3N) $now"
  was=$now; [ "$job" != active ] || seen=1
  if [ -n "$seen" ] && [ "$job" != active ]; then left=$((left - 1)); [ $left -gt 0 ] || break; fi
  sleep 0.5
done"""


def listed(r, name: str) -> list[str]:
    """`aide --check` as root; the whole report is kept in the results folder."""
    report = r.root("aide --config=/etc/aide/aide.conf --check 2>&1; true", say="AIDE found", timeout=2400)
    done = box.ssh("supervisor", "true")
    r.check(done.returncode == 0, "the box still answers")
    paths = re.findall(r"^[a-zA-Z][^/]*: (/.*)$", report.split("Detailed information")[0], re.M)
    counted = sum(int(n) for n in re.findall(r"^\s*(?:Added|Removed|Changed) entries:\s+(\d+)\s*$", report, re.M))
    (box.EVIDENCE / f"aide-check-{name}.txt").write_text(report)
    r.check(len(paths) == counted, f"every one of the {counted} entries was read")
    r.note(f"whole report: aide-check-{name}.txt")
    return paths


def ours(paths: list[str]) -> list[str]:
    return [p for p in paths if p.startswith(OURS)]


def serve_offers() -> None:
    """The version service without a unit: a process of this boot only."""
    inside.wrap_tools()
    inside.offer(None)
    inside.version_service_file()
    box.root("setsid nohup python3 -I /opt/boxmunge/vm-test/staging/version_service.py >/dev/null 2>&1 </dev/null & "
             f"sleep 2; curl -fsS {inside.VERSION_URL}/ >/dev/null")


def watched_upgrade(r, command: str, **options) -> str:
    """Run the upgrade beside WATCH; returns what WATCH saw."""
    seen: list[str] = []
    watcher = threading.Thread(target=lambda: seen.append(
        box.ssh("supervisor", box.root_command(WATCH), timeout=3600).stdout))
    watcher.start()
    time.sleep(3)  # two sessions opened in the same instant have been closed by sshd
    r.root(command, timeout=3000, **options)
    watcher.join(3600)
    if not seen:
        r.fail("the watcher returned nothing")
    r.step("root (beside the upgrade)", "watch of the job, aide, the marker and /proc/locks", 0, seen[0], 0)
    return seen[0]


def beyond(r, name: str) -> list[str]:
    """Which entries of a report `listed` kept would make the rebuild refuse, by the product's own
    reader and filter."""
    report = (box.EVIDENCE / f"aide-check-{name}.txt").read_text()
    box.push(report.encode(), "/run/vm-report.txt")
    box.push(b"from pathlib import Path\nfrom boxmunge.aide_rebaseline import outside, reported_paths\n"
             b"paths, total = reported_paths(Path('/run/vm-report.txt').read_text())\n"
             b"print(*outside(paths, Path('/opt/boxmunge')), f'{len(paths)} of {total}', 'end', sep='\\n')\n",
             "/run/vm-outside.py")
    said = box.root(f"{steps.PYTHON} -I /run/vm-outside.py").splitlines()
    r.check(said[-1:] == ["end"], "the filter ran to its end")
    left, read = said[:-2], said[-2]
    (box.EVIDENCE / f"aide-outside-{name}.txt").write_text("\n".join(left) + "\n")
    places = Counter("/".join(p.split("/")[:4]) for p in left)
    r.note(f"{read} entries differ in more than times; the filter does not vouch for {len(left)} of them (aide-outside-{name}.txt):\n"
           + "\n".join(f"{n:5} {place}" for place, n in places.most_common()))
    return left


def rebuilt(r) -> None:
    """The job has ended with a rebuilt database; when it refused, what it refused for is kept."""
    said = r.root(f"{JOB_ENDED}; journalctl -u {JOB} --no-pager -o short-iso; cat {MARKER} {RECORD}", timeout=2400)
    if '"status": "rebuilt"' not in said:
        listed(r, f"{r.ident}-refused")
        beyond(r, f"{r.ident}-refused")
        r.fail("the database was not rebuilt: " + " ".join(box.root(f"cat {RECORD}").split())[:500])
    r.root(f"cat {MARKER}", say="3")


def accepted(r, wanted: list[str]) -> list[str]:
    """The rebuild refused for exactly `wanted`; the command health gives accepts them and health goes
    quiet. Returns what the next check lists."""
    r.root(f"{JOB_ENDED}; cat {MARKER} {RECORD}", timeout=2400, say='"status": "refused"')
    listed(r, f"{r.ident}-refused")
    left = beyond(r, f"{r.ident}-refused")
    r.check(sorted(left) == sorted(wanted), f"the filter does not vouch for {wanted} and nothing else, not {left[:20]}")
    aide_row = "boxmunge-server health | grep ' aide '"
    r.root(aide_row, say=("OK", "database not rebuilt", *wanted, f"with: {ACCEPT}"))
    r.run("supervisor", ACCEPT, timeout=2400)
    r.root("systemctl start boxmunge-health.service; systemctl status boxmunge-health.service --no-pager | head -5; true",
           timeout=900, say="boxmunge-health")
    r.root(aide_row, say=("OK", "AIDE installed with database"), not_say=("not rebuilt", ACCEPT))
    r.deploy("health", expect=None, say="AIDE installed with database", not_say="not rebuilt")
    paths = listed(r, f"{r.ident}-accepted")
    r.check(not set(wanted) & set(paths), "aide --check no longer lists them")
    return paths


def rebuilt_after_release(r, seen: str) -> None:
    lines = seen.splitlines()
    waiting = [i for i, line in enumerate(lines) if "job=active aide=0" in line and "lock=[]" not in line]
    started = [i for i, line in enumerate(lines) if "job=active" in line and "aide=0" not in line]
    r.check(bool(waiting), "the job was there while the upgrade held the lock, without aide")
    r.check(bool(started), "aide ran")
    r.check(max(i for i in waiting if i < started[0]) < started[0] and "lock=[]" in lines[started[0]],
            "aide started only once /proc/locks no longer showed the lock")


@row("A.1", "a fresh install: what AIDE's first check lists", base="fresh141a", source="after the VM findings")
def fresh_list(r):
    paths = listed(r, "fresh-install")
    r.root(f"cat {MARKER}; ls -la {RECORD} 2>&1; ls -la --time-style=full-iso /var/lib/aide", say="3")
    r.note(f"listed: {len(paths)} paths, {len(ours(paths))} of them below {' and '.join(OURS)}")
    box.push("\n".join(paths).encode(), "/run/vm-paths.txt")
    box.push(b"from pathlib import Path\nfrom boxmunge.aide_rebaseline import installer_writes\n"
             b"import collections, subprocess\n"
             b"paths = Path('/run/vm-paths.txt').read_text().splitlines()\nkinds = collections.defaultdict(list)\n"
             b"owned = set()\n"
             b"for f in Path('/var/lib/dpkg/info').glob('*.list'): owned.update(f.read_text().splitlines())\n"
             b"for p in paths:\n"
             b"    kinds['the installer names it' if installer_writes(p) else 'below /opt/boxmunge' if "
             b"p.startswith('/opt/boxmunge') else 'boxmunge in its name' if 'boxmunge' in p else "
             b"'a package owns it' if p in owned else 'other'].append(p)\n"
             b"for kind, found in kinds.items(): print(f'## {kind}: {len(found)}', *found, sep='\\n')\nprint('end')\n",
             "/run/vm-kinds.py")
    kinds = box.root(f"{steps.PYTHON} -I /run/vm-kinds.py")
    r.check(kinds.rstrip().endswith("end"), "every path was sorted")
    (box.EVIDENCE / "aide-check-fresh-install-paths.txt").write_text(kinds)
    r.note("the paths by origin: aide-check-fresh-install-paths.txt\n" + "\n".join(re.findall("^## .*", kinds, re.M)))


@row("A.2", "0.14.0 to 0.14.1: AIDE's database is rebuilt once, after the upgrade has let go of its lock", base="plain140",
     source="after the VM findings")
def upgraded(r):
    serve_offers()
    r.root(f"cat {MARKER}", say="2")
    seen = watched_upgrade(r, inside.upgrade(inside.NEW), say="Upgrade to 0.14.1 complete")
    rebuilt_after_release(r, seen)
    rebuilt(r)
    r.root("find /etc /usr/local /var/lib/boxmunge -xdev -newer /var/lib/aide/aide.db | head; echo end", say="end")


@row("A.9", "the same upgrade with an AIDE database made since the last start: rebuilt once", base="plain140",
     source="after the VM findings; compare A.2")
def upgraded_same_boot(r):
    serve_offers()
    r.root("aideinit -y -f; ls -la /var/lib/aide", say="aide.db", timeout=2400)
    rebuilt_after_release(r, watched_upgrade(r, inside.upgrade(inside.NEW), say="Upgrade to 0.14.1 complete"))
    rebuilt(r)


@row("A.11", "a change of the owner's own: no rebuild, and the command health gives accepts it", base="plain140",
     source="after fix/0.14.1-aide-rebuild")
def refused_on_purpose(r):
    serve_offers()
    r.root(f"echo 'made by the owner' > {OWN}; ls -la {OWN}", say=OWN)
    r.root(inside.upgrade(inside.NEW), timeout=3000, say="Upgrade to 0.14.1 complete")
    accepted(r, [OWN])


@row("A.13", "how `aide --check` writes a file that became a directory, and one that became a link", base="after A.11",
     source="after fix/0.14.1-aide-rebuild")
def other_type(r):
    now_dir, now_link = "/etc/issue.net", "/etc/issue"
    r.root(f"stat -c '%n %F' {now_dir} {now_link}; mkdir -p {inside.SCRATCH}/types; "
           f"mv {now_dir} {now_link} {inside.SCRATCH}/types/; mkdir {now_dir}; ln -s /etc/hostname {now_link}; "
           f"stat -c '%n %F' {now_dir} {now_link}", say=("regular file", "directory", "symbolic link"))
    try:
        listed(r, "other-type")
        left = beyond(r, "other-type")
    finally:
        box.root(f"rmdir {now_dir}; rm {now_link}; mv {inside.SCRATCH}/types/* /etc/")
    report = (box.EVIDENCE / "aide-check-other-type.txt").read_text()
    lines = re.findall(rf"^\S.* : (?:{now_dir}|{now_link})$", report, re.M)
    r.note("the summary lines:\n" + "\n".join(lines))
    r.check(len(lines) == 2 and {now_dir, now_link} <= set(left), "both are listed, and the rebuild would refuse for them")


@row("A.12", "cloud-init's cache touched after it finished the boot: no rebuild, and it is named", base="plain140",
     source="after fix/0.14.1-aide-rebuild")
def cache_touched(r):
    serve_offers()
    look = "cd /var/lib/cloud/instances; stat -c '%n mtime %y ctime %z' */obj.pkl */boot-finished; sha256sum */obj.pkl"
    r.root(f"{look}; touch */obj.pkl; {look}", say=("obj.pkl", "boot-finished"))
    r.root(inside.upgrade(inside.NEW), timeout=3000, say="Upgrade to 0.14.1 complete")
    r.root(f"{JOB_ENDED}; cat {MARKER} {RECORD}", timeout=2400)
    listed(r, f"{r.ident}-touched")
    left = beyond(r, f"{r.ident}-touched")
    r.root(f"cat {RECORD}", say=('"status": "refused"', "obj.pkl"))
    r.check(len(left) == 1 and left[0].endswith("/obj.pkl"), f"only the cache is refused, not {left[:20]}")


@row("A.10", "0.13.2 to 0.14.1: the new 443/udp firewall rule is the one thing refused; accepted, the next check is quiet",
     base="plain132", source="after fresh-aide")
def upgraded_132(r):
    serve_offers()
    box.root(f"systemctl stop apt-daily.timer apt-daily-upgrade.timer; {APT_ENDED}")  # A.14 is about them
    r.root("aideinit -y -f; ls -la /var/lib/aide", say="aide.db", timeout=2400)
    rebuilt_after_release(r, watched_upgrade(r, inside.upgrade(inside.NEW), say="Upgrade to 0.14.1 complete"))
    paths = accepted(r, ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"])
    r.check(not ours(paths), "nothing below /etc/boxmunge or /var/lib/boxmunge is listed")


# dpkg's records and scripts, depmod's output, the boot files, and a link whose target dpkg does not record.
INSTALLED = re.compile(r"/var/lib/dpkg/info/linux-image-|/usr/lib/modules/[^/]+/modules\.|/boot/(initrd\.img-|grub/grub\.cfg$)"
                       r"|/usr/share/doc/linux-image-")


def _after_daily_jobs(r, *, install: bool) -> tuple[list[str], bool]:
    """A database, then Debian's daily jobs as on the next day, then the upgrade. The report is made before
    the upgrade and read by the new release's filter after it. Returns what that filter left and whether
    packages were installed."""
    name = f"{r.ident}-jobs"
    serve_offers()
    r.root(f"systemctl stop apt-daily.timer apt-daily-upgrade.timer; {APT_ENDED}; "
           "apt list --upgradable 2>/dev/null; echo listed", say="listed", timeout=2400)
    if not install:
        # Only the installing job gets this, through its environment: updates are downloaded and stay so.
        r.root(f"echo 'Unattended-Upgrade::Package-Blacklist {{ \".*\"; }};' > {HOLD_BACK}; "
               f"APT_CONFIG={HOLD_BACK} apt-config dump | grep Blacklist", say='".*"')
    r.root("find /var/lib/apt/periodic -type f -exec touch -d '2 days ago' {} +; "
           "ls -la --time-style=full-iso /var/lib/apt/periodic", say="total")
    r.root("aideinit -y -f; ls -la /var/lib/aide", say="aide.db", timeout=2400)
    r.root("dpkg-query -W | sort > /run/vm-packages; wc -l /run/vm-packages")
    said = r.root(f"for u in {DAILY}; do systemctl cat $u >/dev/null 2>&1 || {{ echo \"unit $u missing\"; continue; }}; "
                  f"[ $u != apt-daily-upgrade.service ] || [ ! -e {HOLD_BACK} ] || systemctl set-environment APT_CONFIG={HOLD_BACK}; "
                  "b=$(date +%s.%N); systemctl start $u; code=$?; sleep 1; systemctl unset-environment APT_CONFIG; "
                  "echo \"unit $u $b $(date +%s.%N) exit $code\"; done; "
                  "dpkg-query -W | sort | diff /run/vm-packages - ; echo compared; ls -la /var/cache/apt/archives",
                  timeout=3000, say=("unit apt-daily-upgrade.service", "compared"))
    windows = re.findall(r"^unit (\S+) (\d+\.\d+) (\d+\.\d+) exit \d+$", said, re.M)
    changed = bool(re.search(r"^[<>] ", said, re.M))
    paths = listed(r, name)
    box.push(json.dumps(paths).encode(), "/run/vm-paths.json")
    box.push(b"import json, os\n"
             b"for p in json.load(open('/run/vm-paths.json')):\n"
             b"    try: s = os.lstat(p); print(s.st_mtime, s.st_ctime, p)\n"
             b"    except FileNotFoundError: print('- -', p)\n", "/run/vm-times.py")
    times = {p: (m, c) for m, c, p in (line.split(" ", 2) for line in box.root("python3 -I /run/vm-times.py").splitlines())}
    for file, command in (("timers", "systemctl list-timers --all --no-pager"),
                          ("journal", "journalctl -b --no-pager -o short-iso-precise " + " ".join(f"-u {u}" for u in DAILY.split())
                           + "; tail -n 80 /var/log/unattended-upgrades/*.log")):
        (box.EVIDENCE / f"aide-{name}-{file}.txt").write_text(box.root(command))
    r.root(inside.upgrade(inside.NEW), timeout=3000, say="Upgrade to 0.14.1 complete")
    left = beyond(r, name)

    def by(path: str) -> str:
        modified, last = times[path]
        if last == "-":
            return "gone"
        return next((unit for unit, start, end in windows if float(start) <= float(last) <= float(end)), "none of the jobs")
    (box.EVIDENCE / f"aide-outside-{name}-by.txt").write_text(
        "# path | the unit running at its last change (ctime) | mtime | ctime\n"
        + "".join(f"{p} | {by(p)} | {times[p][0]} | {times[p][1]}\n" for p in left))
    r.note(f"who wrote them: aide-outside-{name}-by.txt\n" + "\n".join(f"{n:5} {u}" for u, n in Counter(map(by, left)).items()))
    return left, changed


@row("A.14", "Debian's daily jobs after the database was made, no package installed: the upgrade rebuilds it", base="plain140",
     source="seen in A.10: ten paths of apt's own were refused")
def daily_jobs(r):
    left, changed = _after_daily_jobs(r, install=False)
    r.check(not changed, "no package changed")
    rebuilt(r)
    r.check(not left, f"nothing the jobs wrote is left to refuse for, not {left[:20]}")


@row("A.15", "the same with a kernel installed by unattended-upgrades: refused, for what the install itself made and nothing else",
     base="plain140", source="asked for with A.14; ruled: the rebuild must not vouch for dpkg's scripts and the boot files")
def daily_installs(r):
    _, changed = _after_daily_jobs(r, install=True)
    r.check(changed, "unattended-upgrades installed something")
    r.root(f"{JOB_ENDED}; cat {MARKER} {RECORD}", timeout=2400, say='"status": "refused"')
    listed(r, f"{r.ident}-end")
    left = beyond(r, f"{r.ident}-end")
    others = [p for p in left if not INSTALLED.match(p)]
    r.check(left and not others, f"only what the install made is refused, not {others[:20]}")


@row("A.3", "Debian's rule groups exist and the configuration passes its own check", base="after A.9",
     source="after the VM findings")
def groups(r):
    r.root(r"grep -nE '^(VarDir|VarFile|Full)\b' /etc/aide/aide.conf", say=("VarDir", "VarFile", "Full"))
    r.root("aide --config=/etc/aide/aide.conf --config-check && echo passes; cat /etc/aide/aide.conf.d/90_boxmunge",
           say=("passes", "VarFile+ANF"))


@row("A.4", "the next check is quiet about access; requests and revocations stay out of it, other changes do not",
     base="after A.3", source="after the VM findings")
def quiet(r):
    r.check(not ours(listed(r, "after-upgrade")), "nothing below /etc/boxmunge or /var/lib/boxmunge is listed")
    r.root(inside.END_PROBATION)
    steps.issue(r, "alpha", "aidekey")
    ident = steps.request_key(r, "aidekey", "alpha", "aidesecond")
    r.note(f"asked: {ident}")
    r.deploy(f"access revoke {steps.kept('aidekey')}", say="are refused from now on")
    r.root(f"ls -la /var/lib/boxmunge/access; wc -l {steps.LEDGER} {steps.REQUESTS}", say="requests.jsonl")
    paths = listed(r, "after-revocation")
    r.check(steps.LEDGER not in paths and steps.REQUESTS not in paths, "neither .jsonl file is listed")
    r.check(steps.ACCESS in paths, "access.yml is listed")
    # Their first appearance is not listed, so only a database that has the files shows a changed mode.
    r.root(f"{ACCEPT}; ls -la /var/lib/aide", say="aide.db", timeout=2400)
    mode = box.root(f"stat -c %a {steps.REQUESTS}").strip()
    box.root(f"chmod 666 {steps.REQUESTS}; touch /var/lib/boxmunge/access/vm-unknown")
    try:
        paths = listed(r, "after-tampering")
    finally:
        box.root(f"chmod {mode} {steps.REQUESTS}; rm /var/lib/boxmunge/access/vm-unknown")
    r.check(steps.REQUESTS in paths, "the file whose mode changed is listed")
    r.check("/var/lib/boxmunge/access/vm-unknown" in paths, "the unknown file is listed")


@row("A.5", "the installer run again starts no rebuild; a return to 0.14.0 and a new upgrade starts one more",
     base="after A.4", source="after the VM findings; commit 4eab43bf")
def again(r):
    box.root(inside.END_PROBATION)  # A.4 may have stopped before it closed probation
    before = box.root(f"cat {RECORD}").strip()
    inside.upload_release(inside.BASE)
    r.root("rm -rf /opt/boxmunge/vm-test/again; mkdir /opt/boxmunge/vm-test/again; cd /opt/boxmunge/vm-test/again; "
           f"tar xzf /opt/boxmunge/vm-test/release/{inside.NEW}/boxmunge-{inside.NEW}.tar.gz; bash boxmunge/install.sh </dev/null; "
           "echo installer ended $?", timeout=3000, say="installer ended 0", not_say="rebuilding its database")
    r.root(f"systemctl show -P LoadState {JOB}; cat {MARKER} {RECORD}", say=("not-found", before))
    steps.settled_lock(r)
    inside.wrap_tools()
    r.root(f"BOXMUNGE_VERSION_CHECK_URL={inside.VERSION_URL} {inside.SHIM} force-target {inside.BASE}", timeout=3000)
    # 0.14.0's installer starts a rebuild of its own; an upgrade beside it would start no other.
    r.root(f"{JOB_ENDED}; ls -la {MARKER}; cat {MARKER}; {inside.END_PROBATION}", timeout=2400)
    inside.wrap_tools()
    steps.settled_lock(r)
    seen = watched_upgrade(r, f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}",
                           say="Upgrade to 0.14.1 complete")
    rebuilt_after_release(r, seen)
    r.root(f"{JOB_ENDED}; cat {MARKER} {RECORD}", timeout=2400, say='"status": ')


@row("A.6", "an upgrade that rolls back while the rebuild waits: no rebuild and no marker", base="plain140",
     source="after the VM findings")
def rolled_back(r):
    serve_offers()
    wrap_when_installed('[ "$1" = health ] && [ "$(readlink -f /opt/boxmunge/env-active)" = '
                        '"$(dirname $(dirname $(readlink -f "$0")))" ]', SICK)
    seen = watched_upgrade(r, inside.upgrade(inside.NEW), expect=None,
                           say=f"Rollback complete: reverted to {inside.BASE}")
    box.root("systemctl stop vm-wrap")
    r.check("job=active" in seen and "aide=1" not in seen, "the job waited and aide never ran")
    r.root(f"{JOB_ENDED}; journalctl -u {JOB} --no-pager -o short-iso; echo; echo marker: $(cat {MARKER} 2>&1); "
           f"ls -la {RECORD} 2>&1; true", say="AIDE rebaseline skipped: the release that started it is not the live one",
           not_say="marker: 3")
    inside.wrap_tools()
    steps.settled_lock(r)
    seen = watched_upgrade(r, f"{inside.SHIM} clear-blocklist {inside.NEW}; {inside.upgrade(inside.NEW)}",
                           say="Upgrade to 0.14.1 complete")
    rebuilt_after_release(r, seen)
    r.root(f"{JOB_ENDED}; cat {MARKER} {RECORD}", timeout=2400, say='"status": ')


def _clashing(number: int) -> str:
    """alpha with a second routed service, slow-web: the name a project `slow` reaches its web by."""
    files = inside.project_files("alpha", f"v{number}", manifest=GRANTS)
    manifest, compose = yaml.safe_load(files["manifest.yml"]), yaml.safe_load(files["compose.yml"])
    manifest["services"]["slow-web"] = {**manifest["services"]["web"], "routes": [{"path": "/two"}]}
    compose["services"]["slow-web"] = {k: v for k, v in compose["services"]["web"].items() if k != "volumes"}
    files.update({"manifest.yml": yaml.safe_dump(manifest, sort_keys=False), "compose.yml": yaml.safe_dump(compose)})
    name = f"/opt/boxmunge/inbox/alpha-{inside.ref(number)}.tar.gz"
    box.push(inside.bundle(files, "alpha"), name, mode="0640")
    box.root(f"chown deploy:deploy {name}")
    return inside.ref(number)


@row("A.7", "a name another project holds: the key reads no project's name, the owner's alert has it", base="s141",
     source="after the VM findings; S.8")
def clash(r):
    steps.issue(r, "alpha", "clasher")
    general, others = "another project on this box", ("project bravo", "project slow")
    plain = inside.put_bundle("alpha", 201, manifest=GRANTS)
    r.deploy(f"stage alpha --ref {plain}", identity="clasher", say=general, not_say=others)
    r.deploy("unstage alpha", identity="clasher")
    r.deploy(f"stage alpha --ref {inside.put_bundle('alpha', 205, manifest=GRANTS)}", say="project bravo")
    r.deploy("unstage alpha")
    taking = _clashing(202)
    r.deploy(f"prod-deploy alpha --ref {taking}", timeout=1800)
    r.root("boxmunge-server project-add slow")
    r.deploy(f"prod-deploy slow --ref {inside.put_bundle('slow', 203)}", timeout=1800, say="project alpha")
    r.deploy(f"stage alpha --ref {_clashing(204)}", identity="clasher", expect=3, say=general, not_say=others)
    since = len(steps.alerts())
    r.deploy("pause alpha --yes", identity="clasher", not_say=others)
    r.deploy("resume alpha --yes", identity="clasher", not_say=others, timeout=1200)
    told = json.dumps([a for a in steps.alerts_since(r, since)])
    r.check("project slow" in told, "the owner's alert names the other project")
    r.deploy("log --project alpha --tail 200", identity="clasher", say=general, not_say=others)
    r.deploy("log --project alpha --tail 200", say=general)


@row("A.8", "`ui enroll --wait` without a terminal shows its link at once and ends when the passkey is there", base="s141",
     source="after the VM findings; U.2")
def enroll_wait(r):
    steps.settled(r)
    began = time.time()
    waiting = subprocess.Popen(box.ssh_argv("deploy", "ui enroll --label waiting --wait"), text=True,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    said = ""
    for line in waiting.stdout:
        said += line
        if link := re.search(r"https://\S+/enroll/\S+", line):
            break
    else:
        r.fail(f"no link: {said[-500:]}")
    shown = time.time() - began
    r.check(waiting.poll() is None, "the command still waits when the link is there")
    steps.browse(r, "waiting", f"enroll={link[0]}", say="Passkey enrolled")
    said += waiting.communicate(timeout=180)[0]
    r.step("deploy with key owner", "ui enroll --label waiting --wait", waiting.returncode,
           f"(link after {shown:.1f} s)\n" + re.sub(r"token=\S+", "token=[left out]", said), time.time() - began)
    r.judge(said, waiting.returncode, 0, "Passkey enrolled", (), False)
