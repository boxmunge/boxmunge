# SPDX-License-Identifier: Apache-2.0
"""What a Docker patch run (docker_patch) does after the packages changed:
bring the projects back, verify, roll back a failed daemon, and tell the
operator. Every function here is called with every project's lock held."""
from __future__ import annotations

from dataclasses import dataclass, field

from boxmunge import docker_packages as pkgs
from boxmunge import docker_patch_record as rec
from boxmunge import docker_patch_steps as steps
from boxmunge.commands.health_state import is_monitor_stopped
from boxmunge.commands.upgrade_steps import Restart, _project_dirs, _restart_locked
from boxmunge.config import ConfigError, load_config
from boxmunge.engine_version import engine_version_problem
from boxmunge.host_patching import docker_patching
from boxmunge.lifecycle import is_blocked
from boxmunge.log import log_error
from boxmunge.notify import notify
from boxmunge.paths import BoxPaths

COMPONENT = "docker-patch"


@dataclass
class Verdict:
    """daemon: what is wrong with the daemon itself (rolled back);
    broken: containers or starts that failed (the rollback command is
    named); refused: projects their own start check refused (a project's
    problem, which no Docker rollback fixes)."""
    daemon: list[str] = field(default_factory=list)
    broken: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)


def held(paths: BoxPaths, name: str) -> bool:
    """The project is meant to stay down: paused, quarantined or stopped by
    the health monitor."""
    return is_blocked(name, paths) is not None or is_monitor_stopped(name, paths)


def bring_back_and_verify(paths: BoxPaths, names: list[str], before: set[str],
                          remapped: bool) -> Verdict:
    verdict = Verdict(daemon=[p for p in (engine_version_problem(),) if p is not None])
    if steps.userns_remapped() != remapped:
        verdict.daemon.append("user-namespace remapping is " + ("off" if remapped else "on")
                              + " after the patch, and was not before (check "
                              "/etc/docker/daemon.json)")
    result = Restart()
    for project_dir in _project_dirs(paths):
        if project_dir.name in names:
            _restart_locked(paths, project_dir, project_dir.name, (), result,
                            component=COMPONENT)
    verdict.broken += [f"{n} did not start (boxmunge log --component {COMPONENT} says why)"
                       for n in result.failed]
    verdict.refused += [f"{n}: its start check refused it (boxmunge log --component {COMPONENT} "
                        f"names the rule; fix the project and redeploy it, as a Docker "
                        f"rollback would not)" for n in result.start_refused]
    missing = steps.missing_after(before)
    if missing:
        verdict.broken.append(f"these containers are not running again: {', '.join(missing)}")
    woken = [n for n in names if held(paths, n) and steps.running_in(n)]
    if woken:
        verdict.broken.append(f"projects meant to stay down are running: {', '.join(woken)}")
    return verdict


def rollback_command(changes: dict[str, tuple[str, str]]) -> str:
    versions = " ".join(f"{n}={a}" for n, (a, _) in sorted(changes.items()))
    return f"apt-get install --allow-downgrades {versions}"


_STATUS = "sudo boxmunge-server docker-patch --status"
_NOW = "sudo boxmunge-server docker-patch --now"


def _window_mode(paths: BoxPaths) -> tuple[bool | None, str]:
    """Whether the timer patches Docker in the window (host_patching.docker),
    so that a later window can run again; in manual mode only --now does.
    None, with a sentence saying why, when boxmunge.yml cannot be read: the
    alert must still go out, with no retry promised."""
    try:
        return not docker_patching(load_config(paths, reads=("host_patching",))).manual, ""
    except (ConfigError, ValueError) as e:
        return None, f" boxmunge.yml could not be read ({str(e)[:200]}), so it is not known " \
                     f"whether boxmunge will try again."


def _next_step(paths: BoxPaths, kind: str) -> str:
    window, unread = _window_mode(paths)
    if kind == "untouched":
        return ("This run did not change any Docker package. Fix the cause above, then "
                + ("boxmunge tries again in the next maintenance window; or run it now: "
                   if window else "run it: ") + _NOW + ". See the state with: " + _STATUS
                + unread)
    if kind == "changed":
        return ("This run changed Docker packages and could not confirm that everything runs "
                "well on them. boxmunge does not undo this by itself"
                + ("; the next window patches again only if a newer version is available or "
                   "the packages were rolled back" if window else "")
                + ". Check the projects with: boxmunge status. See the Docker state with: "
                + _STATUS + ". If the message above gives a command, it is the way back."
                + unread)
    return ("Docker is back on its previous packages, and the projects were restarted and "
            "checked running again. "
            + ("boxmunge tries the patch again in the next maintenance window; see what is "
               "pending with: " if window else
               "To try again run: " + _NOW + ". See what is pending with: ") + _STATUS
            + unread)


def failed(paths: BoxPaths, night: str, detail: str,
           changes: dict[str, tuple[str, str]] | None = None, *, carry: bool = False) -> int:
    rec.record(paths, night, "failed", detail, changes=changes, carry=carry)
    log_error(COMPONENT, f"Docker patch failed: {detail}", paths)
    notify(paths, "Docker patch failed", f"{detail}\n\n{_next_step(paths, 'changed' if changes else 'untouched')}",
           component=COMPONENT, priority=1)
    print(f"docker-patch: FAILED: {detail}")
    return 1


def roll_back(paths: BoxPaths, night: str, names: list[str],
              changes: dict[str, tuple[str, str]], packages: dict[str, pkgs.Package],
              before: set[str], remapped: bool, why: list[str]) -> int:
    """Install the versions the run started from, and verify again: only
    within a major version, and only when the repository still offers them."""
    reason = "; ".join(why)
    across = sorted(n for n, (old, new) in changes.items() if pkgs.major(old) != pkgs.major(new))
    if across:
        return failed(paths, night, f"{reason}. Not rolled back automatically: "
                      f"{', '.join(across)} changed major version, and a downgrade across it "
                      f"is not one boxmunge makes. By hand: {rollback_command(changes)}", changes)
    gone = sorted(n for n, (old, _) in changes.items()
                  if n not in packages or not packages[n].downloadable(old))
    if gone:
        return failed(paths, night, f"{reason}. Not rolled back: the repository no "
                      f"longer offers the previous {', '.join(gone)}", changes)
    try:
        steps.install({n: old for n, (old, _) in changes.items()}, downgrade=True)
        steps.wait_for_daemon()
        verdict = bring_back_and_verify(paths, names, before, remapped)
        problems = verdict.daemon + verdict.broken + verdict.refused
    except steps.PatchStepError as e:
        problems = [str(e)]
    if problems:
        return failed(paths, night, f"{reason}. The rollback to the previous versions "
                      f"failed too: {'; '.join(problems)}", changes)
    detail = (f"{reason}. Rolled back to "
              + ", ".join(f"{n} {a}" for n, (a, _) in sorted(changes.items())))
    rec.record(paths, night, "rolled_back", detail, changes=changes)
    log_error(COMPONENT, f"Docker patch rolled back: {detail}", paths)
    notify(paths, "Docker patch rolled back", f"{detail}\n\n{_next_step(paths, 'rolled_back')}",
           component=COMPONENT, priority=1)
    return 1


def major_notice(paths: BoxPaths, plan: pkgs.Plan) -> None:
    """Alert once per package and version that a newer major is available."""
    told = rec.read_record(paths).get("majors_alerted") or {}
    new = {n: v for n, v in plan.new_majors.items() if told.get(n) != v}
    if not new:
        return
    notify(paths, "A new major version of a Docker package is available",
           f"Available: {', '.join(f'{n} {v}' for n, v in sorted(new.items()))}. boxmunge "
           f"patches the Docker packages within their installed major version; a new major "
           f"is a feature upgrade left to you. Read Docker's release notes, then as root at "
           f"a quiet time: {plan.major_command()}", component=COMPONENT)
    rec.note(paths, majors_alerted={**told, **new})
