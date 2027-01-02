# SPDX-License-Identifier: Apache-2.0
"""The installer's step before sshd is told where deploy's keys are (bootstrap/deploy-keys.sh).

Until the box has moved to the access store, each run enrols the keys in deploy's
authorized_keys. After that it only renders what is enrolled: a key someone adds to
the old file later is the owner's to import. Any failure stops the installer while
sshd still has its previous configuration.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from boxmunge.access import keys_file, migration, store, version1
from boxmunge.access.ids import AccessFileError
from boxmunge.fs_nofollow import read_bytes_nofollow

SSHD = "/usr/sbin/sshd"
_ASK = [SSHD, "-T", "-C", "user=deploy,host=localhost,addr=127.0.0.1"]


def _require_no_other_source(paths, old: Path, run) -> None:
    """Refuse when sshd takes keys for deploy from anywhere but the one file that is
    imported. Whoever signs in with one of those would otherwise be locked out."""
    result = run(_ASK, capture_output=True, text=True, check=False, timeout=30)
    if result.returncode != 0:
        raise AccessFileError(f"sshd cannot say where deploy's keys are: {result.stderr.strip()} "
                              "Correct its configuration (sudo sshd -t names the line), then try again.")
    settings = dict(line.split(" ", 1) for line in result.stdout.splitlines() if " " in line)
    if "authorizedkeysfile" not in settings:
        raise AccessFileError("sshd does not say which files it reads deploy's keys from (AuthorizedKeysFile). This "
                              f"shows what it says: sudo sshd {' '.join(_ASK[1:])}")
    known = {old, paths.deploy_keys, paths.root / "env-active" / keys_file.PROJECT_KEYS}
    home = old.parent.parent
    for name in settings["authorizedkeysfile"].split():
        for token, value in (("%h", str(home)), ("%u", "deploy"), ("%%", "%")):
            name = name.replace(token, value)
        file = home / name                     # an absolute name stays as it is
        if name == "none" or file in known:
            continue
        try:
            text = read_bytes_nofollow(file).decode("utf-8", "replace")
        except FileNotFoundError:
            continue
        except OSError as exc:                # a link, say
            raise AccessFileError(f"sshd also reads {file} for deploy's keys, and it cannot be checked: {exc}. Move any "
                                  f"keys in it that you still use to {old}, remove {file}, then try again.") from exc
        if any(line.strip() and not line.lstrip().startswith("#") for line in text.splitlines()):
            raise AccessFileError(f"{file} also holds keys for deploy, and sshd would no longer read it. Move those "
                                  f"you still use to {old}, remove {file}, then try again.")
    if (command := settings.get("authorizedkeyscommand", "none")) != "none":
        raise AccessFileError(f"sshd asks {command.split()[0]} for deploy's keys (AuthorizedKeysCommand), which boxmunge does not "
                              f"support. Put the keys you still use in {old}, remove that setting for deploy, then try "
                              "again.")


def install(paths, *, run=subprocess.run) -> list[str]:
    """Render the key files, importing the owner's keys first on a box that has not moved yet."""
    old = version1.authorized_keys()
    if old is None:
        raise AccessFileError("This box has no deploy user. Run the installer with --hostname and --ssh-key first.")
    store.ensure_state_directory(paths)        # the gate's unit names it, and is installed after this
    if store.migrated(paths):
        keys_file.refresh(paths)
        return []
    _require_no_other_source(paths, old, run)
    return migration.import_owner_keys(paths)


def main(argv: list[str]) -> None:
    from boxmunge.access.keys_install_alert import alert_stop
    from boxmunge.paths import BoxPaths
    if len(argv) != 2:
        raise SystemExit("Use: python -m boxmunge.access.keys_install BOX_ROOT")
    paths = BoxPaths(Path(argv[1]))
    try:
        for text in install(paths):
            print(f"  {text}")
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        stop = f"ERROR: deploy's SSH keys are not ready, so sshd's settings were not changed. {exc}"
        alert_stop(paths, stop)
        raise SystemExit(stop)
    except Exception as exc:
        alert_stop(paths, f"ERROR: deploy's SSH keys are not ready, and the installer failed unexpectedly "
                          f"({type(exc).__name__}); its log has the detail.")
        raise


if __name__ == "__main__":
    import sys
    main(sys.argv)
