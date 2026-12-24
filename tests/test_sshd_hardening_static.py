"""boxmunge's sshd drop-in sorts first, closes logins and forwarding, and both
a fresh bootstrap and every install/upgrade apply it (the trixie run is
tests/integration/test_sshd_hardening.py)."""
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = (REPO / "bootstrap" / "sshd-hardening.sh").read_text()
DROPIN = (REPO / "src" / "boxmunge" / "sshd" / "00-boxmunge.conf").read_text()

AUTH = {"PasswordAuthentication": "no", "KbdInteractiveAuthentication": "no",
        "PermitRootLogin": "no"}
FORWARDING = {"X11Forwarding": "no", "AllowTcpForwarding": "no",
              "AllowStreamLocalForwarding": "no", "AllowAgentForwarding": "no",
              "PermitTunnel": "no", "GatewayPorts": "no"}
SESSION = {"PermitUserEnvironment": "no"}
DEPLOY_ONLY = {"DisableForwarding": "yes", "PermitUserRC": "no",
               "ForceCommand": "/opt/boxmunge/bin/boxmunge-shell", "ExposeAuthInfo": "yes",
               "AuthorizedKeysFile": "/etc/boxmunge/ssh/deploy.keys /opt/boxmunge/env-active/project.keys"}
OWNER_KEYS = "/etc/boxmunge/ssh/deploy.keys"
ACCEPTENV = "AcceptEnv LANG LC_* COLORTERM NO_COLOR"


def _array(name: str) -> dict[str, str]:
    body = SCRIPT.split(f"{name}=(\n", 1)[1].split("\n)", 1)[0]
    return dict(re.findall(r'"(\S+) ([^"]+)"', body.replace("${OWNER_KEYS}", OWNER_KEYS)))


def test_the_drop_in_sorts_before_cloud_inits() -> None:
    assert 'DROPIN="/etc/ssh/sshd_config.d/00-boxmunge.conf"' in SCRIPT
    assert "00-boxmunge.conf" < "50-cloud-init.conf"


def _settings(lines: list[str]) -> dict[str, str]:
    return dict(line.split(maxsplit=1) for line in lines if line and not line.startswith("#"))


def test_the_drop_in_says_what_the_effective_settings_are_checked_against() -> None:
    assert _array("AUTH") == AUTH
    assert _array("FORWARDING") == FORWARDING
    assert _array("SESSION") == SESSION
    assert f'OWNER_KEYS="{OWNER_KEYS}"' in SCRIPT
    # Asked of sshd only: an AuthorizedKeysCommand someone set is refused, not turned off.
    assert _array("DEPLOY_ONLY") == {**DEPLOY_ONLY, "AuthorizedKeysCommand": "none"}
    globals_, match = DROPIN.split("\nMatch User deploy\n")
    assert _settings(globals_.splitlines()) == {**AUTH, **FORWARDING, **SESSION}
    lines = match.splitlines()
    assert all(line.startswith("    ") for line in lines)
    assert lines[0].strip() == ACCEPTENV
    assert _settings([line.strip() for line in lines[1:]]) == {**FORWARDING, **DEPLOY_ONLY}
    accepted = sorted(f"acceptenv {name}" for name in ACCEPTENV.split()[1:])
    assert f'DEPLOY_ACCEPTENV="{chr(10).join(accepted)}"' in SCRIPT
    assert "Match" not in match


def test_the_effective_settings_are_checked_for_both_accounts() -> None:
    assert ('missing_for deploy "${AUTH[@]}" "${FORWARDING[@]}" "${SESSION[@]}" '
            '"${DEPLOY_ONLY[@]}"') in SCRIPT
    assert 'missing_for supervisor "${AUTH[@]}"' in SCRIPT
    assert '/usr/sbin/sshd -T -C "user=${user}' in SCRIPT
    assert SCRIPT.index("/usr/sbin/sshd -t") < SCRIPT.index("systemctl try-reload-or-restart ssh")


def test_sshd_sh_leaves_these_keywords_to_the_drop_in() -> None:
    text = (REPO / "bootstrap" / "sshd.sh").read_text()
    for key in [*AUTH, *FORWARDING, "ChallengeResponseAuthentication"]:
        assert f"_set_sshd {key}" not in text


def test_a_fresh_bootstrap_applies_it_before_sshd_restarts() -> None:
    text = (REPO / "bootstrap" / "sshd.sh").read_text()
    call = 'bash "$(dirname "${BASH_SOURCE[0]}")/sshd-hardening.sh"'
    assert call in text
    assert text.index(call) < text.index("systemctl restart sshd")


def test_every_install_and_upgrade_applies_it_before_recording_the_installer() -> None:
    text = (REPO / "install.sh").read_text()
    source = 'source "${SCRIPT_DIR}/bootstrap/install-ssh.sh"'
    assert source in text
    # A failed run leaves the old fingerprint, so the next upgrade re-runs install.sh.
    assert text.index(source) < text.index('installer-fingerprint.sh" record')
    assert text.index(source) > text.index("init-host.sh")
    helper = (REPO / "bootstrap" / "install-ssh.sh").read_text()
    call = 'bash "${SCRIPT_DIR}/bootstrap/sshd-hardening.sh"'
    assert call in helper
    # After the Subsystem line is wired: sshd -t then sees the whole config.
    assert helper.index("SFTP_SUBSYSTEM_LINE=") < helper.index(call)


def _commands(path: str) -> list[str]:
    lines = (REPO / path).read_text().replace("\\\n", " ").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def test_the_keys_are_written_before_sshd_is_told_where_they_are() -> None:
    """The order that keeps the owner in: render, check the file, then the drop-in,
    `sshd -t` and `-T`, and only then the reload. Any failure stops before the next step."""
    install = _commands("install.sh")
    assert "set -euo pipefail" in install
    (render,) = [i for i, line in enumerate(install) if "bootstrap/deploy-keys.sh" in line]
    assert install[render].endswith('bash "${SCRIPT_DIR}/bootstrap/deploy-keys.sh"')   # no `|| ...`
    assert 'FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}"' in install[render]
    assert install[render + 1] == 'source "${SCRIPT_DIR}/bootstrap/install-ssh.sh"'
    keys = _commands("bootstrap/deploy-keys.sh")
    assert keys[0] == "set -euo pipefail"
    assert keys[-1] == '"${venv}/bin/python" -I -m boxmunge.access.keys_install "${BOXMUNGE_ROOT}"'
    steps = ["grep -q '^restrict,pty[ ,]' \"${OWNER_KEYS}\"",
             'unusable="$(owner_keys_unusable)"', '[[ -n "${unusable}" ]]',
             'mv -f "${DROPIN}.tmp" "${DROPIN}"',
             "/usr/sbin/sshd -t 2>&1", 'missing="$(ineffective_settings)"', "systemctl try-reload-or-restart ssh"]
    assert [SCRIPT.count(step) for step in steps] == [1] * len(steps)
    assert sorted(steps, key=SCRIPT.index) == steps


def test_a_fresh_box_has_the_owners_key_there_before_sshd_reads_it() -> None:
    text = (REPO / "bootstrap" / "init-host.sh").read_text()
    assert text.index("> /etc/boxmunge/ssh/deploy.keys") < text.index('/sshd.sh"')
    assert "sed 's/^/restrict,pty /'" in text


def test_a_fresh_box_takes_plain_keys_only(tmp_path) -> None:
    import subprocess
    from boxmunge.access.ids import KEY_KINDS
    text = (REPO / "bootstrap" / "init-host.sh").read_text()
    check = "if grep -vE" + text.split("if grep -vE", 1)[1].split("\nfi\n", 1)[0] + "\nfi\n"
    def ask(key):
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + check], env={"SSH_KEY": key, "PATH": "/usr/bin:/bin"},
                              capture_output=True, text=True, check=False).returncode
    for kind in KEY_KINDS:
        assert ask(f"{kind} AAAA me@laptop") == 0
    assert ask("# mine\n\nssh-ed25519 AAAA\nssh-rsa AAAA\n") == 0
    assert ask('from="192.0.2.1" ssh-ed25519 AAAA') == ask("ssh-ed25519 AAAA\nnonsense") == 1


WRAPPER = "/opt/boxmunge/bin/boxmunge-shell"
_INSTALL_SSH = (REPO / "bootstrap" / "install-ssh.sh").read_text()


def _wrapper_text() -> str:
    head = f'cat > "${{BOXMUNGE_ROOT}}/bin/boxmunge-shell" <<\'WRAPPER\'\n'
    return _INSTALL_SSH.split(head, 1)[1].split("\nWRAPPER\n", 1)[0] + "\n"


def test_deploys_sessions_are_forced_through_the_restricted_shell() -> None:
    """SHELL-02: a drop-in's `Subsystem sftp internal-sftp` would otherwise
    serve deploy SFTP inside sshd, never reaching the shell. ForceCommand
    applies to subsystem requests too."""
    assert DEPLOY_ONLY["ForceCommand"] == WRAPPER
    assert f"[ \"$2\" = {WRAPPER} ]" in _wrapper_text()
    # The wrapper is in place before the drop-in that forces it.
    assert _INSTALL_SSH.index("<<'WRAPPER'") < _INSTALL_SSH.index("sshd-hardening.sh\"")


def _run_wrapper(tmp_path, argv: list[str], env: dict[str, str]) -> str:
    import subprocess
    stub = tmp_path / "python"
    stub.write_text('#!/bin/sh\nshift 2\nprintf "%s|" "$@"\n'
                    'printf "ORIG=%s" "${SSH_ORIGINAL_COMMAND-unset}"\n')
    stub.chmod(0o755)
    wrapper = tmp_path / "boxmunge-shell"
    wrapper.write_text(_wrapper_text().replace("/opt/boxmunge/env-active/bin/python", str(stub)))
    wrapper.chmod(0o755)
    return subprocess.run([str(wrapper), *argv], env={"PATH": "/usr/bin:/bin", **env},
                          capture_output=True, text=True, check=True).stdout


def test_the_wrapper_hands_the_shell_the_clients_command(tmp_path) -> None:
    forced = ["-c", WRAPPER]
    assert _run_wrapper(tmp_path, forced, {"SSH_ORIGINAL_COMMAND": "scp -t ."}) == \
        "-c|scp -t .|ORIG=scp -t ."
    assert _run_wrapper(tmp_path, forced, {"SSH_ORIGINAL_COMMAND": "internal-sftp"}) == \
        "-c|internal-sftp|ORIG=internal-sftp"
    assert _run_wrapper(tmp_path, forced, {"SSH_ORIGINAL_COMMAND": ""}) == "-c||ORIG="
    # No command: the interactive shell.
    assert _run_wrapper(tmp_path, forced, {}) == "|ORIG=unset"
    # Without the forced command (no drop-in yet), as before.
    assert _run_wrapper(tmp_path, ["-c", "status"], {}) == "-c|status|ORIG=unset"
    assert _run_wrapper(tmp_path, ["-c", WRAPPER, "x"], {}) == f"-c|{WRAPPER}|x|ORIG=unset"


# --- a release from before project keys is live -----------------------------

OWNER_LINE, PROJECT_LINE = "ssh-ed25519 AAAAowner", "ssh-ed25519 AAAAproject"


def _session(tmp_path, opened_by: str | None, *, live_has_project_keys=False, drop_in=True, ssh=True, end="\n"):
    """One forced session through the wrapper: (whether the shell ran, stderr)."""
    import subprocess
    places = {"/opt/boxmunge/env-active": tmp_path / "live", "/etc/boxmunge/ssh/deploy.keys": tmp_path / "deploy.keys",
              "/etc/ssh/sshd_config.d/00-boxmunge.conf": tmp_path / "drop-in"}
    text = _wrapper_text()
    for name, place in places.items():
        assert name in text
        text = text.replace(name, str(place))
    (tmp_path / "live" / "bin").mkdir(parents=True, exist_ok=True)
    python = tmp_path / "live" / "bin" / "python"
    python.write_text("#!/bin/sh\necho ran\n")
    python.chmod(0o755)
    if live_has_project_keys:
        (tmp_path / "live" / "project.keys").write_text("")
    (tmp_path / "deploy.keys").write_text(
        f'# Written by boxmunge\nrestrict,pty ssh-rsa AAAAother cr_1\n'
        f'restrict,pty,expiry-time="20990101000000Z" {OWNER_LINE} cr_2{end}')
    (tmp_path / "drop-in").write_text(DROPIN if drop_in else DROPIN.replace("ExposeAuthInfo yes", ""))
    env = {"PATH": "/usr/bin:/bin"} | ({"SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 922"} if ssh else {})
    if opened_by is not None:
        (tmp_path / "auth").write_text(opened_by)
        env["SSH_USER_AUTH"] = str(tmp_path / "auth")
    done = subprocess.run(["/bin/sh", "-c", text, "sh", "-c", WRAPPER], env=env, capture_output=True, text=True,
                          check=False)
    assert (done.stdout == "ran\n") == (done.returncode == 0)
    return done.returncode == 0, done.stderr


def test_an_older_release_serves_the_owners_connections_only(tmp_path) -> None:
    """Nothing has run but the switch of env-active, as when a rollback's hook was killed."""
    assert _session(tmp_path, f"publickey {OWNER_LINE}\n") == (True, "")
    admitted, said = _session(tmp_path, f"publickey {PROJECT_LINE}\n")
    assert not admitted and "owner's keys only" in said
    for text in ("", "publickey ssh-rsa AAAAowner\n", f"password {OWNER_LINE}\n", f"publickey {OWNER_LINE} more\n",
                 "publickey ssh-ed25519\n", "publickey # Written\n"):
        assert not _session(tmp_path, text)[0], text


def test_a_connection_that_cannot_say_is_asked_to_reconnect(tmp_path) -> None:
    admitted, said = _session(tmp_path, None)
    assert not admitted and "connect again" in said
    assert "with su, connect over SSH with a deploy key, or run the command as root: sudo boxmunge-server" in said


def test_a_last_line_without_a_newline_counts(tmp_path) -> None:
    for auth_end in ("\n", ""):
        assert _session(tmp_path, f"publickey {OWNER_LINE}{auth_end}", end="") == (True, "")
        assert not _session(tmp_path, f"publickey {PROJECT_LINE}{auth_end}", end="")[0]
    assert _wrapper_text().count("while read ") == _wrapper_text().count('" ]; do') == 2


def test_the_check_is_not_made_where_it_does_not_apply(tmp_path) -> None:
    # The first upgrade, before its drop-in is in: sshd says nothing about keys yet.
    assert _session(tmp_path, None, drop_in=False) == (True, "")
    assert _session(tmp_path, None, ssh=False) == (True, "")         # su, runuser
    # A release with project keys resolves the session itself.
    assert _session(tmp_path, f"publickey {PROJECT_LINE}\n", live_has_project_keys=True) == (True, "")
