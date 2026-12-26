# SPDX-License-Identifier: Apache-2.0
"""bootstrap/caddy-acme-contact.sh: the global `email` line leaves the
Caddyfile in place, Caddy's stored ACME accounts other than `default` are
removed inside the container, and Caddy restarts once, only when something
changed. Docker is faked: the fake keeps the account directories in a file."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.caddy_step_helpers import interrupt, provide_timeout

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "caddy-acme-contact.sh"
TAIL = "\nimport /etc/caddy/sites/*.conf\n"
UPGRADED = "{\n    email admin@example.com\n    cert_issuer acme\n}\n" + TAIL
FRESH = "{\n    cert_issuer acme\n}\n" + TAIL
LE = "/data/caddy/acme/acme-v02.api.letsencrypt.org-directory/users"
ZS = "/data/caddy/acme/acme.zerossl.com-v2-dv90/users"
GENERIC_FIX = ("sudo docker exec boxmunge-caddy sh -c 'for d in /data/caddy/acme/*/users/*; do "
               """[ "${d##*/}" = default ] || rm -rf -- "$d"; done' && """
               "sudo docker restart boxmunge-caddy")
OLD_ACCOUNTS = [f"{LE}/admin@example.com", f"{LE}/default", f"{ZS}/admin@example.com"]

# The fake: flags are files beside it (running, refuse-validate, refuse-rm,
# refuse-restart, readd-on-restart); `accounts` lists the stored account dirs,
# `zerossl` the hosts holding a ZeroSSL certificate (none when it is missing).
FAKE = r'''#!/bin/sh
d="$(dirname "$0")"
echo "$@" >> "$d/calls"
case "$1" in
  inspect) if [ -f "$d/running" ]; then echo true; else echo false; fi ;;
  restart) [ -f "$d/refuse-restart" ] && exit 1
           [ -f "$d/readd-on-restart" ] && cat "$d/readd-on-restart" >> "$d/accounts"
           exit 0 ;;
  exec) case "$3" in
          sh) cat "$d/accounts" 2>/dev/null ;;
          ls) cat "$d/zerossl" 2>/dev/null || exit 1 ;;
          rm) [ -f "$d/refuse-rm" ] && exit 1
              shift 5
              for p in "$@"; do
                grep -vxF -- "$p" "$d/accounts" > "$d/kept" || true
                mv "$d/kept" "$d/accounts"
              done ;;
          caddy) [ -f "$d/refuse-validate" ] && exit 1 ;;
        esac ;;
esac
exit 0
'''


class Box:
    def __init__(self, tmp_path: Path, caddyfile: str, accounts: list[str], running: bool):
        (tmp_path / "caddy").mkdir()
        (tmp_path / "state").mkdir()
        self.caddyfile = tmp_path / "caddy" / "Caddyfile"
        self.caddyfile.write_text(caddyfile)
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        fake = self.bin / "docker"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        provide_timeout(self.bin)
        (self.bin / "accounts").write_text("".join(f"{a}\n" for a in accounts))
        if running:
            self.flag("running")
        self.env = {**os.environ, "BOXMUNGE_ROOT": str(tmp_path), "CADDY_SITES_CHECK": "true",
                    "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}

    def flag(self, name: str, text: str = "") -> None:
        (self.bin / name).write_text(text)

    def run(self) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(SCRIPT)], env=self.env, capture_output=True,
                              text=True, timeout=30)

    def calls(self) -> list[str]:
        path = self.bin / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def accounts(self) -> list[str]:
        return (self.bin / "accounts").read_text().splitlines()

    def forget_calls(self) -> None:
        (self.bin / "calls").unlink(missing_ok=True)


def _restarts(box: Box) -> int:
    return sum(c.startswith("restart ") for c in box.calls())


def test_an_upgraded_box_loses_the_email_and_its_old_accounts_and_restarts_once(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    inode = box.caddyfile.stat().st_ino
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.caddyfile.read_text() == FRESH
    assert box.caddyfile.stat().st_ino == inode          # the bind mount still sees it
    assert box.accounts() == [f"{LE}/default"]
    calls = box.calls()
    assert any("caddy validate" in c for c in calls)
    assert _restarts(box) == 1
    assert not any("certificates" in c for c in calls if not c.startswith("exec boxmunge-caddy ls "))
    assert "email address was removed" in result.stdout
    assert "removed 2 stored ACME account(s)" in result.stdout
    assert "Caddy restarted" in result.stdout
    assert "admin@example.com" not in result.stdout

    box.forget_calls()
    again = box.run()
    assert again.returncode == 0 and again.stdout == ""
    assert box.caddyfile.read_text() == FRESH
    assert _restarts(box) == 0 and not any("validate" in c for c in box.calls())


@pytest.mark.parametrize("text", [FRESH, "{\n    local_certs\n}\n" + TAIL],
                         ids=["fresh", "self-signed"])
@pytest.mark.parametrize("accounts", [[], [f"{LE}/default"]], ids=["none", "default"])
def test_a_box_without_an_email_is_left_alone(tmp_path, text, accounts):
    box = Box(tmp_path, text, accounts, running=True)
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.caddyfile.read_text() == text and box.accounts() == accounts
    assert _restarts(box) == 0 and result.stdout == ""


def test_old_accounts_alone_are_removed_with_one_restart(tmp_path):
    box = Box(tmp_path, FRESH, OLD_ACCOUNTS, running=True)
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.accounts() == [f"{LE}/default"] and _restarts(box) == 1
    assert not any("validate" in c for c in box.calls())   # the file did not change


def test_with_caddy_stopped_only_the_file_changes(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=False)
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.caddyfile.read_text() == FRESH
    assert box.accounts() == OLD_ACCOUNTS
    assert [c.split()[0] for c in box.calls()] == ["inspect"]
    assert "loads the new Caddyfile when it starts" in result.stdout
    assert "checked by the next install run" in result.stdout


def test_only_the_global_options_email_goes(tmp_path):
    text = ("# managed by boxmunge\n\n{\n    email admin@example.com  # contact\n"
            "    cert_issuer acme\n    servers {\n        email nested@example.com\n    }\n}\n"
            "\nexample.com {\n    email site@example.com\n}\n" + TAIL)
    box = Box(tmp_path, text, OLD_ACCOUNTS, running=True)
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.caddyfile.read_text() == text.replace("    email admin@example.com  # contact\n", "")
    # An email left elsewhere would have Caddy register an account for it each
    # run, so the accounts stay and Caddy is not restarted.
    assert box.accounts() == OLD_ACCOUNTS
    assert result.stderr.count("WARNING:") == 1
    assert f"{box.caddyfile} still sets an email address" in result.stderr
    assert _restarts(box) == 0


@pytest.mark.parametrize("site,text", [
    ("tls", "shop.example.com {\n    tls ops@example.com\n    reverse_proxy web:8080\n}\n"),
    ("email", "shop.example.com {\n    tls {\n        email ops@example.com\n    }\n}\n"),
])
def test_an_email_set_elsewhere_leaves_the_accounts_and_never_restarts(tmp_path, site, text):
    box = Box(tmp_path, FRESH, OLD_ACCOUNTS, running=True)
    (tmp_path / "caddy" / "sites").mkdir()
    named = tmp_path / "caddy" / "sites" / "shop.conf"
    named.write_text(text)
    for _ in range(2):                           # every install run, not just the first
        result = box.run()
        assert result.returncode == 0, result.stderr
        assert result.stderr.count("WARNING:") == 1 and f"{named} still sets" in result.stderr
    assert box.accounts() == OLD_ACCOUNTS and _restarts(box) == 0
    assert not any(c.startswith("exec boxmunge-caddy rm") for c in box.calls())


@pytest.mark.parametrize("tail", [TAIL, "\nimport /etc/caddy/ui-sites/*.conf" + TAIL],
                         ids=["sites", "with-ui-import"])
def test_an_email_in_the_ui_sites_also_holds_the_accounts(tmp_path, tail):
    box = Box(tmp_path, "{\n    cert_issuer acme\n}\n" + tail, OLD_ACCOUNTS, running=True)
    (tmp_path / "caddy" / "ui-sites").mkdir()
    named = tmp_path / "caddy" / "ui-sites" / "boxmunge-ui.conf"
    named.write_text("auth.example.com {\n    tls ops@example.com\n}\n")
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert f"{named} still sets" in result.stderr
    assert box.accounts() == OLD_ACCOUNTS and _restarts(box) == 0


def test_a_site_file_naming_a_reserved_host_stops_every_change_and_the_restart(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    box.env["CADDY_SITES_CHECK"] = "false"
    result = box.run()
    assert result.returncode == 1 and "Caddy was not reloaded or restarted" in result.stderr
    assert box.caddyfile.read_text() == UPGRADED
    assert box.accounts() == OLD_ACCOUNTS and _restarts(box) == 0


def test_site_text_that_only_mentions_email_does_not_count(tmp_path):
    box = Box(tmp_path, FRESH, OLD_ACCOUNTS, running=True)
    (tmp_path / "caddy" / "sites").mkdir()
    (tmp_path / "caddy" / "sites" / "a.conf").write_text(
        'a.example.com {\n    respond "write to email support@example.com" # email x@y\n}\n')
    result = box.run()
    assert result.returncode == 0 and "WARNING" not in result.stderr
    assert box.accounts() == [f"{LE}/default"] and _restarts(box) == 1


def test_a_missing_final_newline_is_not_a_change(tmp_path):
    box = Box(tmp_path, FRESH.rstrip("\n"), [f"{LE}/default"], running=True)
    result = box.run()
    assert result.returncode == 0 and result.stdout == ""
    assert box.caddyfile.read_text() == FRESH.rstrip("\n")
    assert _restarts(box) == 0 and not any("validate" in c for c in box.calls())


def test_a_caddyfile_caddy_refuses_is_put_back(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    box.flag("refuse-validate")
    result = box.run()
    assert result.returncode == 1
    assert box.caddyfile.read_text() == UPGRADED and box.accounts() == OLD_ACCOUNTS
    assert "the previous Caddyfile was put back" in result.stderr
    assert _restarts(box) == 0


def test_accounts_that_cannot_be_removed_fail_loudly_naming_the_fix(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    box.flag("refuse-rm")
    result = box.run()
    assert result.returncode == 3
    assert "were not removed" in result.stderr
    assert GENERIC_FIX in result.stderr
    assert "admin@example.com" not in result.stderr   # the paths hold the old address
    assert _restarts(box) == 0


def test_a_failed_restart_fails_loudly_naming_the_fix(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    box.flag("refuse-restart")
    result = box.run()
    assert result.returncode == 4
    assert "Caddy was not restarted" in result.stderr
    assert "sudo docker restart boxmunge-caddy" in result.stderr
    pending = tmp_path / "caddy" / ".contact-restart-pending"
    assert pending.is_file()

    # The next run has nothing left to remove, but still owes the restart.
    again = box.run()
    assert again.returncode == 4 and "Caddy was not restarted" in again.stderr
    (box.bin / "refuse-restart").unlink()
    box.forget_calls()
    done = box.run()
    assert done.returncode == 0, done.stderr
    assert "earlier run" in done.stdout and _restarts(box) == 1
    assert not pending.exists()
    box.forget_calls()
    assert box.run().returncode == 0 and _restarts(box) == 0


def test_a_pending_restart_is_dropped_once_caddy_has_stopped(tmp_path):
    box = Box(tmp_path, FRESH, [], running=False)
    pending = tmp_path / "caddy" / ".contact-restart-pending"
    pending.write_text("")
    assert box.run().returncode == 0 and not pending.exists()


def test_an_account_written_again_before_the_restart_is_reported(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    box.flag("readd-on-restart", f"{LE}/admin@example.com\n")
    result = box.run()
    assert result.returncode == 3
    assert "stored an account with the old address again" in result.stderr
    assert GENERIC_FIX in result.stderr and "admin@example.com" not in result.stderr


def test_the_generic_fix_keeps_default_and_certificates(tmp_path):
    """The printed command, run by a POSIX sh over a copy of Caddy's storage."""
    data = tmp_path / "data" / "caddy"
    for d in ("acme/le/users/default", "acme/le/users/a@b.c", "acme/zs/users/a@b.c",
              "certificates/le/example.com"):
        (data / d).mkdir(parents=True)
    script = GENERIC_FIX.split("sh -c '", 1)[1].split("' &&", 1)[0]
    subprocess.run(["sh", "-c", script.replace("/data/caddy", str(data))], check=True)
    left = sorted(str(p.relative_to(data)) for p in data.rglob("*") if not any(p.iterdir()))
    assert left == ["acme/le/users/default", "acme/zs/users", "certificates/le/example.com"]


@pytest.mark.parametrize("text", [UPGRADED, FRESH], ids=["with-email", "without"])
@pytest.mark.parametrize("pending", [False, True], ids=["fresh", "pending"])
def test_zerossl_certificates_hold_the_accounts_and_the_restart(tmp_path, text, pending):
    box = Box(tmp_path, text, OLD_ACCOUNTS, running=True)
    box.flag("zerossl", "example.com\nshop.example.org\n")
    marker = tmp_path / "caddy" / ".contact-restart-pending"
    if pending:
        marker.write_text("")
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert box.caddyfile.read_text() == FRESH            # the email line may still go
    if text == UPGRADED:
        assert any("caddy validate" in c for c in box.calls())
    assert box.accounts() == OLD_ACCOUNTS and _restarts(box) == 0
    assert marker.exists() == pending                    # never made here, kept if owed
    assert result.stderr.count("WARNING:") == 1
    err = result.stderr
    assert "ZeroSSL certificates" in err and "issuer step" not in err
    # The hosts are listed here, whether or not the issuer step listed them,
    # and the steps come in the order they must be taken.
    assert "\n    example.com\n    shop.example.org\n" in err
    steps = ["1. check", "DNS and CAA", "2. restart Caddy as supervisor: "
             "sudo docker restart boxmunge-caddy", "until they expire",
             "first install run after that removes the old accounts"]
    at = [err.index(s) for s in steps]
    assert at == sorted(at), err

    (box.bin / "zerossl").unlink()                       # the hosts are on Let's Encrypt
    again = box.run()
    assert again.returncode == 0, again.stderr
    assert box.accounts() == [f"{LE}/default"] and _restarts(box) == 1
    assert not marker.exists()


def test_a_dangling_link_at_the_marker_is_a_clean_error(tmp_path):
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    (tmp_path / "caddy" / ".contact-restart-pending").symlink_to(tmp_path / "nowhere")
    result = box.run()
    assert result.returncode == 1
    assert "ERROR: cannot create" in result.stderr and "Traceback" not in result.stderr
    assert not (tmp_path / "nowhere").exists()


@pytest.mark.parametrize("path", ["/data/caddy/certificates/x/users/y",
                                  "/data/caddy/acme/ca/users/a/b",
                                  "/data/caddy/acme/../users/a"])
def test_an_unexpected_storage_path_removes_nothing(tmp_path, path):
    box = Box(tmp_path, FRESH, [f"{LE}/admin@example.com", path], running=True)
    result = box.run()
    assert result.returncode == 3
    assert "unexpected path" in result.stderr
    assert not any(c.startswith("exec boxmunge-caddy rm") for c in box.calls())
    assert _restarts(box) == 0


@pytest.mark.parametrize("hang,text,code", [
    ("inspect*", UPGRADED, 1),     # before any change
    ('"exec ls"', UPGRADED, 1),      # the ZeroSSL check, before any change
    ('"exec caddy"', UPGRADED, 1),   # the validate: the file is put back
    ('"exec sh"', FRESH, 3),         # the account listing: nothing removed
], ids=["inspect", "zerossl", "validate", "listing"])
def test_a_wedged_docker_call_is_cut_and_refused_loudly(tmp_path, hang, text, code):
    box = Box(tmp_path, text, OLD_ACCOUNTS, running=True)
    (box.bin / "docker").write_text(
        f'#!/bin/sh\ncase "$1 $3" in {hang}) exec sleep 30;; inspect*) echo true;; '
        f'"exec ls") exit 1;; esac\nexit 0\n')
    box.env["CADDY_CONTACT_DOCKER_TIMEOUT"] = "3"   # not 1: a loaded machine is slow to fork
    result = box.run()
    assert result.returncode == code
    assert "did not finish within 3s" in result.stderr
    assert box.caddyfile.read_text() == text


def test_it_holds_the_caddy_config_lock(tmp_path):
    import fcntl
    box = Box(tmp_path, UPGRADED, [], running=False)
    with open(tmp_path / "state" / ".caddy.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        proc = subprocess.Popen(["bash", str(SCRIPT)], env=box.env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            proc.wait(timeout=1.5)
            raise AssertionError("the script ran while the Caddy lock was held")
        except subprocess.TimeoutExpired:
            assert box.caddyfile.read_text() == UPGRADED
    assert proc.wait(timeout=30) == 0 and box.caddyfile.read_text() == FRESH


def test_install_runs_it_after_the_issuer_step_and_notes_a_failure() -> None:
    install = (REPO / "install.sh").read_text()
    issuer = install.index("\nrefresh_caddy_issuer\n")
    line = next(ln for ln in install.splitlines() if "bootstrap/caddy-acme-contact.sh" in ln)
    assert issuer < install.index(line)
    assert "|| note_incomplete" in line


@pytest.mark.parametrize("text", [
    "{\n    email admin@example.com\n}\n" + TAIL,
    "{\n    email admin@example.com\n    servers {\n    }\n}\n" + TAIL,
    "{ email admin@example.com }\n" + TAIL,
], ids=["install-shape", "hand-shaped", "one-line"])
def test_nothing_is_done_until_the_caddyfile_names_an_issuer(tmp_path, text):
    # caddy-issuer.sh finds install's old Caddyfile by its email line; a run of
    # it that failed must still find it next time.
    box = Box(tmp_path, text, OLD_ACCOUNTS, running=True)
    result = box.run()
    assert result.returncode == 0, result.stderr
    assert "no certificate issuer is set yet" in result.stdout
    assert box.caddyfile.read_text() == text and box.accounts() == OLD_ACCOUNTS
    assert _restarts(box) == 0


def test_a_lock_the_caller_holds_is_free_once_the_script_ends(tmp_path) -> None:
    # The upgrade runs this with its own lock's descriptor open: nothing the
    # script started may keep that lock after it.
    import fcntl
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    with open(tmp_path / "upgrade.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        result = subprocess.run(["bash", str(SCRIPT)], env=box.env, capture_output=True,
                                text=True, timeout=30, pass_fds=(held.fileno(),))
    assert result.returncode == 0, result.stderr
    with open(tmp_path / "upgrade.lock", "w") as again:
        fcntl.flock(again, fcntl.LOCK_EX | fcntl.LOCK_NB)


@pytest.mark.parametrize("pending", [False, True])
def test_ctrl_c_during_the_check_leaves_no_unchecked_caddyfile(tmp_path, pending) -> None:
    box = Box(tmp_path, UPGRADED, OLD_ACCOUNTS, running=True)
    (box.bin / "docker").write_text(
        '#!/bin/sh\ncase "$1 $3" in "exec caddy") touch "$0.up"; exec sleep 30;; '
        'inspect*) echo true;; "exec ls") exit 1;; esac\nexit 0\n')
    marker = tmp_path / "caddy" / ".contact-restart-pending"
    if pending:
        marker.write_text("")
    assert interrupt(SCRIPT, box.env, box.bin / "docker.up") != 0
    assert box.caddyfile.read_text() == UPGRADED and marker.exists() is pending
