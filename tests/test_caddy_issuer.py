# SPDX-License-Identifier: Apache-2.0
"""bootstrap/caddy-issuer.sh: install's Caddyfile gets `cert_issuer acme`
in place (Let's Encrypt only, no ZeroSSL fallback), once; any other shape
is left alone and reported; a refused file is put back."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests.timeout_command import provide_timeout

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "caddy-issuer.sh"
INSTALLED = "{\n    email admin@example.com\n}\n\nimport /etc/caddy/sites/*.conf\n"
WITH_ISSUER = ("{\n    email admin@example.com\n    cert_issuer acme\n}\n\n"
               "import /etc/caddy/sites/*.conf\n")


def _box(tmp_path: Path, caddyfile: str, docker: str) -> tuple[Path, dict[str, str]]:
    (tmp_path / "caddy").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "caddy" / "Caddyfile").write_text(caddyfile)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "docker"
    fake.write_text("#!/bin/sh\necho \"$@\" >> \"$(dirname \"$0\")/calls\"\n" + docker)
    fake.chmod(0o755)
    provide_timeout(bin_dir)
    env = {**os.environ, "BOXMUNGE_ROOT": str(tmp_path), "CADDY_SITES_CHECK": "true",
           "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    return tmp_path / "caddy" / "Caddyfile", env


def _run(env: dict[str, str]) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True,
                          timeout=30)


RUNNING = 'case "$1" in inspect) echo true;; esac\nexit 0\n'


def test_the_install_caddyfile_gets_the_issuer_in_place_and_caddy_reloads(tmp_path) -> None:
    caddyfile, env = _box(tmp_path, INSTALLED, RUNNING)
    inode = caddyfile.stat().st_ino
    result = _run(env)
    assert result.returncode == 0, result.stderr
    assert caddyfile.read_text() == WITH_ISSUER
    assert caddyfile.stat().st_ino == inode      # the bind mount still sees it
    calls = (tmp_path / "bin" / "calls").read_text()
    assert "caddy validate" in calls and "caddy reload" in calls
    assert _run(env).returncode == 0 and caddyfile.read_text() == WITH_ISSUER


def test_the_install_caddyfile_with_the_ui_import_gets_the_issuer(tmp_path) -> None:
    ui = "import /etc/caddy/ui-sites/*.conf\n"
    at = INSTALLED.index("import /etc/caddy/sites")
    caddyfile, env = _box(tmp_path, INSTALLED[:at] + ui + INSTALLED[at:], RUNNING)
    result = _run(env)
    assert result.returncode == 0, result.stderr
    at = WITH_ISSUER.index("import /etc/caddy/sites")
    assert caddyfile.read_text() == WITH_ISSUER[:at] + ui + WITH_ISSUER[at:]


@pytest.mark.parametrize("text", [
    "{\n    email a@example.com\n}\n\nimport /etc/caddy/sites/*.conf\nimport /etc/caddy/ui-sites/*.conf\n",
    "{\n    email a@example.com\n}\n\nimport /etc/caddy/ui-sites/*.conf\n",
], ids=["ui-import-last", "no-project-import"])
def test_other_import_shapes_are_left_alone_and_reported(tmp_path, text) -> None:
    caddyfile, env = _box(tmp_path, text, "exit 1\n")
    assert _run(env).returncode == 3 and caddyfile.read_text() == text


@pytest.mark.parametrize("text", [
    WITH_ISSUER,
    "{\n    email a@example.com\n    local_certs\n}\n\nimport /etc/caddy/sites/*.conf\n",
    "{\n    cert_issuer acme\n}\n\nimport /etc/caddy/sites/*.conf\n",
    "{\n    local_certs\n}\n\nimport /etc/caddy/sites/*.conf\n",
], ids=["already", "self-signed", "fresh", "fresh-self-signed"])
def test_a_caddyfile_naming_an_issuer_is_left_alone(tmp_path, text) -> None:
    caddyfile, env = _box(tmp_path, text, "exit 1\n")
    assert _run(env).returncode == 0 and caddyfile.read_text() == text


def test_any_other_shape_is_left_alone_and_reported(tmp_path) -> None:
    text = "{\n    email a@example.com\n    admin off\n}\n\nimport /etc/caddy/sites/*.conf\n"
    caddyfile, env = _box(tmp_path, text, "exit 1\n")
    result = _run(env)
    assert result.returncode == 3 and caddyfile.read_text() == text
    assert "Add 'cert_issuer acme' to its global options block" in result.stderr


def test_a_caddyfile_caddy_refuses_is_put_back(tmp_path) -> None:
    refuse = 'case "$1" in inspect) echo true;; exec) [ "$4" = validate ] && exit 1;; esac\n'
    caddyfile, env = _box(tmp_path, INSTALLED, refuse + "exit 0\n")
    result = _run(env)
    assert result.returncode == 1 and caddyfile.read_text() == INSTALLED
    assert "the previous Caddyfile was put back" in result.stderr
    assert "may be a site file" in result.stderr


@pytest.mark.parametrize("check", ["false", ""], ids=["refused", "unset"])
def test_a_site_file_naming_a_reserved_host_stops_the_change_and_the_reload(tmp_path, check) -> None:
    caddyfile, env = _box(tmp_path, INSTALLED, RUNNING)
    env["CADDY_SITES_CHECK"] = check
    result = _run(env)
    assert result.returncode == 1 and caddyfile.read_text() == INSTALLED
    calls = (tmp_path / "bin" / "calls").read_text()
    assert "caddy validate" not in calls and "caddy reload" not in calls
    assert ("CADDY_SITES_CHECK is not set" if not check else "Caddy was not reloaded") in result.stderr


def test_with_caddy_stopped_only_the_file_changes(tmp_path) -> None:
    caddyfile, env = _box(tmp_path, INSTALLED, "exit 1\n")
    result = _run(env)
    assert result.returncode == 0 and caddyfile.read_text() == WITH_ISSUER
    assert "loads the new Caddyfile when it starts" in result.stdout


def test_install_and_bootstrap_write_the_issuer() -> None:
    install = (REPO / "install.sh").read_text()
    assert 'bootstrap/caddy-issuer.sh"' in install
    init_host = (REPO / "bootstrap" / "init-host.sh").read_text()
    assert "\n{\n    cert_issuer acme\n}\n" in init_host
    assert "\n{\n    local_certs\n}\n" in init_host
    assert (REPO / "caddy" / "Caddyfile.template").read_text().startswith(
        "{\n    cert_issuer acme\n}\n")
    imports = "\nimport /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n"
    assert init_host.count(imports) == 2
    assert (REPO / "caddy" / "Caddyfile.template").read_text().endswith(imports)


def test_it_holds_the_caddy_config_lock(tmp_path) -> None:
    import fcntl
    caddyfile, env = _box(tmp_path, INSTALLED, "exit 1\n")
    lock = tmp_path / "state" / ".caddy.lock"
    with open(lock, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        proc = subprocess.Popen(["bash", str(SCRIPT)], env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            proc.wait(timeout=1.5)
            raise AssertionError("the script ran while the Caddy lock was held")
        except subprocess.TimeoutExpired:
            assert caddyfile.read_text() == INSTALLED
    assert proc.wait(timeout=30) == 0 and caddyfile.read_text() == WITH_ISSUER


def test_a_linked_lock_file_is_refused(tmp_path) -> None:
    caddyfile, env = _box(tmp_path, INSTALLED, "exit 1\n")
    (tmp_path / "elsewhere").write_text("")
    (tmp_path / "state" / ".caddy.lock").symlink_to(tmp_path / "elsewhere")
    result = _run(env)
    assert result.returncode != 0 and "cannot open the Caddy config lock" in result.stderr
    assert caddyfile.read_text() == INSTALLED


def test_hosts_on_zerossl_certificates_are_listed(tmp_path) -> None:
    docker = ('case "$1" in inspect) echo true;; exec) [ "$3" = ls ] && '
              'printf "example.com\\nwww.example.com\\n";; esac\nexit 0\n')
    _, env = _box(tmp_path, INSTALLED, docker)
    result = _run(env)
    assert result.returncode == 0, result.stderr
    assert "ZeroSSL certificate, which Caddy will no longer renew" in result.stdout
    assert "    example.com\n    www.example.com" in result.stdout


def test_a_wedged_docker_call_is_cut_and_refused_loudly(tmp_path) -> None:
    hang = 'case "$1" in inspect) echo true;; exec) exec sleep 30;; esac\nexit 0\n'
    caddyfile, env = _box(tmp_path, INSTALLED, hang)
    env["CADDY_ISSUER_DOCKER_TIMEOUT"] = "1"
    result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True,
                            timeout=20)
    assert result.returncode == 1
    assert "did not finish within 1s; Caddy may be wedged" in result.stderr
    assert caddyfile.read_text() == INSTALLED     # put back: nothing was validated


def test_a_wedged_inspect_leaves_the_caddyfile_unwritten(tmp_path) -> None:
    # The running check comes before the write: an inspect that never answers
    # must not leave an unvalidated Caddyfile behind.
    hang = 'case "$1" in inspect) exec sleep 30;; esac\nexit 0\n'
    caddyfile, env = _box(tmp_path, INSTALLED, hang)
    env["CADDY_ISSUER_DOCKER_TIMEOUT"] = "1"
    result = _run(env)
    assert result.returncode == 1
    assert "did not finish within 1s" in result.stderr
    assert caddyfile.read_text() == INSTALLED


def test_later_runs_keep_listing_zerossl_hosts(tmp_path) -> None:
    docker = ('case "$1" in inspect) echo true;; exec) [ "$3" = ls ] && '
              'printf "example.com\\\\n";; esac\nexit 0\n')
    _, env = _box(tmp_path, WITH_ISSUER, docker)
    result = _run(env)
    assert result.returncode == 0 and "already set" in result.stdout
    assert "ZeroSSL certificate" in result.stdout and "    example.com" in result.stdout


def test_a_running_state_timeout_leaves_the_file_unchanged(tmp_path) -> None:
    caddyfile, env = _box(tmp_path, INSTALLED, 'exec sleep 30\n')
    env["CADDY_ISSUER_DOCKER_TIMEOUT"] = "1"
    result = _run(env)
    assert result.returncode == 1
    assert "did not finish within 1s" in result.stderr
    assert caddyfile.read_text() == INSTALLED


def test_a_lock_the_caller_holds_is_free_once_the_script_ends(tmp_path) -> None:
    # The upgrade runs this with its own lock's descriptor open: nothing the
    # script started may keep that lock after it.
    import fcntl
    _, env = _box(tmp_path, INSTALLED, RUNNING)
    with open(tmp_path / "upgrade.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True,
                                text=True, timeout=30, pass_fds=(held.fileno(),))
    assert result.returncode == 0, result.stderr
    with open(tmp_path / "upgrade.lock", "w") as again:
        fcntl.flock(again, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_ctrl_c_ends_the_docker_call_and_frees_the_caddy_lock(tmp_path) -> None:
    import fcntl
    import signal
    import time
    caddyfile, env = _box(tmp_path, INSTALLED, 'touch "$0.up"; exec sleep 30\n')
    proc = subprocess.Popen(["bash", str(SCRIPT)], env=env, start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up = tmp_path / "bin" / "docker.up"
    deadline = time.monotonic() + 20
    while not up.exists():
        assert proc.poll() is None and time.monotonic() < deadline, "docker was never called"
        time.sleep(0.02)
    os.killpg(proc.pid, signal.SIGINT)      # what a terminal sends
    assert proc.wait(timeout=20) != 0
    with open(tmp_path / "state" / ".caddy.lock") as lock:
        deadline = time.monotonic() + 10    # the call may end just after the script
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.monotonic() < deadline, "the docker call still holds the lock"
                time.sleep(0.02)
    assert caddyfile.read_text() == INSTALLED
