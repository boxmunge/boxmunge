# SPDX-License-Identifier: Apache-2.0
"""A fresh install asks for no email address. init-host.sh still accepts
--email, which older CLIs and the documented one-liner pass, warns once and
ignores it; the boxmunge.yml and Caddyfile it writes hold no address, and
that boxmunge.yml loads."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from boxmunge.config import load_config
from boxmunge.paths import BoxPaths

REPO = Path(__file__).resolve().parents[1]
INIT_HOST = (REPO / "bootstrap" / "init-host.sh").read_text()
WARNING = "--email is deprecated and its value was ignored"


def _parse(*argv: str) -> subprocess.CompletedProcess:
    """init-host.sh's defaults and argument loop alone, then its variables."""
    defaults = INIT_HOST[INIT_HOST.index('BOXMUNGE_ROOT="/opt/boxmunge"'):
                         INIT_HOST.index("MANAGE_SWAP=true") + len("MANAGE_SWAP=true")]
    start = INIT_HOST.index("while [[ $# -gt 0 ]]; do")
    loop = INIT_HOST[start:INIT_HOST.index("\ndone\n", start) + len("\ndone\n")]
    script = (f"set -euo pipefail\n{defaults}\n{loop}\n"
              "declare -p HOSTNAME_ARG SSH_KEY SSH_PORT SELF_SIGNED_TLS\n")
    return subprocess.run(["bash", "-c", script, "init-host.sh", *argv],
                          capture_output=True, text=True, timeout=30)


def test_email_is_not_needed() -> None:
    result = _parse("--hostname", "box.example.com", "--ssh-key", "ssh-ed25519 AAAA")
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert 'HOSTNAME_ARG="box.example.com"' in result.stdout
    assert "--email is required" not in INIT_HOST


def test_email_is_accepted_ignored_and_warned_about_once() -> None:
    result = _parse("--hostname", "box.example.com", "--email", "a@example.com",
                    "--ssh-key", "ssh-ed25519 AAAA", "--email", "b@example.com",
                    "--self-signed-tls")
    assert result.returncode == 0, result.stderr
    assert result.stderr.count(WARNING) == 1
    assert "no longer needs an email address" in result.stderr
    assert 'SSH_KEY="ssh-ed25519 AAAA"' in result.stdout
    assert 'SELF_SIGNED_TLS="true"' in result.stdout
    assert "example.com" not in result.stdout.replace("box.example.com", "")


def test_an_unknown_argument_is_still_refused_without_mentioning_email() -> None:
    result = _parse("--hostnme", "x")
    assert result.returncode == 1 and "Unknown argument: --hostnme" in result.stderr
    assert "--email" not in result.stderr


def _heredoc(opening: str) -> str:
    start = INIT_HOST.index(opening) + len(opening)
    return INIT_HOST[start:INIT_HOST.index("\nEOF\n", start) + 1]


@pytest.mark.parametrize("opening,issuer", [
    ('if [ "$SELF_SIGNED_TLS" = "true" ]; then\ncat > "${BOXMUNGE_ROOT}/caddy/Caddyfile" <<EOF\n',
     "local_certs"),
    ('else\ncat > "${BOXMUNGE_ROOT}/caddy/Caddyfile" <<EOF\n', "cert_issuer acme"),
], ids=["self-signed", "lets-encrypt"])
def test_the_fresh_caddyfile_has_no_email(opening: str, issuer: str) -> None:
    assert _heredoc(opening) == (f"{{\n    {issuer}\n}}\n\n"
                                   "import /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n")


def test_the_fresh_boxmunge_yml_has_no_email_and_loads(tmp_path: Path) -> None:
    body = _heredoc('cat > "${BOXMUNGE_ROOT}/config/boxmunge.yml" <<EOF\n')
    assert not re.search(r"(?i)email", body)
    rendered = subprocess.run(
        ["bash", "-c", f"cat <<EOF\n{body}EOF\n"], check=True, capture_output=True, text=True,
        env={"HOSTNAME_ARG": "box.example.com", "SSH_PORT": "922", "REBOOT_WINDOW": "04:00",
             "DOCKER_PATCHING": "window", "ACCEPT_UNPATCHED_DOCKER": "false",
             "VERSION_CHECK": "true", "MANAGE_SWAP": "true", "PATH": "/usr/bin:/bin"},
        timeout=30).stdout
    paths = BoxPaths(root=tmp_path)
    paths.config.mkdir(parents=True)
    paths.config_file.write_text(rendered)
    config = load_config(paths, strict=True)
    assert config["hostname"] == "box.example.com" and "admin_email" not in config


@pytest.mark.parametrize("script", ["install.sh", "bootstrap/init-host.sh",
                                    "scripts/build-installer.sh"])
def test_no_usage_line_asks_for_an_email(script: str) -> None:
    text = (REPO / script).read_text()
    usage = [line for line in text.splitlines() if "--hostname" in line and "--ssh-key" in line]
    assert usage, f"{script}: no usage line found"
    assert not any("--email" in line for line in usage)
