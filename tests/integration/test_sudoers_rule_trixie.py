"""deploy's sudo rule, as sudoers_rule writes it, under a real sudo on Debian 13.

A throwaway `debian:trixie` container installs sudo, writes the rule from
scripts/boxmunge-upgrade.d/system.sh, and runs a stand-in shim as deploy. The
rule's own Defaults apply whatever the host's sudoers defaults are: with no
env_reset or secure_path there the environment is still reset and PATH fixed,
and with `Defaults:deploy setenv` caller-set variables (`sudo VAR=value`) and
`sudo -E` are still refused. Needs Docker and network access to the Debian
mirror.
"""
from __future__ import annotations

import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

REPO = Path(__file__).resolve().parents[2]
IMAGE = "debian:trixie"
SHIM = "/opt/boxmunge/bin/boxmunge-upgrade"
SECURE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

SCRIPT = f"""set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq sudo >/dev/null
useradd -m deploy
mkdir -p /opt/boxmunge/bin
printf '#!/bin/bash\\necho "RAN PATH=$PATH FOO=${{FOO-unset}} BASH_ENV=${{BASH_ENV-unset}}"\\n' > {SHIM}
chmod 755 {SHIM}
BIN_DIR=/opt/boxmunge/bin
source /system.sh
sudoers_rule > /etc/sudoers.d/boxmunge-deploy
chmod 0440 /etc/sudoers.d/boxmunge-deploy
visudo -cf /etc/sudoers.d/boxmunge-deploy && visudo -c >/dev/null && echo VISUDO_OK
as_deploy() {{ echo "== $1"; su deploy -s /bin/bash -c "$2" 2>&1 || true; }}
as_deploy stock "export FOO=x PATH=/caller/bin:\\$PATH; sudo -n {SHIM} auto"
as_deploy force-target "sudo -n {SHIM} force-target 1.2.3"
sed -i -e 's/^Defaults\\s*env_reset/Defaults !env_reset/' -e '/secure_path/d' /etc/sudoers
as_deploy host-defaults-off "export FOO=x PATH=/caller/bin:\\$PATH; sudo -n {SHIM} auto"
echo 'Defaults:deploy setenv' > /etc/sudoers.d/zz-setenv
chmod 0440 /etc/sudoers.d/zz-setenv
visudo -c >/dev/null
as_deploy setenv-vars "sudo -n PATH=/caller/bin BASH_ENV=/tmp/x {SHIM} auto"
as_deploy setenv-E "export FOO=x BASH_ENV=/tmp/x PATH=/caller/bin:\\$PATH; sudo -n -E {SHIM} auto"
echo "== list"
sudo -l -U deploy
"""


def _sections(out: str) -> dict[str, str]:
    parts: dict[str, str] = {}
    name = "head"
    for line in out.splitlines():
        if line.startswith("== "):
            name = line[3:]
            parts[name] = ""
        else:
            parts[name] = parts.get(name, "") + line + "\n"
    return parts


def test_the_rule_keeps_its_own_environment_whatever_the_host_defaults() -> None:
    result = subprocess.run(
        ["docker", "run", "--rm", "--name", f"bmtest-sudoers-{uuid.uuid4().hex[:10]}",
         "-v", f"{REPO / 'scripts' / 'boxmunge-upgrade.d' / 'system.sh'}:/system.sh:ro",
         IMAGE, "bash", "-c", SCRIPT],
        capture_output=True, text=True, timeout=600, check=False)
    out = result.stdout + result.stderr
    assert result.returncode == 0 and "VISUDO_OK" in out, out
    s = _sections(result.stdout)
    clean = f"RAN PATH={SECURE_PATH} FOO=unset BASH_ENV=unset"
    assert s["stock"].strip() == clean, out
    assert "RAN" not in s["force-target"], out
    # /etc/sudoers without env_reset or secure_path: the rule's own still apply.
    assert s["host-defaults-off"].strip() == clean, out
    # Defaults:deploy setenv: !setenv refuses caller-set variables and -E.
    assert "RAN" not in s["setenv-vars"] and "not allowed to set" in s["setenv-vars"], out
    assert "RAN" not in s["setenv-E"] and "not allowed to preserve" in s["setenv-E"], out
    assert "env_reset, !setenv, secure_path=" in s["list"], out
