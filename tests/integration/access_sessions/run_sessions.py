# SPDX-License-Identifier: Apache-2.0
"""Run as real root by test_session_as_deploy.py.

Root writes the access file and its revocations as a box holds them; the real
deploy account then runs a shell command, an upload and an MCP call with the
owner's key and with a project's key. Prints one JSON line: what each of them
answered in each state of the files.
"""
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

from boxmunge.paths import BoxPaths
from tests.access_helpers import AGENT_KEY, PLUGIN_GRANT, make_key, put_access

AS_DEPLOY = """
import sys
if sys.argv[1] == "mcp":
    from boxmunge.mcp_server import call_tool
    result = call_tool("validate", {"project": "shop"})
    print("\\n".join(result["messages"]))
    sys.exit(result["exit_code"])
from boxmunge.shell import run_command
sys.exit(run_command(*{"shell": ("validate", ["shop"]), "upload": ("scp", ["-t", "."])}[sys.argv[1]]))
"""

subprocess.run(["useradd", "--create-home", "deploy"], check=True)
deploy = pwd.getpwnam("deploy")
paths = BoxPaths()
paths.config.mkdir(parents=True)
for directory in (paths.root / "logs", paths.root / "inbox"):
    directory.mkdir()
    os.chown(directory, deploy.pw_uid, deploy.pw_gid)
# What the shell starts once it lets a command or an upload through.
for program, script in (("/usr/local/bin/boxmunge-server", 'echo RAN "$@"'), ("/usr/bin/scp", "echo RAN scp")):
    Path(program).write_text(f"#!/bin/sh\n{script}\n")
    Path(program).chmod(0o755)
KEYS = {"owner": make_key(1), "project": make_key(2)}
for who, key in KEYS.items():
    auth = Path(f"/home/deploy/{who}.auth")  # as sshd writes it with ExposeAuthInfo
    auth.write_text(f"publickey {key.line}\n")
    auth.chmod(0o600)
    os.chown(auth, deploy.pw_uid, deploy.pw_gid)


def answers() -> dict:
    seen = {}
    for who in KEYS:
        for kind in ("shell", "upload", "mcp"):
            result = subprocess.run(
                [sys.executable, "-c", AS_DEPLOY, kind], capture_output=True, text=True, timeout=60,
                stdin=subprocess.DEVNULL, user="deploy", group="deploy", extra_groups=[], cwd="/home/deploy",
                env={"HOME": "/home/deploy", "USER": "deploy", "PATH": "/usr/local/bin:/usr/bin:/bin",
                     "PYTHONPATH": os.environ["PYTHONPATH"], "SSH_USER_AUTH": f"/home/deploy/{who}.auth"})
            seen[f"{who} {kind}"] = [result.returncode, result.stdout + result.stderr]
    return seen


OTHER = {"kind": "grant", "id": PLUGIN_GRANT}  # a revocation that is not about either key
put_access(paths, None, OTHER)
report = {"in force": answers()}
paths.access_tombstones.chmod(0o600)
report["unreadable"] = answers()
paths.access_tombstones.chmod(0o644)
report["readable again"] = answers()
put_access(paths, None, OTHER, {"kind": "credential", "id": AGENT_KEY})
report["revoked"] = answers()
print(json.dumps(report))
