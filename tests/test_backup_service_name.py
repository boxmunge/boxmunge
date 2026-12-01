# SPDX-License-Identifier: Apache-2.0
"""backup.service must be a service name, and a name from the manifest or
compose file is never read as an option by docker."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge.backup import BackupError, resolve_backup_service
from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.docker import compose_logs_capture, compose_up
from boxmunge.service_exec import _service_exec


@pytest.mark.parametrize("value", ["--privileged", "-u0", ["db"], ""])
def test_backup_service_must_be_a_service_name(value) -> None:
    """A release deployed before validate_manifest checked it is refused at
    backup time, before anything runs."""
    manifest = {"services": {"web": {}}, "backup": {"service": value}}
    with pytest.raises(BackupError, match="backup.service must be a compose service name"):
        resolve_backup_service(manifest)


def test_a_compose_only_backup_service_is_still_accepted() -> None:
    manifest = {"services": {"web": {}, "api": {}}, "backup": {"service": "my_db"}}
    assert resolve_backup_service(manifest) == "my_db"


def test_exec_ends_its_options_before_the_service() -> None:
    cmd = _service_exec(Path("/p"), "shop", "db")
    assert cmd[cmd.index("exec"):] == ["exec", "-T", "--", "db"]


def test_up_and_logs_end_their_options_before_service_names() -> None:
    with patch("boxmunge.docker._run") as run:
        compose_up(Path("/p"), project_name="shop", build=False, services=["db"])
        compose_logs_capture(Path("/p"), service="db", project_name="shop")
    up, logs = (c.args[0] for c in run.call_args_list)
    assert up[-2:] == ["--", "db"]
    assert logs[-2:] == ["--", "db"]


def test_deploy_refuses_a_backup_service_compose_does_not_define(paths) -> None:
    project_dir = paths.project_dir("shop")
    project_dir.mkdir(parents=True)
    compose = project_dir / "compose.yml"
    compose.write_text(yaml.safe_dump({"services": {"web": {"image": "nginx:1.27"}}}))
    with pytest.raises(ComposeSecurityError, match="backup.service names service 'db'"):
        validate_user_compose(compose, paths, project_name="shop", backup_service="db")
    validate_user_compose(compose, paths, project_name="shop", backup_service="db",
                          lenient_values=True)
    validate_user_compose(compose, paths, project_name="shop", backup_service="web")
