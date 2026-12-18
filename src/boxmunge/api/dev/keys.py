# SPDX-License-Identifier: Apache-2.0
"""Signing keys for local listeners in a marked developer fixture only."""
import os

from boxmunge.api.dev.fixture import require_fixture
from boxmunge.app_keys import AppKeys
from boxmunge.paths import validate_project_name


class FixtureKeys(AppKeys):
    def __init__(self, paths):
        require_fixture(paths.root)
        if not 1 <= os.getuid() < 65536 or not 0 <= os.getgid() < 65536:
            raise ValueError("Fixture controls need a non-root local account with UID/GID below 65536. "
                             "Run the dev API as that account; no Docker remapping is needed.")
        super().__init__(paths, owner=os.getuid(), runtime=paths.root / "dev/run/apps")

    def _validate_provision(self, project, uid, gid, offset):
        # Local listeners have no container namespace; their keys bind the
        # current account directly. Installed AppKeys always verifies remapping.
        require_fixture(self.paths.root)
        validate_project_name(project, paths=self.paths)
        if (os.geteuid() != self.owner or self.owner != os.getuid()
                or type(uid) is not int or type(gid) is not int
                or (uid, gid) != (os.getuid(), os.getgid())
                or type(offset) is not int or offset != 0):
            raise ValueError("Fixture keys require the current local UID/GID and offset zero. "
                             "Restart the dev API as the account running your local app.")
