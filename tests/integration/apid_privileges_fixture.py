# SPDX-License-Identifier: Apache-2.0
"""Access state used by the real mapped-peer identity check."""
import json

import yaml

from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_snapshot import publish


def setup_access(paths):
    registration = paths.config / "plugins.yml"
    registration.write_text(yaml.safe_dump({"version": 1, "plugins": {
        "dashboard": {"revision": "one", "host": "ui.example.com", "uid": 62000,
                      "grant": {"myapp": "observe", "other": "operate"}}}}))
    registration.chmod(0o600)
    BoxConsent.create_empty(paths)
    (paths.state / "projects.txt").write_text("myapp\nother\n")
    paths.deploy_state.mkdir(parents=True, exist_ok=True)
    for project, tier in (("myapp", "manage"), ("other", "observe")):
        directory = paths.project_dir(project)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "manifest.yml").write_text(yaml.safe_dump({
            "schema_version": 2, "project": project, "source": "bundle",
            "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "hosts": [f"{project}.example.com"],
            "services": {"web": {"port": 3000, "routes": [{"path": "/"}], "smoke": "smoke.sh"}},
            "plugins": {"allow": {"dashboard": tier}}}))
        paths.project_deploy_state(project).write_text(json.dumps({
            "current_ref": "release-one", "deployed_at": "2026-12-14T00:00:00Z"}))
        publish(paths, project)
