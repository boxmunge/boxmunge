# SPDX-License-Identifier: Apache-2.0
"""What a 0.13 box with no UI set up leaves in config/ui-state.

The 0.12.10 migration's rollback refuses over UI state but must stay open on a
box that returned from a failed 0.13 probation, so it counts any entry in
config/ui-state as UI state. A box with no UI set up must leave it empty.
"""
import os

from boxmunge.api import root_state, ui_digest


def test_a_ui_less_box_leaves_its_ui_state_directory_empty(paths, monkeypatch):
    monkeypatch.setattr(root_state, "OWNER", os.getuid())
    paths.config.chmod(0o755)
    (paths.config / "ui-state").mkdir(mode=0o700)  # install.sh makes it on every box
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: sent.append(a) or True)
    ui_digest.send_nightly(paths)  # autofix-nightly runs this as root every night
    assert os.listdir(paths.config / "ui-state") == []
    assert sent == []
    assert not (paths.config / "ui.json").exists()
