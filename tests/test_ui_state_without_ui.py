# SPDX-License-Identifier: Apache-2.0
"""What a 0.13 box with no UI set up leaves in config/ui-state.

The 0.12.8 migration's rollback refuses over UI state but must stay open on a
box that returned from a failed 0.13 probation. It ignores exactly the names
this test pins; a new root job writing there without a UI must update both.
"""
import os

from boxmunge.api import root_state, ui_digest

# What root's own jobs create without any UI: the nightly digest's lock.
UI_LESS_NAMES = {"ui-digest.lock"}


def test_a_ui_less_box_gets_only_the_digest_lock(paths, monkeypatch):
    monkeypatch.setattr(root_state, "OWNER", os.getuid())
    paths.config.chmod(0o755)
    (paths.config / "ui-state").mkdir(mode=0o700)  # install.sh makes it on every box
    sent = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: sent.append(a) or True)
    ui_digest.send_nightly(paths)  # autofix-nightly runs this as root every night
    assert set(os.listdir(paths.config / "ui-state")) == UI_LESS_NAMES
    assert sent == []
    assert not (paths.config / "ui.json").exists()
