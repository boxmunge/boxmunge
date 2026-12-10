# SPDX-License-Identifier: Apache-2.0
"""The left-open message keeps one full stop when its reason ends in one
(every DockerError message does): a 0.12.8 rehearsal showed "to make it..".
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from boxmunge.commands import deploy_tree


@pytest.mark.parametrize("why", ["building its images failed: Cannot start: run install.sh.",
                                 "the pre-deploy hook failed"])
def test_the_reason_ends_with_one_full_stop(why: str, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(deploy_tree, "options_text", lambda *a, **k: "rerun it")
    monkeypatch.setattr(deploy_tree, "rollback_refused", lambda *a: None)
    monkeypatch.setattr(deploy_tree, "log_error", lambda *a, **k: None)
    txn = SimpleNamespace(phase="installed")
    req = SimpleNamespace(ref="app-1", component="deploy:app")
    assert deploy_tree.report_left_open("app", None, txn, req, why) == 1  # type: ignore[arg-type]
    err = capsys.readouterr().err
    assert ".." not in err
    assert f"{why.removesuffix('.')}. This attempt did not start" in err
