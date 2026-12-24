# SPDX-License-Identifier: Apache-2.0
"""The one-time prune of the daemon builder's cache (old_build_cache)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from boxmunge import old_build_cache
from boxmunge.commands import container_update_cmd
from boxmunge.docker_run import DockerError
from boxmunge.old_build_cache import prune_old_build_cache
from boxmunge.root_record import RecordError

NOW = datetime(2026, 12, 23, 3, tzinfo=timezone.utc)
DAY = timedelta(days=1)


@pytest.fixture
def prunes(monkeypatch):
    calls = SimpleNamespace(argv=[], error=None, du_error=None,
                            du="ID\tRECLAIMABLE\nReclaimable:\t1GB\nTotal:\t3.2GB\n", out="ID\tRECLAIMABLE\nabc\ttrue\nTotal:\t12.5GB\n")

    def run(cmd, **_kw):
        calls.argv.append(cmd)
        if cmd[2] == "du":
            if calls.du_error:
                raise calls.du_error
            return SimpleNamespace(stdout=calls.du)
        if calls.error:
            raise calls.error
        return SimpleNamespace(stdout=calls.out)
    monkeypatch.setattr(old_build_cache, "run", run)
    return calls


def test_only_the_daemon_builder_s_week_old_records_go(paths, prunes):
    said = prune_old_build_cache(paths, now=NOW)
    assert prunes.argv == [["docker", "buildx", "prune", "--builder", "default", "--force",
                            "--filter", "until=168h"]]
    assert "freed 12.5GB" in said


def test_it_runs_nightly_for_a_week_then_never_again(paths, prunes):
    said = [prune_old_build_cache(paths, now=NOW + n * DAY) for n in range(12)]
    assert len(prunes.argv) == 9   # eight prunes and the last night's look at what is left
    assert "done" in said[7] and "still holds 3.2GB" in said[7] and "done" not in said[6] and said[8:] == [None] * 4


@pytest.mark.parametrize("fail, text", [("error", "daemon is down"), ("empty", "")])
def test_the_last_night_is_done_though_what_is_left_cannot_be_read(paths, prunes, fail, text):
    prune_old_build_cache(paths, now=NOW)
    if fail == "error":
        prunes.du_error = DockerError(text)
    else:
        prunes.du = ""
    said = prune_old_build_cache(paths, now=NOW + 7 * DAY)
    assert "done" in said and "the amount left could not be read" in said
    assert prune_old_build_cache(paths, now=NOW + 8 * DAY) is None


def test_a_failed_prune_is_not_done(paths, prunes):
    prune_old_build_cache(paths, now=NOW)
    prunes.error = DockerError("daemon is down")
    with pytest.raises(DockerError):
        prune_old_build_cache(paths, now=NOW + 7 * DAY)
    prunes.error = None
    assert "done" in prune_old_build_cache(paths, now=NOW + 8 * DAY)


def test_an_unusable_record_prunes_nothing(paths, prunes):
    prune_old_build_cache(paths, now=NOW)
    (paths.upgrade_root / old_build_cache.RECORD).write_text('{"first_night": 3}')
    with pytest.raises(RecordError, match="first_night"):
        prune_old_build_cache(paths, now=NOW)
    assert len(prunes.argv) == 1


def test_output_without_a_total_is_said(paths, prunes):
    prunes.out = ""
    assert "did not report" in prune_old_build_cache(paths, now=NOW)


@pytest.mark.parametrize("kwargs, tidies", [({}, 1), ({"dry_run": True}, 0), ({"only": "app"}, 0)])
def test_the_nightly_run_tidies_and_survives_a_failure(paths, monkeypatch, capsys, kwargs, tidies):
    calls = []

    def fail(_paths):
        calls.append(1)
        raise DockerError("daemon is down")
    monkeypatch.setattr(container_update_cmd, "prune_old_build_cache", fail)
    monkeypatch.setattr(container_update_cmd, "_update_all", lambda *a, **k: 0)
    monkeypatch.setattr(container_update_cmd, "nightly_digest", lambda *a, **k: None)
    monkeypatch.setattr(container_update_cmd, "_send_trust_notices", lambda paths: None)
    assert container_update_cmd.run_container_update(paths, **kwargs) == 0
    assert len(calls) == tidies
    assert ("daemon is down" in capsys.readouterr().err) == bool(tidies)


def test_the_tidy_runs_after_the_updates_and_after_a_failed_one(paths, monkeypatch):
    order = []

    def update(*_a, **_k):
        order.append("update")
        raise RuntimeError("update failed")
    monkeypatch.setattr(container_update_cmd, "prune_old_build_cache",
                        lambda _p: order.append("tidy"))
    monkeypatch.setattr(container_update_cmd, "remove_unused", lambda _p: None)
    monkeypatch.setattr(container_update_cmd, "_update_all", update)
    monkeypatch.setattr(container_update_cmd, "_send_trust_notices", lambda paths: None)
    with pytest.raises(RuntimeError, match="update failed"):
        container_update_cmd.run_container_update(paths)
    assert order == ["update", "tidy"]


@pytest.mark.parametrize("error, tidies", [(RuntimeError("boom"), 1), (KeyboardInterrupt(), 0),
                                           (SystemExit(1), 0)])
def test_an_abort_starts_no_tidy_but_a_failure_still_gets_one(paths, monkeypatch, error, tidies):
    calls = []

    def update(*_a, **_k):
        raise error
    monkeypatch.setattr(container_update_cmd, "prune_old_build_cache", lambda _p: calls.append(1))
    monkeypatch.setattr(container_update_cmd, "remove_unused", lambda _p: None)
    monkeypatch.setattr(container_update_cmd, "_update_all", update)
    monkeypatch.setattr(container_update_cmd, "_send_trust_notices", lambda paths: None)
    with pytest.raises(type(error)):
        container_update_cmd.run_container_update(paths)
    assert len(calls) == tidies
