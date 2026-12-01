"""project-delete removes the project's state kept outside its directory:
a project made again under the name must not inherit image pins, strict's
fix deadlines or a refused-start alert throttle."""
from __future__ import annotations

from unittest.mock import patch

from boxmunge.commands.project_delete_cmd import delete_locked
from boxmunge.start_alerts import record_path
from tests.stage_helpers import prod_and_stage


def test_delete_removes_pins_fix_deadlines_and_the_start_alert_throttle(
        paths, fake_containers) -> None:
    prod_and_stage(paths)
    left = [paths.project_image_pins("myapp"), paths.project_fix_grace("myapp"),
            record_path(paths, "myapp")]
    for path in left:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    with patch("boxmunge.commands.project_delete_cmd.compose_down"), \
            patch("boxmunge.commands.project_delete_cmd.caddy_reload"):
        assert delete_locked("myapp", paths, force=False) == 0
    assert [p for p in left if p.exists()] == []


def test_delete_removes_autofix_records_and_marker(paths, fake_containers) -> None:
    prod_and_stage(paths)
    left = [paths.project_autofix_records("myapp"), paths.project_autofix_marker("myapp"),
            paths.project_autofix_queue("myapp"), paths.project_autofix_journal("myapp"),
            paths.project_autofix_failed("myapp")]
    for path in left:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    with patch("boxmunge.commands.project_delete_cmd.compose_down"), \
            patch("boxmunge.commands.project_delete_cmd.caddy_reload"):
        assert delete_locked("myapp", paths, force=False) == 0
    assert [p for p in left if p.exists()] == []


def test_project_delete_removes_ledger_and_decisions(paths, fake_containers) -> None:
    """And a container update's in-progress record: a project made again
    under the name inherits no approvals, pins, trust or interrupted update."""
    prod_and_stage(paths)
    left = [paths.supply_chain_ledger("myapp"), paths.supply_chain_decisions("myapp"),
            paths.supply_chain_inflight("myapp")]
    kept = [paths.supply_chain_ledger("caddy"), paths.supply_chain_decisions(None),
            paths.supply_chain_ledger("other")]
    for path in left + kept:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    with patch("boxmunge.commands.project_delete_cmd.compose_down"), \
            patch("boxmunge.commands.project_delete_cmd.caddy_reload"):
        assert delete_locked("myapp", paths, force=False) == 0
    assert [p for p in left if p.exists()] == []
    assert all(p.exists() for p in kept)
    # The lock files stay, as the project lock file does.
    assert paths.supply_chain_ledger_lock("myapp").exists()
    assert paths.supply_chain_govern("myapp").exists()


def test_supply_chain_state_goes_under_its_locks(paths, monkeypatch) -> None:
    """Decisions under the decision-write lock, then the ledger and the
    in-progress record under the ledger lock: the writers' lock order."""
    from contextlib import contextmanager

    from boxmunge.supply_chain import forget
    events: list[str] = []

    @contextmanager
    def lock(path):
        events.append(f"lock {path.name}")
        yield
        events.append(f"unlock {path.name}")
    monkeypatch.setattr(forget, "write_lock", lock)
    for path in (paths.supply_chain_ledger("myapp"), paths.supply_chain_decisions("myapp"),
                 paths.supply_chain_inflight("myapp")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
    real_unlink = forget.unlink_nofollow

    def unlink(path, *, missing_ok=False):
        events.append(f"rm {path.parent.name}/{path.name}")
        real_unlink(path, missing_ok=missing_ok)
    monkeypatch.setattr(forget, "unlink_nofollow", unlink)
    forget.forget_supply_chain(paths, "myapp")
    assert events == ["lock myapp.lock", "rm decisions/myapp.json",
                      "lock myapp.ledger.lock", "rm ledger/myapp.json",
                      "rm inflight/myapp.json", "unlock myapp.ledger.lock",
                      "unlock myapp.lock"]


def test_a_project_with_no_supply_chain_state_gets_no_lock_files(paths) -> None:
    from boxmunge.supply_chain.forget import forget_supply_chain
    forget_supply_chain(paths, "myapp")
    assert not paths.supply_chain_ledger_lock("myapp").exists()
    assert not paths.supply_chain_govern("myapp").exists()
