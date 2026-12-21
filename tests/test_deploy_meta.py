# SPDX-License-Identifier: Apache-2.0
"""What a release records about how it came to run (deploy_meta), and how it loads."""
import time
from unittest.mock import patch

import pytest

from boxmunge import deploy_meta
from boxmunge.api.schema import validate
from boxmunge.commands.deploy_steps import record_deploy_state
from boxmunge.git_slot import GitRefError
from boxmunge.paths import BoxPaths
from boxmunge.state import read_state, write_state
from boxmunge.supply_chain.release_digests import ReleaseDigests

NO_DIGESTS = ReleaseDigests({}, {})
SHA = "a" * 40


def _record(paths, ref, meta=None):
    record_deploy_state(paths, "shop", ref, None, digests=NO_DIGESTS, component="deploy", meta=meta)


def test_build_names_who_asked_and_how_it_went() -> None:
    with deploy_meta.attributed("agent:mcp(claude)"):
        meta = deploy_meta.build("deploy", 0, time.monotonic() - 12)
    assert meta == {"by": "agent:mcp(claude)", "via": "deploy", "outcome": "deployed",
                    "duration_s": 12, "change": None, "commit": None}


def test_unattributed_failed_and_untimed() -> None:
    meta = deploy_meta.build("rollback", 1, None)
    assert meta["by"] is None and meta["via"] == "rollback" and meta["outcome"] == "failed"
    assert meta["duration_s"] is None


def test_attribution_ends_with_the_block() -> None:
    with deploy_meta.attributed("operator:ssh"):
        pass
    assert deploy_meta.build("deploy", 0, time.monotonic())["by"] is None


def test_bundle_release_has_no_commit(paths: BoxPaths) -> None:
    assert deploy_meta.commit_info(paths, "shop", "shop-2026-12-18T220237", "deploy") == (None, None)


def test_git_release_records_commit_and_subject(paths: BoxPaths) -> None:
    (paths.project_dir("shop") / "repo").mkdir(parents=True)
    with patch("boxmunge.deploy_meta.commit_subject", return_value="Fix VAT"):
        info = deploy_meta.commit_info(paths, "shop", SHA, "deploy")
    assert info == (SHA, "Fix VAT")
    assert deploy_meta.build("deploy", 0, None, info)["change"] == "Fix VAT"


@pytest.mark.parametrize("error", [GitRefError("boom"), OSError("spawn failed")])
def test_unreadable_subject_keeps_the_commit_and_warns(paths: BoxPaths, error) -> None:
    (paths.project_dir("shop") / "repo").mkdir(parents=True)
    with patch("boxmunge.deploy_meta.commit_subject", side_effect=error), \
            patch("boxmunge.deploy_meta.log_warning") as warn:
        assert deploy_meta.commit_info(paths, "shop", SHA, "deploy") == (SHA, None)
    warn.assert_called_once()


def test_a_failing_subject_read_still_records_the_switch(paths: BoxPaths) -> None:
    """The subject is read before the switch, so the recording in replace_release's finally runs no git."""
    from boxmunge.commands import deploy
    (paths.project_dir("shop") / "repo").mkdir(parents=True)
    state_path = paths.project_deploy_state("shop")
    with patch("boxmunge.deploy_meta.commit_subject", side_effect=OSError("spawn failed")), \
            patch.object(deploy, "_start", return_value=True), patch.object(deploy, "_verify", return_value=0), \
            patch.object(deploy, "update_consent_snapshot"), patch.object(deploy, "print_project_name_reuse_notices"), \
            patch.object(deploy, "warn_unstable_admin"), patch("boxmunge.webhooks.webhook_safe"):
        rc = deploy.replace_release("shop", paths, {}, SHA, None, digests=NO_DIGESTS)
    assert rc == 0
    state = read_state(state_path)
    assert state["current_ref"] == SHA and state["meta"]["commit"] == SHA and state["meta"]["change"] is None


def test_an_unattributed_record_of_the_same_release_keeps_who_began_it(paths: BoxPaths) -> None:
    began = {"by": "agent:mcp(claude)", "via": "promote", "outcome": "failed", "duration_s": 3, "change": None, "commit": None}
    _record(paths, "r1", began)
    _record(paths, "r1", {**began, "by": None, "via": "deploy", "outcome": "deployed"})
    meta = read_state(paths.project_deploy_state("shop"))["meta"]
    assert meta["by"] == "agent:mcp(claude)" and meta["via"] == "promote" and meta["outcome"] == "deployed"


def test_an_attributed_record_of_the_same_release_replaces_it(paths: BoxPaths) -> None:
    began = {"by": "agent:mcp(claude)", "via": "promote", "outcome": "deployed", "duration_s": 3, "change": None, "commit": None}
    _record(paths, "r1", began)
    _record(paths, "r1", {**began, "by": "timer:boxmunge-container-update", "via": "rebuild-bases"})
    meta = read_state(paths.project_deploy_state("shop"))["meta"]
    assert meta["by"] == "timer:boxmunge-container-update" and meta["via"] == "rebuild-bases"


def test_meta_moves_into_history_with_its_release(paths: BoxPaths) -> None:
    first = {"by": None, "via": "deploy", "outcome": "deployed", "duration_s": 3, "change": None, "commit": None}
    _record(paths, "r1", first)
    _record(paths, "r2", {**first, "outcome": "failed"})
    state = read_state(paths.project_deploy_state("shop"))
    assert state["meta"]["outcome"] == "failed"
    assert state["history"][0]["ref"] == "r1" and state["history"][0]["meta"] == first


def test_old_records_without_meta_still_load_and_push(paths: BoxPaths) -> None:
    write_state(paths.project_deploy_state("shop"), {
        "current_ref": "r0", "deployed_at": "2026-12-01T00:00:00+00:00",
        "history": [{"ref": "r_1", "deployed_at": "2026-11-01T00:00:00+00:00", "snapshot": ""}]})
    _record(paths, "r1")
    state = read_state(paths.project_deploy_state("shop"))
    assert state["history"][0]["meta"] is None and state["meta"] is None
    assert state["history"][1].get("meta") is None


@pytest.mark.parametrize("meta", [None, {"by": "operator:ssh", "via": "deploy", "outcome": "deployed",
                                        "duration_s": None, "change": "x", "commit": SHA}])
def test_view_matches_the_schema(meta) -> None:
    from boxmunge.api.actions.project import RELEASE_META
    from boxmunge.api.schema import nullable
    shown = deploy_meta.view(meta)
    assert validate(nullable(RELEASE_META), shown) in ([], None)


def test_view_of_an_old_record_is_null() -> None:
    assert deploy_meta.view(None) is None


def test_attribution_helpers_use_the_principal_ids() -> None:
    def who():
        return deploy_meta._BY.get()
    with deploy_meta.agent():
        assert who() == "agent:mcp(mcp-serve)"
    with deploy_meta.automatic("boxmunge-container-update"):
        assert who() == "timer:boxmunge-container-update"
    with patch("boxmunge.deploy_meta.running_as_root", return_value=False), deploy_meta.owner():
        assert who() == "operator:ssh"
    with patch("boxmunge.deploy_meta.running_as_root", return_value=True), deploy_meta.owner():
        assert who() == "operator:supervisor"
    assert who() is None


def test_cli_and_tui_deploys_are_attributed_to_the_owner(paths: BoxPaths) -> None:
    from boxmunge.tui import actions
    seen = []
    with patch("boxmunge.commands.deploy.run_deploy", lambda *a, **k: seen.append(deploy_meta._BY.get()) or 0):
        actions._handlers("shop", paths)["deploy"]()
    assert seen and seen[0].startswith("operator:")


def test_mcp_deploy_is_attributed_to_the_agent() -> None:
    from boxmunge import mcp_tools
    seen = []
    mcp_tools._as_agent(lambda: seen.append(deploy_meta._BY.get()) or 0)
    assert seen == ["agent:mcp(mcp-serve)"]


def test_ids_match_the_api_principal_forms() -> None:
    from boxmunge.api.principal import Principal, Tier
    with deploy_meta.agent("x"):
        assert deploy_meta._BY.get() == Principal.agent("x").id
    with deploy_meta.automatic("boxmunge-auto-update"):
        assert deploy_meta._BY.get() == Principal.timer("boxmunge-auto-update", Tier.OPERATE).id
    with patch("boxmunge.deploy_meta.running_as_root", return_value=False), deploy_meta.owner():
        assert deploy_meta._BY.get() == Principal.operator("ssh").id


def test_first_deploy_is_stamped_once_and_an_older_project_stays_without_it(paths: BoxPaths) -> None:
    state_path = paths.project_deploy_state("shop")
    _record(paths, "r1")
    first = read_state(state_path)["first_deployed_at"]
    _record(paths, "r2")
    assert read_state(state_path)["first_deployed_at"] == first
    write_state(state_path, {"current_ref": "old"})      # deployed before the field existed
    _record(paths, "r3")
    assert "first_deployed_at" not in read_state(state_path)
