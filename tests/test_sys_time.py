# SPDX-License-Identifier: Apache-2.0
"""Host-clock capability grants require an explicit profile decision."""
from unittest.mock import Mock, patch

import pytest
import yaml

from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.manifest import validate_manifest
from tests.test_manifest_value_checks import _manifest


@pytest.mark.parametrize("cap", ["SYS_TIME", "sys_time", "CAP_SYS_TIME", " cap_sys_time "])
def test_compose_host_clock_grants_require_profile_off(paths, tmp_path, cap):
    compose = tmp_path / "compose.yml"
    compose.write_text(yaml.safe_dump({"services": {"worker": {"cap_add": [cap]}}}))
    with pytest.raises(ComposeSecurityError, match="cap_add") as refused:
        validate_user_compose(compose, paths, project_name="shop")
    assert "remove it" in str(refused.value)
    tolerated = []
    validate_user_compose(compose, paths, project_name="shop",
                          lenient_values=True, tolerated=tolerated)
    assert len(tolerated) == 1 and cap in tolerated[0]
    validate_user_compose(compose, paths, project_name="shop", off_services={"worker"})


@pytest.mark.parametrize("location", ["project", "service"])
def test_manifest_host_clock_grants_are_refused_at_deploy_and_warn_when_installed(location):
    manifest = _manifest()
    block = manifest if location == "project" else manifest["services"]["web"]
    block["security"] = {"cap_add": ["SYS_TIME"]}
    errors, _ = validate_manifest(manifest, "shop")
    assert len(errors) == 1 and "cap_add 'SYS_TIME'" in errors[0]
    assert "Remove it" in errors[0]
    tolerated = []
    errors, warnings = validate_manifest(manifest, "shop", lenient_values=True,
                                         tolerated=tolerated)
    assert errors == []
    assert len(tolerated) == 1 and tolerated[0] in warnings


@pytest.mark.parametrize("caps", [["SYS_TIME", "SYS_ADMIN"], ["SYS_TIME", "bogus"],
                                 ["SYS_TIME", "cap_sys_time"], ["SYS_TIME", 3]])
def test_installed_host_clock_grant_does_not_relax_other_manifest_checks(caps):
    errors, _ = validate_manifest(_manifest(security={"cap_add": caps}), "shop",
                                  lenient_values=True)
    assert errors


def test_installed_host_clock_grant_does_not_relax_other_compose_checks(paths, tmp_path):
    compose = tmp_path / "compose.yml"
    compose.write_text(yaml.safe_dump({"services": {"worker": {
        "cap_add": ["SYS_TIME", "SYS_ADMIN"]}}}))
    with pytest.raises(ComposeSecurityError, match="SYS_ADMIN"):
        validate_user_compose(compose, paths, project_name="shop", lenient_values=True)


def test_manifest_host_clock_drop_is_accepted():
    errors, _ = validate_manifest(_manifest(security={"cap_drop": ["SYS_TIME"]}), "shop")
    assert errors == []


@pytest.mark.parametrize("location", ["compose", "project", "service"])
def test_installed_release_starts_alerts_and_regenerates_until_next_deploy(
        paths, monkeypatch, location):
    from boxmunge import installed_config_alert
    from boxmunge.compose_guard import ComposeRefused, check_start
    from boxmunge.compose import generate_compose_override
    from tests.deploy_helpers import mark_deployed
    from tests.test_proxy_names import _box, _start, _model, _on_proxy

    tree = _box(paths)
    manifest = yaml.safe_load((tree / "manifest.yml").read_text())
    compose = yaml.safe_load((tree / "compose.yml").read_text())
    if location == "compose":
        compose["services"]["side"]["cap_add"] = ["CAP_SYS_TIME"]
    else:
        block = manifest if location == "project" else manifest["services"].setdefault(
            "side", {"internal": True})
        block["security"] = {"cap_add": ["SYS_TIME"]}
    (tree / "manifest.yml").write_text(yaml.safe_dump(manifest))
    (tree / "compose.yml").write_text(yaml.safe_dump(compose))
    mark_deployed(paths, "shop")
    model = _model(web=_on_proxy("shop-web"), side={"cap_add": ["SYS_TIME"]})
    errors = Mock()
    monkeypatch.setattr(installed_config_alert, "log_error", errors)
    calls, sent = _start(paths, model)
    assert calls == 1 and len(sent) == 1
    assert "SYS_TIME" in sent[0][1] and "next deploy" in sent[0][1]
    assert errors.call_count >= 1
    assert _start(paths, model)[1] == []
    with pytest.raises(ComposeRefused, match="SYS_TIME"):
        _start(paths, model, strict=True)
    # An upgrade renders the overlay and renews the existing file record.
    generate_compose_override(manifest, user_compose=compose)
    with patch("boxmunge.compose_resolve.resolve_deployed_config", return_value=model):
        checked = check_start(paths, "shop", component="upgrade", compose_files=["compose.yml"],
                              record=True, regenerated=True)
        assert any("SYS_TIME" in t for t in checked.tolerated)
        before = errors.call_count
        check_start(paths, "shop", component="resume", compose_files=["compose.yml"],
                    earlier=checked)
        assert errors.call_count > before


@pytest.mark.parametrize("location", ["project", "service"])
def test_upgrade_migration_keeps_installed_manifest_host_clock_grant(location, tmp_path):
    from boxmunge.commands.upgrade_steps import _migrated
    manifest = _manifest(schema_version=2)
    block = manifest if location == "project" else manifest["services"]["web"]
    block["security"] = {"cap_add": ["SYS_TIME"]}
    migrated = _migrated(tmp_path / "shop", manifest)
    assert migrated["schema_version"] == 3
