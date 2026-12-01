# SPDX-License-Identifier: Apache-2.0
"""Each alias on boxmunge-proxy answers for one service only.

Caddy reaches a routed service by `<compose project>-<service>`; Compose
also gives every routed service its own name and its containers' names on
that network. The merged model a project runs may put nothing else there,
and no compose project (production or staging) may hold another's alias.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge import proxy_names
from boxmunge.compose_validate import ComposeSecurityError
from boxmunge.intake import check_release_compose
from boxmunge.paths import BoxPaths
from boxmunge.proxy_names import Holder, holder, merged_problems, name_problems


def _manifest(project: str, *routed: str, internal: tuple[str, ...] = ()) -> dict:
    services = {s: {"port": 80, "routes": [{"path": "/"}]} for s in routed}
    services.update({s: {"internal": True} for s in internal})
    return {"schema_version": 3, "project": project, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ",
            "source": "bundle", "hosts": [f"{project}.example.com"], "services": services}


def _prod(project: str, *routed: str) -> Holder:
    return holder(project, _manifest(project, *routed), staging=False)


def _staging(project: str, *routed: str) -> Holder:
    return holder(project, _manifest(project, *routed), staging=True)


# --- names across compose projects -----------------------------------------

def test_a_service_named_like_another_projects_alias_is_refused() -> None:
    problems = name_problems(_prod("x", "shop-web"), [_prod("shop", "web")])
    assert len(problems) == 1 and "shop-web" in problems[0], problems


def test_the_project_owning_the_alias_is_refused_too() -> None:
    problems = name_problems(_prod("shop", "web"), [_prod("x", "shop-web")])
    assert len(problems) == 1 and "project x" in problems[0], problems


def test_a_production_service_cannot_hold_its_staging_copys_alias() -> None:
    problems = name_problems(_prod("shop", "web", "staging-web"), [_staging("shop", "web")])
    assert any("shop-staging-web" in p for p in problems), problems


def test_a_staging_service_cannot_hold_productions_alias() -> None:
    problems = name_problems(_staging("shop", "shop-web"), [_prod("shop", "web")])
    assert any("shop-web" in p for p in problems), problems


def test_a_container_name_holding_an_alias_of_the_same_project_is_refused() -> None:
    # Service web's first container is shop-web-1: service web-1's alias.
    problems = name_problems(_prod("shop", "web", "web-1"), [])
    assert len(problems) == 1 and "shop-web-1" in problems[0], problems


def test_common_service_names_in_different_projects_are_fine() -> None:
    assert name_problems(_prod("shop", "web", "api"),
                         [_prod("blog", "web", "api"), _staging("shop", "web", "api")]) == []


def test_internal_services_hold_no_name_there() -> None:
    mine = holder("x", _manifest("x", "web", internal=("shop-web",)), staging=False)
    assert name_problems(mine, [_prod("shop", "web")]) == []


# --- the box's other projects -------------------------------------------------

def _deployed(paths: BoxPaths, project: str, manifest: dict) -> None:
    project_dir = paths.project_dir(project)
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "manifest.yml").write_text(yaml.safe_dump(manifest))


def test_deploy_validation_compares_with_every_deployed_project(paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web"))
    problems = proxy_names.box_name_problems(paths, "x", _manifest("x", "shop-web"),
                                             staging=False)
    assert problems and "project shop" in problems[0], problems


def test_a_staged_copy_is_compared_too(paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web"))
    slot_release = paths.project_releases("shop") / "staged" / "release"
    slot_release.mkdir(parents=True)
    (slot_release / "manifest.yml").write_text(yaml.safe_dump(_manifest("shop", "web")))
    problems = proxy_names.box_name_problems(paths, "x", _manifest("x", "shop-staging-web"),
                                             staging=False)
    assert problems and "staging copy of shop" in problems[0], problems


def test_a_projects_own_production_is_not_compared_with_itself(paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web", "api"))
    assert proxy_names.box_name_problems(paths, "shop", _manifest("shop", "web", "api"),
                                         staging=False) == []


def _tree(paths: BoxPaths, project: str, manifest: dict) -> Path:
    tree = paths.project_dir(project)
    tree.mkdir(parents=True, exist_ok=True)
    (tree / "compose.yml").write_text(yaml.safe_dump(
        {"services": {s: {"image": "nginx:1.27"} for s in manifest["services"]}}))
    return tree


def test_deploy_refuses_a_clash_and_an_installed_release_starts_alerted(
        paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web"))
    manifest = _manifest("x", "shop-web")
    tree = _tree(paths, "x", manifest)
    with pytest.raises(ComposeSecurityError, match="shop-web"):
        check_release_compose(tree, "x", paths, manifest)
    tolerated: list[str] = []
    check_release_compose(tree, "x", paths, manifest, lenient_values=True, tolerated=tolerated)
    assert any("shop-web" in t for t in tolerated), tolerated


# --- the merged model -----------------------------------------------------------

def _model(**services: dict) -> dict:
    return {"networks": {"default": {"name": "shop_default"},
                         "boxmunge-proxy": {"name": "boxmunge-proxy", "external": True}},
            "services": services}


def _on_proxy(*aliases: str) -> dict:
    return {"networks": {"default": {}, "boxmunge-proxy": {"aliases": list(aliases)}}}


def test_the_overlays_own_alias_passes() -> None:
    assert merged_problems(_model(web=_on_proxy("shop-web"), db={}), _prod("shop", "web")) == []


def test_an_extra_alias_on_the_proxy_network_is_refused() -> None:
    problems = merged_problems(_model(web=_on_proxy("shop-web", "blog-web")),
                               _prod("shop", "web"))
    assert len(problems) == 1 and "blog-web" in problems[0], problems


def test_an_unrouted_service_on_the_proxy_network_is_refused() -> None:
    problems = merged_problems(_model(web=_on_proxy("shop-web"), side=_on_proxy("blog-web")),
                               _prod("shop", "web"))
    assert len(problems) == 1 and "service side" in problems[0], problems


def test_another_external_network_is_refused() -> None:
    model = _model(web=_on_proxy("shop-web"))
    model["networks"]["lan"] = {"name": "lan", "external": True}
    problems = merged_problems(model, _prod("shop", "web"))
    assert len(problems) == 1 and "'lan'" in problems[0], problems


def _box(paths: BoxPaths) -> Path:
    for d in (paths.config, paths.deploy_state, paths.logs):
        d.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box.example.com", "admin_email": "ops@example.com",
        "pushover": {"user_key": "u", "app_token": "t"}}))
    _deployed(paths, "shop", _manifest("shop", "web"))
    return _tree(paths, "shop", _manifest("shop", "web", "side"))


def test_an_installed_release_whose_merged_model_breaks_it_starts_alerted(
        paths: BoxPaths) -> None:
    """The start resolves compose.yml with the overlay; a name it puts on
    the proxy network beyond the overlay's is alerted, as 0.12's other
    rules are for an installed release."""
    from boxmunge.compose_guard import compose_up_checked
    _box(paths)
    merged = _model(web=_on_proxy("shop-web"), side=_on_proxy("blog-web"))
    sent: list[tuple[str, str]] = []
    with patch("boxmunge.compose_guard.compose_up") as up, \
            patch("boxmunge.compose_resolve.resolve_deployed_config", return_value=merged), \
            patch("boxmunge.notify.send_notification",
                  lambda u, t, title, body, priority=0: sent.append((title, body)) or True):
        compose_up_checked(paths, "shop", component="upgrade", compose_files=["compose.yml"],
                           record=True)
    assert up.call_count == 1
    assert len(sent) == 1 and "service side joins boxmunge-proxy" in sent[0][1], sent
