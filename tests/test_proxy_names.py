# SPDX-License-Identifier: Apache-2.0
"""Each name on boxmunge-proxy belongs to one project's service.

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
from boxmunge.name_clash import full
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
    check = name_problems(_prod("x", "shop-web"), [_prod("shop", "web")])
    assert len(check.refused) == 1 and "shop-web" in check.refused[0], check


def test_the_project_owning_the_alias_is_only_warned() -> None:
    check = name_problems(_prod("shop", "web"), [_prod("x", "shop-web")])
    assert check.refused == []
    assert any("project x" in w and "shop-web" in w for w in map(full, check.warnings)), check


def test_an_alias_another_project_already_has_is_refused() -> None:
    # Two projects whose names overlap (registered before that was refused).
    check = name_problems(_prod("my", "app-web"), [_prod("my-app", "web")])
    assert len(check.refused) == 1 and "already project my-app's alias" in full(check.refused[0])


def test_a_production_service_cannot_hold_its_staging_copys_alias() -> None:
    check = name_problems(_prod("shop", "web", "staging-web"), [_staging("shop", "web")])
    assert any("shop-staging-web" in p for p in check.refused), check


def test_a_staging_service_cannot_hold_productions_alias() -> None:
    check = name_problems(_staging("shop", "shop-web"), [_prod("shop", "web")])
    assert any("shop-web" in p for p in check.refused), check


def test_a_container_name_holding_an_alias_of_the_same_project_is_refused() -> None:
    # Service web's first container is shop-web-1: service web-1's alias.
    check = name_problems(_prod("shop", "web", "web-1"), [])
    assert len(check.refused) == 1 and "shop-web-1" in check.refused[0], check


def test_common_service_names_in_different_projects_are_warned_not_refused() -> None:
    check = name_problems(_prod("shop", "web", "api"),
                          [_prod("blog", "web", "api"), _staging("blog", "web")])
    assert check.refused == []
    assert len(check.warnings) == 2, check
    assert "api, web" in check.warnings[0] and "project blog" in full(check.warnings[0])
    assert "<service>.shop_default" in check.warnings[0]
    assert "staging copy of blog" in full(check.warnings[1])


def test_a_projects_own_staging_copy_sharing_its_names_is_not_warned_about() -> None:
    assert name_problems(_prod("shop", "web"), [_staging("shop", "web")]) == ([], [])
    assert name_problems(_staging("shop", "web"), [_prod("shop", "web")]) == ([], [])


def test_internal_services_hold_no_name_there() -> None:
    mine = holder("x", _manifest("x", "web", internal=("shop-web",)), staging=False)
    assert name_problems(mine, [_prod("shop", "web")]).refused == []


# --- the box's other projects -------------------------------------------------

def _deployed(paths: BoxPaths, project: str, manifest: dict) -> None:
    project_dir = paths.project_dir(project)
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / "manifest.yml").write_text(yaml.safe_dump(manifest))


def test_deploy_validation_compares_with_every_deployed_project(paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web"))
    check = proxy_names.box_name_check(paths, "x", _manifest("x", "shop-web"), staging=False)
    assert check.refused and "project shop" in full(check.refused[0]), check


def test_names_of_a_staging_copy_are_reserved_without_reading_a_slot(paths: BoxPaths) -> None:
    """No staged release is read: whatever is staged, `<project>-staging-`
    names belong to that project's staging copy."""
    _deployed(paths, "shop", _manifest("shop", "web"))
    slot_release = paths.project_releases("shop") / "staged" / "release"
    slot_release.mkdir(parents=True)
    (slot_release / "manifest.yml").write_text("services: [unreadable\n")
    check = proxy_names.box_name_check(paths, "x", _manifest("x", "shop-staging-web"),
                                       staging=False)
    assert check.refused and "shop-staging- are the aliases" in full(check.refused[0]), check
    assert "unreadable" not in paths.log_file.read_text() if paths.log_file.exists() else True


@pytest.mark.parametrize("staging,services,refused", [
    (False, ("web", "staging-web"), True),   # its alias would be shop-staging-web
    (True, ("web",), False),                  # staging's own aliases
    (True, ("shop-staging-x",), True),        # its own name in that namespace
], ids=["production service named staging-", "staging aliases", "staging service name"])
def test_a_projects_own_staging_namespace(paths: BoxPaths, staging: bool, services: tuple,
                                          refused: bool) -> None:
    check = proxy_names.box_name_check(paths, "shop", _manifest("shop", *services),
                                       staging=staging)
    assert bool(check.refused) is refused, check


def test_a_projects_own_production_is_not_compared_with_itself(paths: BoxPaths) -> None:
    _deployed(paths, "shop", _manifest("shop", "web", "api"))
    assert proxy_names.box_name_check(paths, "shop", _manifest("shop", "web", "api"),
                                      staging=False) == ([], [])


@pytest.mark.parametrize("damage", ["unparsable", "dangling link"])
def test_an_unreadable_manifest_elsewhere_refuses_nothing_and_is_logged(
        paths: BoxPaths, damage: str, capsys) -> None:
    paths.logs.mkdir(parents=True, exist_ok=True)
    broken = paths.project_dir("broken")
    broken.mkdir(parents=True)
    if damage == "unparsable":
        (broken / "manifest.yml").write_text("services: [unclosed\n")
    else:
        (broken / "manifest.yml").symlink_to(broken / "repo" / "manifest.yml")
    _deployed(paths, "shop", _manifest("shop", "web"))
    for _ in range(2):
        check = proxy_names.box_name_check(paths, "x", _manifest("x", "web"), staging=False)
        assert check.refused == [] and not any("broken" in full(w) for w in check.warnings), check
    logged = [line for line in paths.log_file.read_text().splitlines() if "proxy-names" in line]
    assert len(logged) == 1 and "broken/manifest.yml" in logged[0], logged
    printed = [line for line in capsys.readouterr().err.splitlines()
               if line.startswith("  WARN:")]
    assert len(printed) == 1 and "broken/manifest.yml" in printed[0], printed


def _replace_release_calls(module: str) -> list:
    """The keywords of each replace_release call in a commands module."""
    import ast
    source = Path(__file__).resolve().parents[1] / "src/boxmunge/commands" / f"{module}.py"
    return [{k.arg: k.value for k in node.keywords}
            for node in ast.walk(ast.parse(source.read_text()))
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "replace_release"]


@pytest.mark.parametrize("module", ["deploy", "deploy_tree"], ids=["deploy", "promote"])
def test_deploy_and_promote_start_their_release_strictly(module: str) -> None:
    """Promote, git deploys and resumed installs switch through deploy_tree."""
    calls = _replace_release_calls(module)
    assert calls and all(getattr(c.get("strict"), "value", None) is True for c in calls)


def test_a_rollback_does_not_start_strictly() -> None:
    calls = _replace_release_calls("rollback")
    assert calls and all("strict" not in c for c in calls)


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


def _on_proxy(*aliases: str, priority: object = -1) -> dict:
    return {"networks": {"default": {},
                         "boxmunge-proxy": {"aliases": list(aliases), "gw_priority": priority}}}


def test_the_overlays_own_alias_passes() -> None:
    assert merged_problems(_model(web=_on_proxy("shop-web"), db={}), _prod("shop", "web")) == []


@pytest.mark.parametrize("service", ["boxmunge-idp-front", "Boxmunge-IDP-Front",
                                     "boxmunge-idp-front.boxmunge-idp-ingress", "boxmunge-idp-front.x",
                                     "x.boxmunge-idp-ingress", "boxmunge-idp-ingress"])
def test_a_name_like_the_identity_front_is_refused(service) -> None:
    """Caddy reaches the identity service as boxmunge-idp-front.boxmunge-idp-ingress:
    no routed service's name on boxmunge-proxy may be spelt like it."""
    problems = merged_problems(_model(**{service: _on_proxy(f"shop-{service}")}), _prod("shop", service))
    assert problems and all("identity service" in p for p in problems), problems   # name, alias or both


def test_an_alias_like_the_identity_front_is_refused() -> None:
    problems = merged_problems(_model(front=_on_proxy("boxmunge-idp-front")), _prod("boxmunge-idp", "front"))
    assert len(problems) == 1 and "boxmunge-idp-front on boxmunge-proxy" in problems[0], problems


def test_an_extra_alias_on_the_proxy_network_is_refused() -> None:
    problems = merged_problems(_model(web=_on_proxy("shop-web", "blog-web")),
                               _prod("shop", "web"))
    assert len(problems) == 1 and "blog-web" in problems[0], problems


def test_an_unrouted_service_on_the_proxy_network_is_refused() -> None:
    problems = merged_problems(_model(web=_on_proxy("shop-web"), side=_on_proxy("blog-web")),
                               _prod("shop", "web"))
    assert len(problems) == 1 and "service side" in problems[0], problems


@pytest.mark.parametrize("priority", [0, 5, "-1", True, None])
def test_a_routed_service_must_have_the_overlays_gw_priority_on_the_proxy_network(
        priority: object) -> None:
    """An overlay written before the rule (no gw_priority) lets the shared
    network answer the service's lookups first: refused until redeployed."""
    web = _on_proxy("shop-web", priority=priority)
    if priority is None:
        del web["networks"]["boxmunge-proxy"]["gw_priority"]
    problems = merged_problems(_model(web=web), _prod("shop", "web"))
    assert len(problems) == 1 and "gw_priority" in problems[0] \
        and "redeploy" in problems[0], problems


@pytest.mark.parametrize("own, refused", [
    ({}, False), (None, False), ({"gw_priority": 0}, False), ({"gw_priority": 10}, False),
    ({"gw_priority": -1}, True), ({"gw_priority": -5}, True), ({"gw_priority": "3"}, True),
])
def test_a_routed_services_own_networks_must_rank_above_the_proxy_network(
        own: object, refused: bool) -> None:
    web = _on_proxy("shop-web")
    web["networks"]["backend"] = own
    problems = merged_problems(_model(web=web), _prod("shop", "web"))
    assert bool(problems) is refused, problems
    if refused:
        assert len(problems) == 1 and "network 'backend'" in problems[0], problems


def test_another_external_network_is_refused() -> None:
    model = _model(web=_on_proxy("shop-web"))
    model["networks"]["lan"] = {"name": "lan", "external": True}
    problems = merged_problems(model, _prod("shop", "web"))
    assert len(problems) == 1 and "'lan'" in problems[0], problems


def _box(paths: BoxPaths) -> Path:
    for d in (paths.config, paths.deploy_state, paths.logs):
        d.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box.example.com",
        "pushover": {"user_key": "u", "app_token": "t"}}))
    _deployed(paths, "shop", _manifest("shop", "web"))
    return _tree(paths, "shop", _manifest("shop", "web", "side"))


def _start(paths: BoxPaths, merged: dict, **kw) -> tuple:
    from boxmunge.compose_guard import compose_up_checked
    sent: list[tuple[str, str]] = []
    with patch("boxmunge.compose_guard.compose_up") as up, \
            patch("boxmunge.compose_resolve.resolve_deployed_config", return_value=merged), \
            patch("boxmunge.alert_channels.pushover.send_notification",
                  lambda u, t, title, body, priority=0: sent.append((title, body)) or True):
        try:
            compose_up_checked(paths, "shop", component="deploy",
                               compose_files=["compose.yml"], record=True, **kw)
        finally:
            calls = up.call_count
    return calls, sent


@pytest.mark.parametrize("strict", [False, True], ids=["installed start", "deploy"])
def test_a_merged_model_with_an_unrouted_service_on_the_proxy_network_is_refused(
        paths: BoxPaths, strict: bool) -> None:
    """The start resolves compose.yml with the overlay; a name it puts on
    the proxy network beyond the overlay's is refused at every start,
    including a deploy's: the running containers are left as they are."""
    from boxmunge.compose_guard import ComposeRefused
    _box(paths)
    merged = _model(web=_on_proxy("shop-web"), side=_on_proxy("blog-web"))
    with pytest.raises(ComposeRefused, match="service side joins boxmunge-proxy"):
        _start(paths, merged, strict=strict)


def test_a_deploy_refuses_what_an_installed_release_is_only_alerted_for(
        paths: BoxPaths) -> None:
    from boxmunge.compose_guard import ComposeRefused
    tree = _box(paths)
    (tree / "compose.yml").write_text(yaml.safe_dump({"services": {
        "web": {"image": "nginx:1.27", "logging": {"driver": "syslog"}},
        "side": {"image": "nginx:1.27"}}}))
    merged = _model(web=_on_proxy("shop-web"), side={})
    calls, sent = _start(paths, merged)
    assert calls == 1 and len(sent) == 1 and "logging.driver" in sent[0][1]
    with pytest.raises(ComposeRefused, match="logging.driver"):
        _start(paths, merged, strict=True)


def test_a_merged_model_hostname_on_a_routed_service_is_refused() -> None:
    problems = merged_problems(_model(web={**_on_proxy("shop-web"), "hostname": "blog-web"}),
                               _prod("shop", "web"))
    assert len(problems) == 1 and "hostname 'blog-web'" in problems[0], problems


@pytest.mark.parametrize("strict", [False, True])
def test_a_release_start_passes_on_whether_it_is_strict(strict: bool) -> None:
    """Deploy and promote start strictly; a rollback does not."""
    from boxmunge.commands import deploy
    with patch.object(deploy, "promote_candidates"), \
            patch.object(deploy.deploy_storage, "prepare_storage"), \
            patch.object(deploy, "production_target"), \
            patch.object(deploy, "compose_up_checked") as up:
        assert deploy._start("shop", BoxPaths(Path("/nonexistent")), "deploy", None, strict)
    assert up.call_args.kwargs["strict"] is strict
