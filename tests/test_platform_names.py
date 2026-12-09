# SPDX-License-Identifier: Apache-2.0
"""No project can answer under a platform name on boxmunge-proxy.

Caddy reaches the gate and plugin UIs by network-qualified names that
resolve only on their internal networks; the `boxmunge` name space is
reserved for projects and services; and routed services, which share
boxmunge-proxy, cannot hold the capabilities that forge traffic there.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from boxmunge.manifest import load_manifest, validate_manifest
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.proxy_names import Holder, holder, merged_problems
from boxmunge.ui_caddy import GATE_UPSTREAM, generate, plugin_upstream

TOKEN = "a" * 64


def test_caddy_reaches_gate_and_plugins_only_by_network_qualified_names() -> None:
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN)
    upstreams = re.findall(r"(?:reverse_proxy|forward_auth) (\S+)", config)
    assert upstreams and set(upstreams) == {
        GATE_UPSTREAM, GATE_UPSTREAM.replace(":8000", ":8001"), plugin_upstream("dashboard")}
    assert GATE_UPSTREAM == "boxmunge-gate.boxmunge-gate-ingress:8000"
    assert plugin_upstream("dashboard") == (
        "boxmunge-plugin-dashboard.boxmunge-plugin-dashboard-ingress:8000")


@pytest.mark.parametrize("name", ["boxmunge", "boxmunge-gate", "boxmunge-ui",
                                  "boxmunge-plugin", "boxmunge-plugin-x", "boxmunge-canary"])
def test_the_boxmunge_name_space_is_reserved_for_projects(name: str) -> None:
    with pytest.raises(InvalidProjectName, match="reserved for boxmunge"):
        validate_project_name(name)


@pytest.mark.parametrize("name", ["boxmungeish", "my-boxmunge", "shop"])
def test_names_outside_the_name_space_stay_valid(name: str) -> None:
    validate_project_name(name)


def _manifest(tmp_path: Path, service: str) -> dict:
    doc = {"id": "01TESTULID0000000000000000", "source": "bundle", "project": "tiny",
           "hosts": ["tiny.example.com"],
           "services": {service: {"type": "frontend", "port": 8080,
                                  "routes": [{"path": "/"}],
                                  "smoke": "boxmunge-scripts/smoke.sh"}},
           "backup": {"type": "none"}}
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(doc))
    return load_manifest(path)


def test_a_service_cannot_take_a_platform_name(tmp_path: Path) -> None:
    errors, _ = validate_manifest(_manifest(tmp_path, "boxmunge-gate"), "tiny")
    assert any("Service name 'boxmunge-gate' is reserved" in e for e in errors)


def test_an_ordinary_service_name_passes(tmp_path: Path) -> None:
    errors, _ = validate_manifest(_manifest(tmp_path, "web"), "tiny")
    assert not any("reserved" in e for e in errors)


def _model(**services: dict) -> dict:
    return {"networks": {"default": {"name": "shop_default"},
                         "boxmunge-proxy": {"name": "boxmunge-proxy", "external": True}},
            "services": services}


def _routed(*caps: str) -> dict:
    svc: dict[str, object] = {"networks": {"default": {},
                        "boxmunge-proxy": {"aliases": ["shop-web"], "gw_priority": -1}}}
    if caps:
        svc["cap_add"] = list(caps)
    return svc


def _shop() -> Holder:
    manifest = {"project": "shop", "services": {
        "web": {"type": "frontend", "port": 8080, "routes": [{"path": "/"}]},
        "db": {"type": "backend", "port": 5432, "internal": True}}}
    return holder("shop", manifest, staging=False)


@pytest.mark.parametrize("cap", ["NET_RAW", "cap_net_admin", " net_raw ", "ALL"])
def test_routed_services_cannot_hold_spoofing_capabilities(cap: str) -> None:
    problems = merged_problems(_model(web=_routed(cap), db={}), _shop())
    assert len(problems) == 1 and "service web adds" in problems[0]
    assert "shares boxmunge-proxy" in problems[0]


def test_internal_services_keep_network_capabilities() -> None:
    db = {"cap_add": ["NET_ADMIN"]}
    assert merged_problems(_model(web=_routed("CHOWN"), db=db), _shop()) == []


def test_internal_canary_storage_is_addressable_without_project_admission(paths):
    assert paths.project_backups("boxmunge-canary") == paths.projects / "boxmunge-canary" / "backups"
    with pytest.raises(InvalidProjectName):
        validate_project_name("boxmunge-canary")
    (paths.projects / "boxmunge-canary").mkdir()
    (paths.projects / "myapp").mkdir()
    assert [entry.name for entry in paths.project_entries()] == ["myapp"]


def test_plugin_calls_cannot_admit_the_internal_canary(paths):
    from boxmunge.api.principal import Principal, Tier
    from boxmunge.api.result import ActionError, ErrorCode
    from tests.api.fakes import make_invoker
    with pytest.raises(ActionError) as exc:
        make_invoker(paths).invoke("project.get", {"project": "boxmunge-canary"}, Principal.plugin("dashboard", Tier.OBSERVE))
    assert exc.value.code is ErrorCode.INVALID_PARAMS
