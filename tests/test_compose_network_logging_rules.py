# SPDX-License-Identifier: Apache-2.0
"""Compose rules for network addressing, the proxy network's key, logging
drivers, and names that reach docker's argv.

Each is refused by deploy, stage, promote and validate. The network and
logging rules came in 0.12: an installed release that has one keeps
starting, alerted (tests/test_installed_config_tolerated.py).
"""
from __future__ import annotations

from typing import Any

import pytest
import yaml

from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.paths import BoxPaths


def _validate(paths: BoxPaths, doc: dict[str, Any], **kw: Any) -> None:
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True, exist_ok=True)
    compose = project_dir / "compose.yml"
    compose.write_text(yaml.safe_dump(doc))
    validate_user_compose(compose, paths, project_name="myapp", **kw)


def _web(**svc: Any) -> dict[str, Any]:
    return {"services": {"web": {"image": "nginx:1.27", **svc}}}


def _with_network(decl: dict[str, Any], **svc_net: Any) -> dict[str, Any]:
    doc = _web(networks={"inner": svc_net or None})
    doc["networks"] = {"inner": decl}
    return doc


REFUSED = {
    "proxy network declared, not external": (
        {**_web(networks={"default": None, "boxmunge-proxy": {"aliases": ["other-web"]}}),
         "networks": {"boxmunge-proxy": {}}},
        "shares between projects"),
    "ipam subnet": (_with_network({"ipam": {"config": [{"subnet": "1.1.1.0/24"}]}}), "ipam"),
    "ipam gateway": (_with_network({"ipam": {"config": [{"gateway": "192.0.2.1"}]}}), "ipam"),
    "ipam driver": (_with_network({"ipam": {"driver": "other"}}), "ipam"),
    "network driver_opts": (
        _with_network({"driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "routed"}}),
        "driver_opts"),
    "fixed ipv4 address": (_with_network({}, ipv4_address="10.9.0.5"), "ipv4_address"),
    "fixed ipv6 address": (_with_network({}, ipv6_address="fd00::5"), "ipv6_address"),
    "link-local address": (_with_network({}, link_local_ips=["169.254.1.1"]), "link_local_ips"),
    "syslog driver": (_web(logging={"driver": "syslog", "options": {
        "syslog-address": "tcp://127.0.0.1:514"}}), "logging.driver"),
    "splunk driver": (_web(logging={"driver": "splunk"}), "logging.driver"),
    "gelf driver": (_web(logging={"driver": "gelf"}), "logging.driver"),
    "unknown log option": (_web(logging={"driver": "json-file", "options": {
        "labels": "a"}}), "logging.options.labels"),
    "logging not a mapping": (_web(logging="syslog"), "logging"),
    "service name starting with a dash": (
        {"services": {"-x": {"image": "nginx:1.27"}}}, "must start with a letter or digit"),
    "image starting with a dash": (_web(image="--help"), "is not an image reference"),
}


@pytest.mark.parametrize("doc,says", REFUSED.values(), ids=REFUSED.keys())
def test_deploy_validation_refuses_it(paths: BoxPaths, doc: dict, says: str) -> None:
    with pytest.raises(ComposeSecurityError, match=says):
        _validate(paths, doc)


ACCEPTED = {
    "plain network": _with_network({}),
    "empty ipam": _with_network({"ipam": {}}),
    "default ipam driver": _with_network({"ipam": {"driver": "default"}}),
    "network aliases": _with_network({}, aliases=["db"]),
    "json-file with rotation": _web(logging={"driver": "json-file", "options": {
        "max-size": "10m", "max-file": "3", "compress": "true"}}),
    "local driver": _web(logging={"driver": "local"}),
    "no log driver named": _web(logging={"options": {"max-size": "10m"}}),
    "logs dropped": _web(logging={"driver": "none"}),
}


@pytest.mark.parametrize("doc", ACCEPTED.values(), ids=ACCEPTED.keys())
def test_it_is_accepted(paths: BoxPaths, doc: dict) -> None:
    _validate(paths, doc)


def test_a_log_driver_is_refused_under_profile_off_too(paths: BoxPaths) -> None:
    with pytest.raises(ComposeSecurityError, match="logging.driver"):
        _validate(paths, _web(logging={"driver": "fluentd"}), off_services={"web"})


def test_an_installed_release_under_profile_off_keeps_its_log_driver_alerted(
        paths: BoxPaths) -> None:
    tolerated: list[str] = []
    _validate(paths, _web(logging={"driver": "fluentd"}), off_services={"web"},
              lenient_values=True, tolerated=tolerated)
    assert any("logging.driver" in t for t in tolerated), tolerated


@pytest.mark.parametrize("key", ["proxy network declared, not external", "ipam subnet",
                                 "fixed ipv4 address", "network driver_opts"])
def test_an_installed_release_keeps_its_network_settings_alerted(
        paths: BoxPaths, key: str) -> None:
    doc, says = REFUSED[key]
    tolerated: list[str] = []
    _validate(paths, doc, lenient_values=True, tolerated=tolerated)
    assert any(says in t for t in tolerated), tolerated


def test_the_external_proxy_network_stays_refused_for_an_installed_release(
        paths: BoxPaths) -> None:
    doc = {**_web(networks=["boxmunge-proxy"]),
           "networks": {"boxmunge-proxy": {"external": True}}}
    with pytest.raises(ComposeSecurityError, match="boxmunge attaches routed services"):
        _validate(paths, doc, lenient_values=True, tolerated=[])
