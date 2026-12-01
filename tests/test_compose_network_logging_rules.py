# SPDX-License-Identifier: Apache-2.0
"""Compose rules for network addressing, the proxy network's key, logging
drivers, hostnames and names that reach docker's argv.

Each is refused by deploy, stage, promote and validate. What could steer
traffic outside the project is refused at every start too; the rest came
in 0.12, and an installed release that has it keeps starting, alerted
(tests/test_installed_config_tolerated.py).
"""
from __future__ import annotations

from typing import Any

import pytest
import yaml

from boxmunge.compose_validate import ComposeSecurityError, validate_user_compose
from boxmunge.paths import BoxPaths

ROUTED = {"web": {"port": 80, "routes": [{"path": "/"}]}}


def _validate(paths: BoxPaths, doc: dict[str, Any], **kw: Any) -> None:
    project_dir = paths.project_dir("myapp")
    project_dir.mkdir(parents=True, exist_ok=True)
    compose = project_dir / "compose.yml"
    compose.write_text(yaml.safe_dump(doc))
    validate_user_compose(compose, paths, project_name="myapp", **kw)


def _installed(paths: BoxPaths, doc: dict[str, Any], **kw: Any) -> list[str]:
    tolerated: list[str] = []
    _validate(paths, doc, lenient_values=True, tolerated=tolerated, **kw)
    return tolerated


def _web(**svc: Any) -> dict[str, Any]:
    return {"services": {"web": {"image": "nginx:1.27", **svc}}}


def _with_network(decl: dict[str, Any], **svc_net: Any) -> dict[str, Any]:
    doc = _web(networks={"inner": svc_net or None})
    doc["networks"] = {"inner": decl}
    return doc


def _subnet(subnet: str, **more: Any) -> dict[str, Any]:
    return _with_network({"ipam": {"config": [{"subnet": subnet, **more}]}})


def _logging(driver: str | None = "json-file", **options: Any) -> dict[str, Any]:
    return _web(logging={**({"driver": driver} if driver else {}), "options": options})


PROXY_KEY = {**_web(networks={"default": None, "boxmunge-proxy": {"aliases": ["other-web"]}}),
             "networks": {"boxmunge-proxy": {}}}

# Refused at deploy and at every start.
ALWAYS_REFUSED = {
    "proxy network declared, not external": (PROXY_KEY, "shares between projects"),
    "public ipam subnet": (_subnet("1.1.1.0/24"), "outside the private ranges"),
    "public gateway in a private subnet": (
        _subnet("10.9.0.0/24", gateway="192.0.2.1"), "outside the private ranges"),
    "image starting with a dash": (_web(image="--help"), "is not an image reference"),
}

# Refused at deploy; an installed release starts, alerted.
SINCE_0_12 = {
    "private ipam subnet": (_subnet("10.77.0.0/24"), "sets ipam"),
    "private ipv6 subnet": (_subnet("fd00:77::/64"), "sets ipam"),
    "ipam driver": (_with_network({"ipam": {"driver": "other"}}), "sets ipam"),
    "network driver_opts": (
        _with_network({"driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "routed"}}),
        "driver_opts"),
    "fixed ipv4 address": (_with_network({}, ipv4_address="10.9.0.5"), "ipv4_address"),
    "fixed ipv6 address": (_with_network({}, ipv6_address="fd00::5"), "ipv6_address"),
    "link-local address": (_with_network({}, link_local_ips=["169.254.1.1"]), "link_local_ips"),
    "syslog driver": (_logging("syslog", **{"syslog-address": "tcp://127.0.0.1:514"}),
                      "logging.driver"),
    "splunk driver": (_web(logging={"driver": "splunk"}), "logging.driver"),
    "gelf driver": (_web(logging={"driver": "gelf"}), "logging.driver"),
    "a network option on json-file": (_logging(**{"syslog-address": "udp://x:1"}),
                                      "logging.options.syslog-address"),
    "max-size over the cap": (_logging(**{"max-size": "900g", "max-file": "1"}),
                              "logging.options.max-size"),
    "max-file over the cap": (_logging(**{"max-file": "11"}), "logging.options.max-file"),
    "max-size not a size": (_logging(**{"max-size": "huge"}), "logging.options.max-size"),
    "logging not a mapping": (_web(logging="syslog"), "logging"),
    "service name starting with a dash": (
        {"services": {"-x": {"image": "nginx:1.27"}}}, "must start with a letter or digit"),
    "service name starting with an underscore": (
        {"services": {"_db": {"image": "nginx:1.27"}}}, "must start with a letter or digit"),
}


@pytest.mark.parametrize("doc,says", [*ALWAYS_REFUSED.values(), *SINCE_0_12.values()],
                         ids=[*ALWAYS_REFUSED, *SINCE_0_12])
def test_deploy_validation_refuses_it(paths: BoxPaths, doc: dict, says: str) -> None:
    with pytest.raises(ComposeSecurityError, match=says):
        _validate(paths, doc)


@pytest.mark.parametrize("doc,says", ALWAYS_REFUSED.values(), ids=ALWAYS_REFUSED.keys())
def test_an_installed_release_is_refused_it_too(paths: BoxPaths, doc: dict, says: str) -> None:
    with pytest.raises(ComposeSecurityError, match=says):
        _installed(paths, doc)


@pytest.mark.parametrize("doc,says", SINCE_0_12.values(), ids=SINCE_0_12.keys())
def test_an_installed_release_keeps_it_alerted(paths: BoxPaths, doc: dict, says: str) -> None:
    assert any(says in t for t in _installed(paths, doc))


ACCEPTED = {
    "plain network": _with_network({}),
    "empty ipam": _with_network({"ipam": {}}),
    "default ipam driver": _with_network({"ipam": {"driver": "default"}}),
    "network mtu": _with_network({"driver_opts": {"com.docker.network.driver.mtu": "1400"}}),
    "network aliases": _with_network({}, aliases=["db"]),
    "json-file with rotation at the caps": _logging(**{
        "max-size": "50m", "max-file": "10", "compress": "true"}),
    "json-file metadata and delivery options": _logging(**{
        "tag": "{{.Name}}", "labels": "a", "labels-regex": "^a", "env": "A",
        "env-regex": "^A", "mode": "non-blocking", "max-buffer-size": "4m"}),
    "local driver": _web(logging={"driver": "local"}),
    "no log driver named": _logging(None, **{"max-size": "10m"}),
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
    tolerated = _installed(paths, _web(logging={"driver": "fluentd"}), off_services={"web"})
    assert any("logging.driver" in t for t in tolerated), tolerated


def test_the_external_proxy_network_stays_refused_for_an_installed_release(
        paths: BoxPaths) -> None:
    doc = {**_web(networks=["boxmunge-proxy"]),
           "networks": {"boxmunge-proxy": {"external": True}}}
    with pytest.raises(ComposeSecurityError, match="boxmunge attaches routed services"):
        _installed(paths, doc)


@pytest.mark.parametrize("lenient", [False, True], ids=["deploy", "installed"])
def test_a_routed_service_may_not_set_a_hostname(paths: BoxPaths, lenient: bool) -> None:
    doc = _web(hostname="other-web")
    with pytest.raises(ComposeSecurityError, match="hostname 'other-web'"):
        _validate(paths, doc, manifest_services=ROUTED, lenient_values=lenient,
                  tolerated=[])


def test_a_hostname_on_an_unrouted_service_or_equal_to_its_name_is_fine(
        paths: BoxPaths) -> None:
    _validate(paths, _web(hostname="web"), manifest_services=ROUTED)
    _validate(paths, _web(hostname="anything"), manifest_services={"web": {"internal": True}})
