# SPDX-License-Identifier: Apache-2.0
import pytest
from boxmunge.proxy_names import Holder, holder, merged_problems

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
