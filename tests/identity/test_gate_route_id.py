# SPDX-License-Identifier: Apache-2.0
import re

from boxmunge.identity.membership import gate_route_id


def test_gate_route_id_is_pinned():
    assert gate_route_id("web", "/admin*") == "g-50593ac22e94aef485e2"


def test_gate_route_id_matches_contract_pattern_and_separates_inputs():
    ids = {gate_route_id(s, p) for s, p in [("web", "/a"), ("web", "/b"), ("api", "/a"), ("we", "b/a")]}
    assert len(ids) == 4
    assert all(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", i) for i in ids)
