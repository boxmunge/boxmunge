# SPDX-License-Identifier: Apache-2.0
"""build_cache.is_worker_cache: the one rule that tells a project's build cache
(this release's or an earlier one's, its worker there or not) from data."""
from __future__ import annotations

import pytest

from boxmunge.build_cache import (
    CHOWN_LABEL, cache_name, is_cache_chown, is_worker_cache, legacy_cache_name, owner_value,
)

LABEL = {"boxmunge.build-cache": "990:990:host"}


@pytest.mark.parametrize("doc, cache", [
    ({"Name": "boxmunge-build-shop.cache", "Driver": "local", "Labels": LABEL}, True),
    ({"Name": "boxmunge-build-shop", "Driver": "local", "Labels": None}, True),   # before 0.12.8
    ({"Name": "boxmunge-build-shop", "Driver": "local", "Labels": {}}, True),
    ({"Name": "boxmunge-build-boxmunge-selftest.cache", "Driver": "local", "Labels": LABEL}, True),
    ({"Name": "boxmunge-build-shop.cache", "Driver": "local", "Labels": None}, False),  # not made as one
    ({"Name": "boxmunge-build-shop.cache", "Driver": "local",
      "Labels": {**LABEL, "com.docker.compose.project": "shop"}}, False),
    ({"Name": "boxmunge-build-shop", "Driver": "local", "Labels": {"x": "y"}}, False),
    ({"Name": "boxmunge-build-shop.cache", "Driver": "nfs", "Labels": LABEL}, False),
    ({"Name": "boxmunge-build-Shop.cache", "Driver": "local", "Labels": LABEL}, False),
    ({"Name": "boxmunge-build-.cache", "Driver": "local", "Labels": LABEL}, False),
    ({"Name": "boxmunge-build-a.b.cache", "Driver": "local", "Labels": LABEL}, False),
    ({"Name": "shop_cache", "Driver": "local", "Labels": None}, False),
    ({"Name": "boxmunge-buildx-shop", "Driver": "local", "Labels": None}, False),
])
def test_a_cache_is_known_by_its_name_and_labels(doc, cache) -> None:
    assert is_worker_cache(doc) is cache


def test_names_and_label() -> None:
    assert cache_name("shop") == "boxmunge-build-shop.cache"
    assert legacy_cache_name("shop") == "boxmunge-build-shop"
    assert owner_value((990, 991, 1048576), True) == "990:991:remapped"
    assert owner_value((990, 991, 1048576), False) == "990:991:host-1048576"


@pytest.mark.parametrize("labels, one_shot", [
    ({CHOWN_LABEL: "boxmunge-build-shop.cache"}, True),
    ({CHOWN_LABEL: "x", "com.docker.compose.project": "shop"}, False),
    ({}, False), (None, False),
])
def test_a_leaked_one_shot_is_known_by_its_label(labels, one_shot) -> None:
    assert is_cache_chown({"Config": {"Labels": labels}}) is one_shot
