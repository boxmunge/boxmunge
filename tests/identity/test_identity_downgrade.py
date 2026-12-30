# SPDX-License-Identifier: Apache-2.0
"""A downgrade below the rollback-safety floor is refused only when a project
uses identity; a box without identity can roll back freely."""
from __future__ import annotations

from pathlib import Path

import pytest

from boxmunge.identity import realms
from boxmunge.identity.downgrade import identity_downgrade_refusal, projects_using_identity, sign_in_stops
from boxmunge.paths import BoxPaths
from boxmunge.upgrade_floor import ROLLBACK_SAFETY_FLOOR

PLAIN = "schema_version: 3\nname: {n}\nservices:\n  web:\n    routes:\n      - path: /\n"
IDENTITY = "schema_version: 5\nname: {n}\nidentity:\n  realm: shop\n"
GATE = ("schema_version: 5\nname: {n}\nservices:\n  web:\n    routes:\n"
        "      - path: /admin\n        gate: true\n")
SCHEMA5 = "schema_version: 5\nname: {n}\n"
OLD = ["0.13.2", "0.13.3", "0.13.3+abc1234", "0.13.4-rc.1", "0.12.10"]
SAFE = ["0.13.4", "0.13.4+abc1234", "0.13.5", "0.14.0"]


def _box(tmp_path: Path, **projects: str) -> BoxPaths:
    paths = BoxPaths(root=tmp_path / "bm")
    (paths.root / "projects").mkdir(parents=True)
    for name, body in projects.items():
        (paths.projects / name).mkdir()
        (paths.projects / name / "manifest.yml").write_text(body.format(n=name))
    return paths


def test_the_safety_floor_is_0_13_4() -> None:
    assert ROLLBACK_SAFETY_FLOOR == "0.13.4"


@pytest.mark.parametrize("target", OLD + SAFE)
def test_a_box_without_identity_can_roll_back_freely(tmp_path: Path, target: str) -> None:
    paths = _box(tmp_path, plain=PLAIN, other=PLAIN)
    assert identity_downgrade_refusal(paths, target) == ""


def test_a_box_with_no_projects_dir_or_no_manifest_is_not_refused(tmp_path: Path) -> None:
    assert identity_downgrade_refusal(BoxPaths(root=tmp_path / "none"), "0.13.2") == ""
    paths = _box(tmp_path)
    (paths.projects / "empty").mkdir()
    assert identity_downgrade_refusal(paths, "0.13.2") == ""


@pytest.mark.parametrize("body", [IDENTITY, GATE, SCHEMA5], ids=["identity", "gate", "schema5"])
@pytest.mark.parametrize("target", OLD)
def test_identity_in_use_refuses_a_target_below_the_floor(tmp_path: Path, body: str, target: str) -> None:
    paths = _box(tmp_path, plain=PLAIN, shop=body)
    text = identity_downgrade_refusal(paths, target)
    assert text.startswith(f"Refusing {target}:")
    assert "shop" in text and "plain" not in text.split("of ", 1)[1].split(" the first")[0]
    assert "remove `identity:` and every route `gate:`" in text
    assert "0.13.4 or later" in text
    assert "No blocklist entry" in text or "No downgrade was started" in text


@pytest.mark.parametrize("target", SAFE)
def test_a_target_at_or_above_the_floor_is_never_refused(tmp_path: Path, target: str) -> None:
    assert identity_downgrade_refusal(_box(tmp_path, shop=IDENTITY, api=GATE), target) == ""


def test_a_staged_manifest_counts(tmp_path: Path) -> None:
    from boxmunge.staged_release import release_dir, slot_dir
    paths = _box(tmp_path, shop=PLAIN)
    staged = release_dir(slot_dir(paths, "shop"))
    staged.mkdir(parents=True)
    (staged / "manifest.yml").write_text(IDENTITY.format(n="shop"))
    assert projects_using_identity(paths) == ["shop"]
    assert "shop" in identity_downgrade_refusal(paths, "0.13.2")


def test_every_using_project_is_named(tmp_path: Path) -> None:
    paths = _box(tmp_path, a=IDENTITY, b=GATE, c=PLAIN)
    assert projects_using_identity(paths) == ["a", "b"]


def test_an_unreadable_manifest_fails_noisily(tmp_path: Path) -> None:
    paths = _box(tmp_path, bad="key: [unclosed\n")
    with pytest.raises(RuntimeError, match="cannot read .*bad.*manifest.yml"):
        identity_downgrade_refusal(paths, "0.13.2")
    assert identity_downgrade_refusal(paths, "0.13.4") == ""


def test_the_probation_check_and_the_downgrade_refusal_share_one_floor() -> None:
    from boxmunge import identity_client
    assert identity_client.ROLLBACK_SAFETY_FLOOR == tuple(int(n) for n in ROLLBACK_SAFETY_FLOOR.split("."))


ODD_SHAPES = {
    "routeless service": "schema_version: 3\nservices:\n  web:\n    routes:\n      - path: /\n  db:\n    port: 5432\n",
    "services null": "schema_version: 3\nservices:\n",
    "services list": "schema_version: 3\nservices:\n  - web\n",
    "non-dict service": "schema_version: 3\nservices:\n  web: nginx\n",
    "routes null": "schema_version: 3\nservices:\n  web:\n    routes:\n",
    "routes not a list": "schema_version: 3\nservices:\n  web:\n    routes: /\n",
    "non-dict route": "schema_version: 3\nservices:\n  web:\n    routes:\n      - /\n",
    "manifest not a mapping": "- just\n- a list\n",
}


@pytest.mark.parametrize("shape", ODD_SHAPES)
def test_odd_manifest_shapes_are_not_identity_and_do_not_raise(tmp_path: Path, shape: str) -> None:
    paths = _box(tmp_path, odd=ODD_SHAPES[shape])
    assert identity_downgrade_refusal(paths, "0.13.2") == ""


def test_a_routeless_service_beside_a_gated_route_is_still_found(tmp_path: Path) -> None:
    body = ("schema_version: 5\nservices:\n  db:\n    port: 5432\n  web:\n    routes:\n"
            "      - path: /a\n        gate: true\n")
    assert projects_using_identity(_box(tmp_path, shop=body)) == ["shop"]


def test_the_deploy_path_and_the_downgrade_share_one_reading() -> None:
    from boxmunge import identity_client
    from boxmunge.commands import identity_deploy
    from boxmunge.identity import uses
    assert identity_client.uses_identity is uses.uses_identity
    assert identity_deploy.gated_routes is uses.gated_routes


def test_ungated_acceptance_names_the_projects(tmp_path: Path) -> None:
    from boxmunge.identity.downgrade import ungated_acceptance
    paths = _box(tmp_path, a=IDENTITY, b=PLAIN)
    assert ungated_acceptance(paths, "0.13.3") == ["a"]


def test_ungated_acceptance_refuses_without_identity_or_above_the_floor(tmp_path: Path) -> None:
    from boxmunge.identity.downgrade import ungated_acceptance
    with pytest.raises(ValueError, match="no project on this box uses identity"):
        ungated_acceptance(_box(tmp_path, plain=PLAIN), "0.13.3")
    with pytest.raises(ValueError, match="nothing to accept"):
        ungated_acceptance(_box(tmp_path / "x", shop=IDENTITY), "0.13.4")


def _realms(paths: BoxPaths, **states: str) -> None:
    data = realms.empty()
    for name, state in states.items():
        data["realms"][name] = {**realms.new_entry("r_" + name, f"auth.{name}.example.test", 1), "state": state,
                                "members": {f"{name}-app": realms.new_member(None, None)}}
    paths.config.mkdir(parents=True, exist_ok=True)
    realms.save(paths, data)


def test_a_downgrade_that_stops_sign_in_names_the_live_realms(tmp_path: Path) -> None:
    paths = _box(tmp_path)
    _realms(paths, shop="ready", old="retired")
    text = sign_in_stops(paths, "0.13.8")
    assert "sign-in stops for realm shop at auth.shop.example.test (used by shop-app) until" in text
    assert "answer 503" in text and "data are kept" in text and "old" not in text.replace("older", "")
    # Below the floor the gated routes become public instead: that text is the acceptance's.
    assert "sign-in stops" in sign_in_stops(paths, "0.13.3") and "503" not in sign_in_stops(paths, "0.13.3")


@pytest.mark.parametrize("target", ["0.14.0-rc.1", "0.14.0", "0.14.1+abc1234"])
def test_a_target_with_the_identity_service_gives_no_sign_in_warning(tmp_path: Path, target: str) -> None:
    paths = _box(tmp_path)
    _realms(paths, shop="ready")
    assert sign_in_stops(paths, target) == ""


def test_no_live_realm_gives_no_sign_in_warning(tmp_path: Path) -> None:
    paths = _box(tmp_path)
    assert sign_in_stops(paths, "0.13.8") == ""
    _realms(paths, old="retired")
    assert sign_in_stops(paths, "0.13.8") == ""


def test_an_unreadable_realms_file_still_warns(tmp_path: Path) -> None:
    paths = _box(tmp_path)
    _realms(paths, shop="ready")
    realms.realms_path(paths).write_text("{")
    text = sign_in_stops(paths, "0.13.8")
    assert "sign-in stops for every realm on this box" in text and "not valid JSON" in text
