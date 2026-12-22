# SPDX-License-Identifier: Apache-2.0
"""The owner's `keys-rotate` and `brand-clear` steps, against the fake identity service."""
import pytest

from boxmunge.commands.identity_admin_cmd import run_brand_clear, run_keys_rotate
from boxmunge.commands.identity_ensure import main
from boxmunge.identity import realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.helper_args import HelperError, parse_argv
from boxmunge.identity.provision import Provisioner
from boxmunge.paths import BoxPaths
from tests.identity.fake_idp import FakeIdp
from tests.identity.idp_fixtures import PNG
from tests.identity.test_ensure import block, deploy


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    paths.project_dir("shop").mkdir(parents=True)
    fake = FakeIdp()
    return paths, fake, Provisioner(paths, AdminClient(fake), now=fake.now, read_image=lambda project, rel: PNG)


def test_the_new_verbs_parse() -> None:
    assert parse_argv(["keys-rotate", "shop"]).retire_previous_now is False
    assert parse_argv(["keys-rotate", "shop", "--retire-previous-now"]).retire_previous_now is True
    assert parse_argv(["brand-clear", "shop"]).realm == "shop"
    with pytest.raises(HelperError, match="--retire-previous-now"):
        parse_argv(["brand-clear", "shop", "--retire-previous-now"])


def test_keys_rotate_gives_a_new_active_key_and_keeps_the_old_one_a_while(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    before = fake.realms["shop"].keys["active_kid"]
    lines, notices = run_keys_rotate(paths, AdminClient(fake), "shop", "operator:ssh")
    assert fake.realms["shop"].keys["active_kid"] != before
    assert "24 hours" in lines[0] and "--retire-previous-now" in lines[0]
    assert notices == ["The signing key of realm shop was rotated by the owner."]


def test_keys_rotate_can_drop_the_old_key_at_once(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    lines, notices = run_keys_rotate(paths, AdminClient(fake), "shop", "operator:ssh", retire_previous_now=True)
    assert "dropped at once" in lines[0] and "dropped at once" in notices[0]


def test_brand_clear_returns_the_realm_to_the_built_in_look(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))
    assert fake.realms["shop"].brand
    lines, notices = run_brand_clear(paths, AdminClient(fake), "shop", "operator:ssh")
    assert not fake.realms["shop"].brand
    entry = realms.load(paths)["realms"]["shop"]
    assert entry["brand_digest"] is None and entry["brand_assets"] == []
    assert entry["revision"] == fake.realms["shop"].revision
    assert "built-in look again" in lines[0]
    assert "shop still declares identity.brand" in lines[1]
    assert len(notices) == 1


def test_brand_clear_on_a_realm_without_a_brand_changes_nothing(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    revision = fake.realms["shop"].revision
    lines, notices = run_brand_clear(paths, AdminClient(fake), "shop", "operator:ssh")
    assert "already has the built-in look" in lines[0] and notices == []
    assert fake.realms["shop"].revision == revision


def test_brand_clear_refuses_a_realm_that_is_not_ready(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))
    fake.set_state("shop", "awaiting_finalise")
    with pytest.raises(HelperError, match="awaiting_finalise"):
        run_brand_clear(paths, AdminClient(fake), "shop", "operator:ssh")


def test_the_helper_runs_the_new_verbs_as_root(box, monkeypatch, capsys) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))
    monkeypatch.setattr("boxmunge.commands.identity_ensure._euid", lambda: 0)
    monkeypatch.setattr("boxmunge.commands.identity_ensure.repair_auth_host_list", lambda p: None)
    monkeypatch.setattr("boxmunge.identity.notices.deliver", lambda *a, **k: None)
    assert main(["keys-rotate", "shop", "--retire-previous-now"], paths=paths, idp_factory=lambda: AdminClient(fake)) == 0
    assert "dropped at once" in capsys.readouterr().out
    assert main(["brand-clear", "shop"], paths=paths, idp_factory=lambda: AdminClient(fake)) == 0
    assert "built-in look again" in capsys.readouterr().out
