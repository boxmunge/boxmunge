# SPDX-License-Identifier: Apache-2.0
"""The owner's `keys-rotate`, `brand-clear` and `journal-quota` steps, against the fake identity service."""
import pytest

from boxmunge.commands.identity_admin_cmd import run_brand_clear, run_journal_quota, run_keys_rotate
from boxmunge.commands.identity_ensure import main
from boxmunge.identity import realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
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


@pytest.mark.parametrize("refusals, code, calls", [(2, "conflict", 3), (3, "conflict", 3), (1, "internal", 1)])
def test_keys_rotate_is_tried_again_a_few_times_while_changes_wait(box, refusals, code, calls) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    idp, seen = AdminClient(fake), []

    def call(op, args, real=idp.call):
        if op == "keys.rotate":
            seen.append(args)
            if len(seen) <= refusals:
                raise IdentityRefusal(op, code, None, "Changes are still being written.", "Retry.")
        return real(op, args)
    idp.call = call
    before = fake.realms["shop"].keys["active_kid"]
    if refusals < calls:
        run_keys_rotate(paths, idp, "shop", "operator:ssh")
    else:
        with pytest.raises(HelperError if code == "conflict" else IdentityRefusal, match="still being written"):
            run_keys_rotate(paths, idp, "shop", "operator:ssh")
    assert len(seen) == calls and (fake.realms["shop"].keys["active_kid"] != before) == (refusals < calls)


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


@pytest.mark.parametrize("args", [[], ["63"], ["65537"], ["-1"], ["1e3"], ["\u0661\u0662\u0668"], ["128", "extra"], ["9" * 5000]])
def test_journal_quota_takes_one_whole_number_in_range(args) -> None:
    with pytest.raises(HelperError, match="journal-quota <realm> <MiB>"):
        parse_argv(["journal-quota", "shop", *args])


def test_a_ttl_of_thousands_of_digits_is_a_usage_refusal() -> None:
    with pytest.raises(HelperError, match="--ttl"):
        parse_argv(["invite", "shop", "--ttl", "9" * 5000])


@pytest.mark.parametrize("mib", [64, 65536])
def test_journal_quota_accepts_the_ends_of_the_range(mib) -> None:
    assert parse_argv(["journal-quota", "shop", str(mib)]).journal_quota_mib == mib


def test_journal_quota_changes_only_the_quota_and_a_later_deploy_keeps_it(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop", brand=True))
    fake.realms["shop"].display_name = "The Shop"
    before = dict(fake.realms["shop"].brand)
    lines, notices = run_journal_quota(paths, AdminClient(fake), "shop", "operator:ssh", journal_quota_mib=2048)
    realm = fake.realms["shop"]
    assert realm.limits == {"journal_quota_mib": 2048}
    assert realm.display_name == "The Shop" and realm.brand == before and set(realm.clients) == {"shop"}
    assert realms.load(paths)["realms"]["shop"]["revision"] == realm.revision
    assert "2048 MiB (it was the default)" in lines[0]
    assert notices == ["The journal quota of realm shop was set to 2048 MiB by the owner."]
    deploy(prov, "shop", block("shop"))
    assert fake.realms["shop"].limits == {"journal_quota_mib": 2048}
    lines, _ = run_journal_quota(paths, AdminClient(fake), "shop", "operator:ssh", journal_quota_mib=4096)
    assert "it was 2048 MiB" in lines[0]


def test_journal_quota_already_set_changes_nothing(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    run_journal_quota(paths, AdminClient(fake), "shop", "operator:ssh", journal_quota_mib=2048)
    revision = fake.realms["shop"].revision
    lines, notices = run_journal_quota(paths, AdminClient(fake), "shop", "operator:ssh", journal_quota_mib=2048)
    assert "already 2048 MiB" in lines[0] and notices == [] and fake.realms["shop"].revision == revision


def test_journal_quota_refuses_a_realm_that_is_not_ready(box) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    fake.set_state("shop", "awaiting_finalise")
    with pytest.raises(HelperError, match="Nothing was changed"):
        run_journal_quota(paths, AdminClient(fake), "shop", "operator:ssh", journal_quota_mib=2048)


def test_journal_quota_through_the_helper(box, monkeypatch, capsys) -> None:
    paths, fake, prov = box
    deploy(prov, "shop", block("shop"))
    monkeypatch.setattr("boxmunge.commands.identity_ensure._euid", lambda: 0)
    monkeypatch.setattr("boxmunge.commands.identity_ensure.repair_auth_host_list", lambda p: None)
    monkeypatch.setattr("boxmunge.identity.notices.deliver", lambda *a, **k: None)
    monkeypatch.delenv("SUDO_USER", raising=False)
    argv, factory = ["journal-quota", "shop", "2048"], lambda: AdminClient(fake)
    assert main(argv, paths=paths, idp_factory=factory) == 0
    assert "2048 MiB" in capsys.readouterr().out
    monkeypatch.setenv("SUDO_USER", "deploy")
    assert main(argv, paths=paths, idp_factory=factory) == 64
    assert "sudo boxmunge-server identity journal-quota shop 2048" in capsys.readouterr().err
