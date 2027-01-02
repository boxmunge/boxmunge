# SPDX-License-Identifier: Apache-2.0
"""A project is enrolled when it is registered, and its access ends when it is deleted."""
import os
import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from boxmunge import consent_snapshot_client as client
from boxmunge import plugin_consent_snapshot, plugin_policy
from boxmunge.access import edit, enrolment, migration, plugin_grants, store
from boxmunge.access.ids import IdKind, format_time, mint
from boxmunge.access.schema import AgentPrincipal, Credential, PresetGrant
from boxmunge.api.principal import Principal
from boxmunge.commands import project_cmd
from boxmunge.commands.add_git_project_cmd import run_add_git_project
from boxmunge.commands.project_delete_cmd import run_project_delete
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.project_registry import add_project, is_registered
from tests.access_helpers import make_key
from tests.api.test_project_scope import invoker, refused
from tests.git_helpers import origin_with
from tests.test_plugin_consent_snapshot import active

REAL = {"enrol": client.enrol, "end": client.end}   # before the suite's stub


@pytest.fixture(autouse=True)
def helper(paths, monkeypatch):
    """The real client, with the root helper run in-process. Its `fail` holds the
    operations that fail, and `calls` what was asked."""
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    monkeypatch.setattr(project_cmd, "BoxPaths", lambda: paths)
    paths.audit_log.touch()
    state = SimpleNamespace(fail=set(), calls=[])

    def run(argv, **_):
        operation, project = argv[-2:]
        state.calls.append((operation, project))
        if operation in state.fail:
            return SimpleNamespace(returncode=1, stderr=b"no")
        try:
            getattr(plugin_consent_snapshot, operation)(paths, project)
        except (OSError, ValueError) as exc:
            return SimpleNamespace(returncode=1, stderr=str(exc).encode())
        return SimpleNamespace(returncode=0, stderr=b"")
    monkeypatch.setattr(client, "subprocess", SimpleNamespace(
        run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    for name, function in REAL.items():
        monkeypatch.setattr(client, name, function)
    return state


@pytest.fixture
def box(paths):
    """A box that is already on the access file, with no projects."""
    (paths.state / "projects.txt").write_text("")
    BoxConsent.create_empty(paths)
    return paths


def project_key(paths, project="shop"):
    """Give a project key access to *project*; the session it opens."""
    made = {}

    def mutate(work):
        when, pid, cid = format_time(work.now), mint(IdKind.PRINCIPAL), mint(IdKind.CREDENTIAL)
        key = make_key(5)
        work.access = edit.add_principal(work.access, pid, AgentPrincipal("ci", when, work.access.owner, None))
        work.access = edit.add_credential(work.access, work.ledger, cid, Credential(
            principal=pid, kind=key.kind, fingerprint=key.fingerprint, public_key=key.line, label="ci",
            added_at=when, expires_at=format_time(work.now + timedelta(days=30)), origin="test", reinstates=None))
        grant = PresetGrant(mint(IdKind.GRANT), pid, work.access.projects[project].id, "maintain", when,
                            work.access.owner, None, None)
        work.access = edit.add_grant(work.access, grant)
        made["principal"] = Principal.project_agent(pid, "ssh", cid, (grant,))
    store.change(paths, mutate)
    api = invoker(paths, lambda: store.load_view(paths))
    return lambda name, params=None: api.invoke(name, params or {}, made["principal"]).data


def logged(call):
    return [entry["msg"] for entry in call("oplog.query", {"project": "shop"})["entries"]]


def by_command(paths, tmp_path):
    project_cmd.cmd_project_add(["shop"])


def by_git(paths, tmp_path):
    manifest = ("id: 01TESTULID0000000000000001\nproject: shop\nsource: git\nref: main\n"
                "repo: git@example.com:o/r.git\nhosts:\n  - shop.example.com\n"
                "services:\n  web:\n    port: 8080\n    routes:\n      - path: /\n")
    repo, _ = origin_with(tmp_path, {"manifest.yml": manifest, "compose.yml": "services:\n  web:\n    image: nginx\n"})
    assert run_add_git_project("shop", str(repo), paths, ref="main") == 0


def by_mcp(paths, tmp_path):
    from boxmunge import mcp_tools
    answer = mcp_tools._tool_project_add("shop")
    assert answer["success"], answer


@pytest.mark.parametrize("route, entry", [(by_command, "Project registered"), (by_git, "Added git project from"),
                                          (by_mcp, None)])
def test_every_route_enrols_before_its_log_entry(box, tmp_path, monkeypatch, route, entry):
    monkeypatch.setattr("boxmunge.mcp_tools._get_paths", lambda: box)
    route(box, tmp_path)
    row = store.load_view(box).access.projects["shop"]
    assert row.origin == enrolment.ORIGIN
    if entry:
        assert any(msg.startswith(entry) for msg in logged(project_key(box)))


def test_enrolling_grants_nothing_and_changes_no_row(box, helper):
    add_project("blog", box)
    blog = store.load_view(box).access.projects["blog"]
    assert add_project("shop", box) is True
    before = box.access_file.read_bytes()
    assert add_project("shop", box) is True
    assert box.access_file.read_bytes() == before
    access = store.load_view(box).access
    assert access.grants == () and access.projects["blog"] == blog
    assert helper.calls == [("publish", "blog"), ("publish", "shop"), ("publish", "shop")]


def test_a_name_used_again_is_a_new_enrolment(box, monkeypatch):
    add_project("shop", box)
    old, key = store.load_view(box).access.projects["shop"], project_key(box)
    assert run_project_delete("shop", box, yes=True) == 0
    assert "shop" not in store.load_view(box).access.projects
    later = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=1)
    monkeypatch.setattr(store, "now", lambda: later)
    add_project("shop", box)
    new = store.load_view(box).access.projects["shop"]
    assert new.id != old.id and new.enrolled_at == format_time(later)
    refused(key, "project.get", {"project": "shop"})


def test_a_project_root_could_not_enrol_stays_registered(box, helper, capsys):
    helper.fail = {"publish"}
    with pytest.raises(SystemExit) as stop:
        project_cmd.cmd_project_add(["shop"])
    out, err = capsys.readouterr()
    assert stop.value.code == 1 and is_registered("shop", box)
    assert "Project 'shop' registered." in out
    assert "is registered but not enrolled" in err
    assert f"sudo {box.bin / 'boxmunge-consent-snapshot'} publish shop" in err
    helper.fail = set()
    project_cmd.cmd_project_add(["shop"])
    assert enrolment.live(box, "shop")


def test_the_mcp_tool_fails_when_the_project_is_not_enrolled(box, helper, monkeypatch):
    from boxmunge import mcp_tools
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: box)
    helper.fail = {"publish"}
    answer = mcp_tools._tool_project_add("shop")
    assert answer["exit_code"] == 1 and "not enrolled" in " ".join(answer["messages"])


# --- what root checks ---------------------------------------------------------

@pytest.mark.parametrize("name, registry, why", [
    ("shop", "", "not registered"), ("shop", None, "not registered"), ("../shop", "shop\n", "Invalid project name"),
    ("*", "shop\n", "Invalid project name"), ("boxmunge-x", "boxmunge-x\n", "reserved")])
def test_root_enrols_only_a_registered_project(box, name, registry, why):
    file = box.state / "projects.txt"
    file.unlink() if registry is None else file.write_text(registry)
    with pytest.raises(ValueError, match=why):
        plugin_consent_snapshot.publish(box, name)
    assert not store.load_view(box).access.projects


def test_root_does_not_enrol_a_plugin(box, monkeypatch):
    (box.state / "projects.txt").write_text("shop\n")
    monkeypatch.setattr(plugin_consent_snapshot.plugin_store, "installed", lambda paths: {"shop": {}})
    with pytest.raises(ValueError, match="plugin name"):
        plugin_consent_snapshot.publish(box, "shop")
    assert not store.load_view(box).access.projects


def test_a_deployed_project_without_its_release_is_still_an_error(box):
    active(box)
    (box.project_dir("shop") / ".releases/live.json").unlink()
    (box.project_dir("shop") / "manifest.yml").unlink()
    with pytest.raises((OSError, ValueError)):
        plugin_consent_snapshot.publish(box, "shop")


def test_a_damaged_deploy_record_is_still_an_error(box):
    active(box)
    box.project_deploy_state("shop").write_text("{broken")
    with pytest.raises((OSError, ValueError)):
        plugin_consent_snapshot.publish(box, "shop")


def test_a_missing_registry_does_not_end_access(box):
    add_project("shop", box)
    (box.state / "projects.txt").unlink()
    with pytest.raises(ValueError, match="does not exist.*was not ended") as refusal:
        plugin_consent_snapshot.remove(box, "shop")
    assert f"touch {box.state / 'projects.txt'}" in str(refusal.value)
    assert enrolment.live(box, "shop")


def test_a_box_not_yet_moved_registers_the_project_without_enrolling_it(paths, capsys):
    (paths.state / "projects.txt").write_text("")
    (paths.config / "plugin-access.yml").write_text("version: 1\nentries: {}\n")
    assert add_project("shop", paths) is False
    assert is_registered("shop", paths) and not paths.access_file.exists()
    assert "not enrolled" in capsys.readouterr().err


# --- a deletion cut short -----------------------------------------------------

def cut_short(paths, helper):
    """shop is deleted, but the helper could not end its access. Its key's calls."""
    add_project("shop", paths)
    key = project_key(paths)
    assert key("project.get", {"project": "shop"})
    helper.fail = {"remove"}
    assert run_project_delete("shop", paths, yes=True) == 1
    assert not is_registered("shop", paths) and enrolment.live(paths, "shop")
    return key


def test_a_new_project_does_not_get_a_deleted_ones_access(box, helper, capsys):
    BoxConsent.add(box, "blog", "optimus", "observe", "root")
    key = cut_short(box, helper)
    err = capsys.readouterr().err
    assert "access to 'shop' has not ended" in err and "boxmunge-consent-snapshot remove shop" in err
    old = enrolment.live(box, "shop").id
    helper.fail = set()
    add_project("shop", box)
    assert enrolment.live(box, "shop").id != old
    refused(key, "project.get", {"project": "shop"})
    assert "blog" in BoxConsent.load(box).entries


def test_an_add_is_refused_while_the_old_access_cannot_end(box, helper):
    cut_short(box, helper)
    with pytest.raises(ValueError, match="still has access that could not be ended"):
        add_project("shop", box)
    assert not is_registered("shop", box)


def test_an_add_is_refused_when_the_access_file_cannot_be_read(box):
    add_project("blog", box)
    box.access_file.write_text("{broken")
    with pytest.raises(ValueError):
        add_project("shop", box)
    assert not is_registered("shop", box)


def test_an_add_is_refused_when_the_access_file_is_missing(box):
    box.access_file.unlink()
    with pytest.raises(ValueError):
        add_project("shop", box)
    assert not is_registered("shop", box)


def test_access_given_to_the_name_before_any_project_had_it_is_kept(box, helper, capsys):
    store.change(box, lambda work: plugin_grants.project_id(work, "shop", migration.UNREGISTERED_ORIGIN))
    held = enrolment.live(box, "shop")
    BoxConsent.add(box, "shop", "optimus", "observe", "root")
    project_cmd.cmd_project_add(["shop"])
    assert enrolment.live(box, "shop") == held
    assert "optimus" in capsys.readouterr().out
    assert ("remove", "shop") not in helper.calls
    assert RootFlags.load(box) == RootFlags()


# --- the tombstone file and the size limit --------------------------------------

def test_registering_and_deleting_again_and_again_adds_no_tombstone(box):
    BoxConsent.add(box, "blog", "optimus", "observe", "root")
    BoxConsent.remove(box, "blog", "optimus")
    before, seen = box.access_tombstones.read_bytes(), set()
    registry = box.state / "projects.txt"
    for _ in range(5):
        registry.write_text("shop\n")
        plugin_consent_snapshot.publish(box, "shop")
        seen.add(enrolment.live(box, "shop").id)
        registry.write_text("")
        plugin_consent_snapshot.remove(box, "shop")
        assert enrolment.live(box, "shop") is None
    assert len(seen) == 5 and before and box.access_tombstones.read_bytes() == before
    assert not store.load_view(box).ledger.fault


def test_ending_a_project_with_anything_on_it_leaves_tombstones(box):
    for give in (lambda: BoxConsent.add(box, "shop", "optimus", "observe", "root"), lambda: project_key(box)):
        add_project("shop", box)
        give()
        held = enrolment.live(box, "shop").id
        (box.state / "projects.txt").write_text("")
        plugin_consent_snapshot.remove(box, "shop")
        assert store.load_view(box).revocation(held)


def test_a_stop_before_an_unused_enrolment_is_gone_is_finished_by_the_next_remove(box, monkeypatch):
    add_project("shop", box)
    (box.state / "projects.txt").write_text("")
    with monkeypatch.context() as patch:
        patch.setattr(store, "write_access", lambda *args: (_ for _ in ()).throw(OSError("disk full")))
        with pytest.raises(OSError, match="disk full"):
            plugin_consent_snapshot.remove(box, "shop")
    assert enrolment.live(box, "shop")
    plugin_consent_snapshot.remove(box, "shop")
    assert enrolment.live(box, "shop") is None and not box.access_tombstones.exists()


def test_enrolling_stops_early_and_leaves_room_for_keys_and_grants(box, monkeypatch, capsys):
    add_project("shop", box)
    limit = len(box.access_file.read_bytes()) * 5 // 4 + 20       # shop is just within four fifths
    monkeypatch.setattr("boxmunge.access.schema.ACCESS_MAX_BYTES", limit)
    for module in (store, enrolment):
        monkeypatch.setattr(module, "ACCESS_MAX_BYTES", limit)
    before = box.access_file.read_bytes()
    assert add_project("blog", box) is False
    said = capsys.readouterr().err
    assert "80%" in said and "1 project, 0 keys and 0 grants" in said and "project-delete" in said
    assert box.access_file.read_bytes() == before
    assert add_project("shop", box) is True                       # an enrolled one is not refused
    (box.state / "projects.txt").write_text("")
    plugin_consent_snapshot.remove(box, "shop")
    assert add_project("blog", box) is True
