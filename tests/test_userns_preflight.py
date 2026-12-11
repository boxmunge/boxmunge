"""Phase 0: each refusal lists its offenders; the verdict line always prints."""
from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from boxmunge.userns import preflight as pf
from boxmunge.userns import preflight_checks as checks
from boxmunge.userns.inventory import ContainerEntry, ImageEntry, Inventory, MountEntry, VolumeEntry
from boxmunge.userns.journal import FORWARD, ROLLBACK
from boxmunge.userns.shift import Scan

S = 1048576


@pytest.fixture
def quiet(monkeypatch, paths, tmp_path):
    root = tmp_path / "var-lib-docker"
    (root / "volumes").mkdir(parents=True)
    monkeypatch.setattr(checks, "DEFAULT_DATA_ROOT", str(root))
    monkeypatch.setattr(pf, "compose_version_problem", lambda: None)
    monkeypatch.setattr(checks, "scan_tree", lambda tree, s, d: Scan([], 1))
    monkeypatch.setattr(checks, "image_high_ids", lambda image_id: [])
    monkeypatch.setattr(checks, "_run", lambda *a, **kw: pytest.fail(f"ran {a}"))
    monkeypatch.setattr(pf, "_undeclared_root", lambda paths, r: None)
    monkeypatch.setattr(pf, "_compose_users", lambda paths, inv, r: None)
    paths.config_file.write_text("hostname: h\nbackup_remote: \"remote:box\"\n")
    return root


def _inv(docker_root, **kw) -> Inventory:
    return Inventory(**{"driver": "overlay2", "driver_type": "", "root": str(docker_root),
                        "server_version": "29.9.0", "projects": ["shop"], **kw})


def _container(**kw) -> ContainerEntry:
    base = dict(id="c1", name="shop-app-1", compose_project="shop", service="app",
                image_id="sha256:i", running=False, privileged=False, pid="", network="",
                ipc="", userns="", mounts=[])
    return ContainerEntry(**{**base, **kw})


def _run(paths, inv, direction=FORWARD):
    return pf.preflight(paths, inv, direction=direction, offset=S,
                        images_dir=Path(inv.root) / "img")


def test_a_clean_box_is_ready(paths, quiet) -> None:
    report = _run(paths, _inv(quiet))
    assert report.ok and report.text().endswith("VERDICT: ready")
    assert "prior store: overlay2 (graph driver)" in report.text()


def test_host_namespaces_old_docker_and_drivers_are_refused(paths, quiet) -> None:
    inv = _inv(quiet, server_version="27.5.1",
               containers=[_container(ipc="host"), _container(id="c2", name="shop-x-1",
                                                              privileged=True)],
               volumes=[VolumeEntry("nfs", "local", {"type": "nfs"}, {}, str(quiet), False,
                                    False, False)])
    text = _run(paths, inv).text()
    assert "older than 28.0" in text and "ipc cannot run" in text and "privileged cannot run" in text
    assert "only plain local volumes" in text and "VERDICT: not ready" in text


@pytest.mark.parametrize("kw, needle", [
    ({"remapped": True}, "already remaps"),
    ({"driver": "btrfs"}, "supports overlay2 and the containerd store"),
    ({"root": "/srv/docker"}, "supports only"),
])
def test_only_an_unremapped_overlay_store_at_the_default_root_migrates(paths, quiet, kw,
                                                                       needle) -> None:
    assert needle in _run(paths, _inv(quiet, **kw)).text()


SYSTEM, MANAGED = "/run/containerd/containerd.sock", "/var/run/docker/containerd/containerd.sock"
_C8D = {"driver": "overlayfs", "driver_type": checks.CONTAINERD_STORE}


@pytest.mark.parametrize("address, namespace, needle", [
    ("", "", "reports no containerd address and namespace"),
    ("/srv/c.sock", "moby", "uses containerd at /srv/c.sock"),
    (SYSTEM, "box", "containerd namespace is 'box', not 'moby'"),
])
def test_a_containerd_the_commit_could_not_find_again_is_refused(paths, quiet, address,
                                                                 namespace, needle) -> None:
    inv = _inv(quiet, **_C8D, containerd_address=address, containerd_namespace=namespace)
    assert needle in _run(paths, inv).text()


@pytest.mark.parametrize("address", [SYSTEM, MANAGED])
def test_dockerds_own_or_the_system_containerd_migrates(paths, quiet, address) -> None:
    inv = _inv(quiet, **_C8D, containerd_address=address, containerd_namespace="moby")
    assert "containerd" not in "\n".join(_run(paths, inv).refusals)


def test_containerd_namespace_in_daemon_json_is_refused(paths, quiet, monkeypatch,
                                                        tmp_path) -> None:
    (tmp_path / "etc" / "docker").mkdir(parents=True)
    (tmp_path / "etc" / "docker" / "daemon.json").write_text('{"containerd-namespace": "moby"}')
    monkeypatch.setattr(pf.userns_offset, "ETC", tmp_path / "etc")
    assert "containerd-namespace is set" in _run(paths, _inv(quiet)).text()


def test_containers_boxmunge_does_not_run_are_refused(paths, quiet) -> None:
    inv = _inv(quiet, containers=[
        _container(name="portainer", compose_project=""),
        _container(id="c2", name="shop-staging-app-1", compose_project="shop-staging"),
        _container(id="c3", name="boxmunge-caddy", compose_project="caddy")])
    text = _run(paths, inv).text()
    assert "container portainer (no compose project)" in text
    assert "unstage shop first" in text and "boxmunge-caddy" not in text


def test_a_bind_outside_the_project_and_caddy_config_is_refused(paths, quiet) -> None:
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "bind", "/etc", "/host-etc", False, "", "refuse")])])
    assert "mounts /etc at /host-etc" in _run(paths, inv).text()


def test_anonymous_data_is_refused_with_adopt_guidance(paths, quiet) -> None:
    anon = "a" * 64
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "volume", "", "/var/lib/postgresql/data", True, anon, "anonymous")])],
        volumes=[VolumeEntry(anon, "local", {}, {}, str(quiet), True, True, True)])
    text = _run(paths, inv).text()
    assert "boxmunge data adopt shop app:/var/lib/postgresql/data <name>" in text


def test_a_dangling_anonymous_volume_holding_data_is_archived(paths, quiet) -> None:
    data = quiet / "volumes" / ("b" * 64) / "_data"
    data.mkdir(parents=True)
    (data / "row").write_text("42")
    inv = _inv(quiet, volumes=[VolumeEntry("b" * 64, "local", {}, {}, str(data), False, True,
                                           True)])
    text = _run(paths, inv).text()
    assert "orphan anonymous volume " + "b" * 64 in text
    assert "will be archived" in text and "REFUSED:" not in text


def test_high_ids_in_an_image_are_refused(paths, quiet, monkeypatch) -> None:
    monkeypatch.setattr(checks, "image_high_ids", lambda image_id: ["big (70000:70000)"])
    inv = _inv(quiet, images=[ImageEntry("sha256:i", ["x:1"], 1, True),
                              ImageEntry("sha256:u", [], 1, False)])
    text = _run(paths, inv).text()
    assert "ids above 65535" in text and "1 image(s) with no tag that no container runs" in text


def test_shift_problems_are_refused_per_tree(paths, quiet, monkeypatch) -> None:
    monkeypatch.setattr(checks, "scan_tree", lambda tree, s, d: Scan(["x: uid 70000"], 3))
    uploads = paths.project_dir("shop") / "uploads"
    uploads.mkdir(parents=True)
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "bind", str(uploads), "/u", True, "", "data")])])
    report = _run(paths, inv)
    assert f"{uploads}: x: uid 70000" in report.text() and report.files == 3


def test_unreadable_read_only_bind_is_refused_but_not_the_caddyfile(paths, quiet) -> None:
    conf = paths.project_dir("shop") / "conf"
    conf.mkdir(parents=True)
    (conf / "secret.ini").write_text("x")
    (conf / "secret.ini").chmod(0o600)
    paths.caddyfile.write_text("x")
    paths.caddyfile.chmod(0o640)
    inv = _inv(quiet, containers=[
        _container(mounts=[MountEntry("bind", str(conf), "/c", False, "", "readable")]),
        _container(id="c2", name="boxmunge-caddy", compose_project="caddy", mounts=[
            MountEntry("bind", str(paths.caddyfile), "/etc/caddy/Caddyfile", False, "",
                       "platform")])])
    text = _run(paths, inv).text()
    assert "secret.ini" in text and "REFUSED: read-only bind " + str(conf) in text
    assert f"REFUSED: read-only bind {paths.caddyfile}" not in text
    assert f"{paths.caddyfile} is made 0644" in text


def test_rollback_skips_the_forward_only_checks(paths, quiet) -> None:
    paths.probation.parent.mkdir(parents=True, exist_ok=True)
    paths.probation.write_text("{}")
    inv = _inv(quiet, containers=[_container(ipc="host")], remapped=True)
    assert _run(paths, inv, direction=ROLLBACK).ok
    assert "probation" in _run(paths, inv).text()


def test_a_staged_release_is_refused(paths, quiet) -> None:
    (paths.project_releases("shop") / "staged").mkdir(parents=True)
    text = _run(paths, _inv(quiet)).text()
    assert "shop: a release is staged" in text
    assert "shop: a release is staged" in _run(paths, _inv(quiet), ROLLBACK).text()


def test_an_open_install_transaction_is_refused(paths, quiet, monkeypatch) -> None:
    monkeypatch.setattr(pf, "open_install_reason", lambda paths, p: f"{p}: install open")
    assert "REFUSED: shop: install open" in _run(paths, _inv(quiet)).text()


@pytest.mark.parametrize("record", ["project_paused_state", "project_quarantine_state"])
def test_a_lifecycle_record_that_cannot_be_read_is_refused(paths, quiet, tmp_path,
                                                          record) -> None:
    """A dangling link at a pause or quarantine record's name is a record
    that cannot be read: refused, never taken as "not paused" (which would
    also skip the project's pre-migration backup) or a crash."""
    getattr(paths, record)("shop").symlink_to(tmp_path / "gone.json")
    report = _run(paths, _inv(quiet))
    assert not report.ok and "REFUSED: shop: " in report.text()
    assert "symlink" in report.text()
    # The refusal says what is wrong; no note claims it is paused.
    assert "shop is paused" not in report.text()


def test_a_paused_project_is_noted_as_getting_no_backup(paths, quiet) -> None:
    from boxmunge.pause import mark_pause_complete, write_paused_state
    write_paused_state("shop", paths)
    mark_pause_complete("shop", paths)
    assert "shop is paused: it gets no pre-migration backup" in _run(paths, _inv(quiet)).text()


def test_a_project_without_a_binds_record_is_reported(paths, quiet) -> None:
    uploads = paths.project_dir("shop") / "uploads"
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "bind", str(uploads), "/u", True, "", "data")])])
    text = _run(paths, inv).text()
    assert "shop: no binds record" in text and "uploads" in text


def test_data_no_container_mounts_is_reported(paths, quiet) -> None:
    (paths.project_data("shop") / "uploads").mkdir(parents=True)
    (paths.project_data("shop") / "old").mkdir()
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "bind", str(paths.project_data("shop") / "uploads"), "/u", True, "", "data")])])
    text = _run(paths, inv).text()
    assert f"{paths.project_data('shop') / 'old'} is not mounted by any container" in text
    assert "data/uploads is not mounted" not in text


def test_missing_backup_remote_is_a_note(paths, quiet) -> None:
    paths.config_file.write_text("hostname: h\n")
    report = _run(paths, _inv(quiet))
    assert report.ok
    assert "NOTE: no off-site backup configured" in report.text()
    assert "--accept-no-offsite-backup" in report.text()


def test_undeclared_root_services_are_refused_with_the_line_to_add(paths, quiet,
                                                                   monkeypatch) -> None:
    monkeypatch.undo()  # the real _undeclared_root, over the users check's answer
    monkeypatch.setattr("boxmunge.health_checks.service_users.pending_declarations",
                        lambda paths: (["shop/db (postgres:16)"], ["blog: unreadable"]))
    r = checks.Report()
    pf._undeclared_root(paths, r)
    assert any("shop/db (postgres:16) runs as its image's root" in x
               and "services.db: security: {user: image" in x for x in r.refusals)
    assert "cannot tell who a service runs as: blog: unreadable" in r.refusals


_COMPOSE_USERS = pf._compose_users  # before the quiet fixture stands it in


def test_compose_user_ids_a_remapped_daemon_cannot_map_are_refused(paths) -> None:
    project = paths.project_dir("shop")
    project.mkdir(parents=True)
    (project / "manifest.yml").write_text("project: shop\n")
    (project / "compose.yml").write_text(
        "services:\n  app:\n    image: x\n    user: \"70000:70000\"\n"
        "  ok:\n    image: y\n    user: \"1000\"\n")
    r = checks.Report()
    _COMPOSE_USERS(paths, Inventory("overlay2", "", "/v", "29.9.0", projects=["shop"]), r)
    assert r.refusals and all("shop: service app: user = '70000:70000': id 70000 is above "
                              "65535" in x for x in r.refusals)


def test_tarballs_a_stopped_run_wrote_need_no_new_space(paths, quiet, monkeypatch) -> None:
    images_dir = Path(_inv(quiet).root) / "img"
    images_dir.mkdir()
    (images_dir / "a.tar").write_bytes(b"x" * 1000)
    free = type("U", (), {"free": 2500})()
    monkeypatch.setattr(checks.shutil, "disk_usage", lambda p: free)
    inv = _inv(quiet, images=[ImageEntry("sha256:i", ["x:1"], 1000, True)])
    assert _run(paths, inv).ok  # 3300 needed, 1000 of it written already
    (images_dir / "a.tar").unlink()
    text = _run(paths, inv).text()
    assert "GB free on" in text and "GB needed" in text
    assert "sudo docker image prune -a -f" in text
    assert "removes images no container uses; pulled or rebuilt when next needed" in text
    assert text.splitlines()[0].endswith("Nothing was changed.")


@pytest.mark.parametrize("direction", [FORWARD, ROLLBACK])
def test_a_registry_that_does_not_answer_is_refused_before_any_downtime(paths, quiet,
                                                                      monkeypatch, direction):
    pulled = []

    def pull(cmd, capture=False, timeout=None):
        pulled.append(cmd[3])
        if "down" in cmd[3]:
            raise checks.DockerError("dial tcp: i/o timeout")
    monkeypatch.setattr(checks, "_run", pull)
    inv = _inv(quiet, images=[
        ImageEntry("sha256:a", [], 1, True, refs=["up.example/a@sha256:" + "1" * 64]),
        ImageEntry("sha256:b", ["b:1"], 1, True, refs=["down.example/b@sha256:" + "2" * 64]),
        ImageEntry("sha256:c", ["c:1"], 1, True)])
    text = _run(paths, inv, direction).text()
    assert pulled == ["down.example/b@sha256:" + "2" * 64, "up.example/a@sha256:" + "1" * 64]
    assert "REFUSED: down.example/b@sha256:" in text and "registry did not answer" in text
    assert "up.example" not in text.split("NOTE")[0]


@pytest.mark.parametrize("next_elapse,state,scheduled", [
    ("300000000", "inactive", True),
    ("infinity", "inactive", False),
    ("0", "failed", False),
    ("n/a", "inactive", False),
    ("", "inactive", False),
    ("infinity", "active", True),
    ("infinity", "activating", True),
])
def test_an_interrupted_upgrade_is_refused(paths, quiet, monkeypatch,
                                          next_elapse, state, scheduled) -> None:
    def systemctl(cmd, **kwargs):
        assert kwargs["timeout"] == 5
        output = (f"NextElapseUSecMonotonic={next_elapse}\nNextElapseUSecRealtime=0\n"
                  if cmd[-1].endswith(".timer") else f"ActiveState={state}\n")
        return subprocess.CompletedProcess(cmd, 0, output)
    monkeypatch.setattr(pf.subprocess, "run", systemctl)
    (paths.root / "env-b").mkdir()
    (paths.root / "env-b" / "upgrade-inflight").write_text("1.5.0")
    text = _run(paths, _inv(quiet)).text()
    assert "an upgrade or its rollback was interrupted" in text and "env-b/upgrade-inflight" in text
    assert ("check-probation finishes it within minutes" in text) == scheduled
    assert ("sudo systemctl restart boxmunge-health.timer" in text) != scheduled
    if not scheduled:
        assert "supervisor with sudo access (the deploy shell cannot do this)" in text


@pytest.mark.parametrize("failure", [FileNotFoundError(), subprocess.TimeoutExpired("systemctl", 5)])
def test_interrupted_upgrade_with_unreadable_timer_requires_supervisor(paths, quiet, monkeypatch,
                                                                      failure):
    def systemctl(*args, **kwargs):
        raise failure
    monkeypatch.setattr(pf.subprocess, "run", systemctl)
    (paths.root / "env-b").mkdir()
    (paths.root / "env-b" / "upgrade-inflight").touch()
    text = _run(paths, _inv(quiet)).text()
    assert "sudo systemctl restart boxmunge-health.timer" in text
    assert "finishes it within minutes" not in text


@pytest.mark.parametrize("direction", [FORWARD, ROLLBACK])
def test_plugins_ui_and_keys_each_refuse_forward_and_rollback(paths, quiet, direction):
    (paths.config / "plugins.yml").write_text("version: 1\nplugins:\n  demo: {grants: [read]}\n")
    (paths.config / "ui.json").write_text("{}")
    (paths.config / "app-keys").mkdir()
    (paths.config / "app-keys" / "demo").write_text("key")
    report = _run(paths, _inv(quiet), direction)
    assert len(report.refusals) == 3
    assert all("On 0.12, which has no such commands, the supervisor removes each path" in r
               for r in report.refusals)


@pytest.mark.parametrize("leftover", [
    "config/ui-admission.key", "config/ui-admission.pub", "config/ui-proof.key",
    "config/ui-proxy.key", "config/ui-state/session", "caddy/sites/boxmunge-ui.conf",
    "gate/runtime/", "projects/.boxmunge-plugin-provision/"])
def test_a_partial_ui_setup_without_ui_json_refuses(paths, quiet, leftover):
    target = paths.root / leftover.rstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.mkdir() if leftover.endswith("/") else target.write_text("x")
    report = _run(paths, _inv(quiet), ROLLBACK)
    named = target.parent if target.parent.name == "ui-state" else target
    assert any(str(named) in r and "ui teardown" in r for r in report.refusals)


@pytest.mark.parametrize("direction", [FORWARD, ROLLBACK])
def test_an_empty_ui_sites_directory_left_by_013_does_not_refuse(paths, quiet, direction):
    """Every 0.13 install makes caddy/ui-sites; teardown or a failed
    probation leaves it empty, which must not close the rollback window."""
    (paths.caddy / "ui-sites").mkdir(parents=True)
    assert _run(paths, _inv(quiet), direction).ok


@pytest.mark.parametrize("name", ["boxmunge-ui.conf", "other.conf"])
def test_a_file_in_ui_sites_refuses_with_the_removal_remedy(paths, quiet, name):
    target = paths.caddy / "ui-sites" / name
    target.parent.mkdir(parents=True)
    target.write_text("auth.example.com {\n}\n")
    report = _run(paths, _inv(quiet), ROLLBACK)
    named = target if name == "boxmunge-ui.conf" else target.parent
    hits = [r for r in report.refusals if str(named) in r]
    assert len(hits) == 1, report.refusals
    assert "sudo rm -r <path>" in hits[0]


@pytest.mark.parametrize("direction", [FORWARD, ROLLBACK])
def test_the_empty_ui_state_directory_every_013_install_makes_does_not_refuse(paths, quiet, direction):
    """A box back on 0.12 after a failed 0.13 probation keeps 0.13's empty
    config/ui-state; its rollback window must stay open."""
    (paths.config / "ui-state").mkdir(mode=0o700)
    assert _run(paths, _inv(quiet), direction).ok


def test_empty_ui_registries_and_key_directory_do_not_refuse(paths, quiet):
    (paths.config / "plugins.yml").write_text("version: 1\nplugins: {}\n")
    (paths.config / "app-keys").mkdir()
    assert _run(paths, _inv(quiet)).ok


@pytest.mark.parametrize("text", ["demo: {}\n", "false\n"])
def test_unfamiliar_or_malformed_plugin_registration_shapes_refuse(paths, quiet, text):
    (paths.config / "plugins.yml").write_text(text)
    report = _run(paths, _inv(quiet))
    assert not report.ok and "removes each path named here by hand" in report.text()


def test_downtime_estimate_is_a_range(paths, quiet):
    inv = _inv(quiet, images=[ImageEntry("sha256:i", ["x:1"], 100000000, True)],
               containers=[_container(mounts=[MountEntry("bind", str(paths.caddyfile),
                                                      "/Caddyfile", False, "", "platform")])])
    assert "estimated downtime: about 42-85 s" in _run(paths, inv).text()


def test_rollback_describes_the_restored_caddyfile_mode(paths, quiet):
    inv = _inv(quiet, containers=[_container(mounts=[MountEntry(
        "bind", str(paths.caddyfile), "/Caddyfile", False, "", "platform")])])
    text = _run(paths, inv, ROLLBACK).text()
    assert "normally 0640" in text and "is made 0644" not in text


def test_special_plugin_registration_files_refuse_without_reading(paths, quiet):
    import os
    plugins = paths.config / "plugins.yml"
    os.mkfifo(plugins)
    report = _run(paths, _inv(quiet))
    assert not report.ok and "not a regular file" in report.text()


@pytest.mark.parametrize("kind", ["symlink", "oversize"])
def test_plugin_registrations_refuse_links_and_excessive_reads(paths, quiet, monkeypatch,
                                                             tmp_path, kind):
    from boxmunge.userns import ui_state
    plugins = paths.config / "plugins.yml"
    if kind == "symlink":
        target = tmp_path / "empty-registrations.yml"
        target.write_text("plugins: {}\n")
        plugins.symlink_to(target)
        needle = "cannot inspect"
    else:
        monkeypatch.setattr(ui_state, "_PLUGIN_BYTES", 32)
        plugins.write_text("#" + "x" * 64)
        needle = "larger than 32 bytes"
    report = _run(paths, _inv(quiet))
    assert not report.ok and needle in report.text()
