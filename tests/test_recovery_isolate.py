# SPDX-License-Identifier: Apache-2.0
"""The separate copy a rehearsal starts (recovery.isolate), and the proof
that it shares nothing (recovery.proof). The proof is tried on its own as
well: it must refuse what the builder would never write.

tests/integration/test_rehearsal_docker.py does the same with real Compose.
"""
from __future__ import annotations

import copy as copying
import json
import os
from pathlib import Path

import pytest

from boxmunge import compose_guard, docker
from boxmunge.recovery import COULD_NOT_RUN, Ended, cleanup, isolate, private, proof
from boxmunge.staging_isolation import identities
from tests.recovery_helpers import IMAGES, fails, manifest, model, resolved


class Bench:
    """A live project directory and one run's directory."""

    def __init__(self, paths) -> None:
        self.live = paths.project_dir("shop")
        self.live.mkdir(parents=True)
        self.run_dir = cleanup.new_run(paths, "shop")
        self.label = cleanup.label(self.run_dir)
        self.model = model("shop")

    @property
    def web(self) -> dict:
        return self.model["services"]["web"]

    def build(self, services=("db", "web")) -> isolate.Copy:
        return isolate.build(self.model, "shop", self.live, self.run_dir,
                             {s: IMAGES[s] for s in services})

    def resolved(self) -> dict:
        return resolved(self.run_dir, "shop-rehearsal")

    def problems(self, found: dict) -> list[str]:
        live = [("production", identities(self.model, "shop", self.live))]
        return proof.problems(found, "shop-rehearsal", self.label, self.run_dir, live)

    def refusal(self) -> str:
        with pytest.raises(Ended) as e:
            self.build()
        assert (e.value.outcome, e.value.cause) == (COULD_NOT_RUN, "isolation")
        return e.value.reason

    def bind(self, name: str, *, read_only: bool, target: str = "/t") -> dict:
        return {"type": "bind", "source": str(self.live / name), "target": target,
                **({"read_only": True} if read_only else {})}


@pytest.fixture
def bench(paths) -> Bench:
    return Bench(paths)


def test_the_copy_has_nothing_of_the_host_or_the_proxy(bench: Bench) -> None:
    bench.build()
    found = bench.resolved()
    assert bench.problems(found) == []
    web = found["services"]["web"]
    assert not {"build", "container_name", "ports"} & set(web)
    assert web["networks"] == {"default": None} and web["restart"] == "no"
    assert web["image"] == IMAGES["web"]
    assert set(found["networks"]) == {"default"} and found["networks"]["default"]["internal"]
    assert found["volumes"]["dbdata"]["name"] == "shop-rehearsal_dbdata"


def test_a_service_on_the_proxy_alone_gets_a_network_of_the_copys(bench: Bench) -> None:
    bench.web["networks"] = {"boxmunge-proxy": None}
    bench.build()
    assert bench.resolved()["services"]["web"]["networks"] == {"rehearsal": None}
    assert bench.problems(bench.resolved()) == []


def test_external_and_named_volumes_become_new_ones(bench: Bench) -> None:
    bench.model["volumes"]["dbdata"] = {"name": "shared", "external": True}
    bench.build()
    assert bench.resolved()["volumes"]["dbdata"] == {
        "name": "shop-rehearsal_dbdata", "labels": {cleanup.LABEL: bench.label}}


def test_files_that_are_read_are_copied(bench: Bench) -> None:
    (bench.live / "conf").mkdir()
    (bench.live / "conf" / "app.ini").write_text("live")
    (bench.live / "app.env").write_text("KEY=1\n")
    bench.web["volumes"] = [bench.bind("conf", read_only=True)]
    bench.web["env_file"] = [{"path": str(bench.live / "app.env")},
                             {"path": str(bench.live / "none.env"), "required": False}]
    bench.build()
    web = bench.resolved()["services"]["web"]
    mount = web["volumes"][0]
    assert Path(mount["source"]).is_relative_to(bench.run_dir) and mount["read_only"] is True
    assert (Path(mount["source"]) / "app.ini").read_text() == "live"
    env = Path(web["env_file"][0]["path"])
    assert env.read_text() == "KEY=1\n" and env.parent.stat().st_mode & 0o777 == 0o700
    assert bench.problems(bench.resolved()) == []


def test_a_copy_a_service_reads_keeps_its_owner_and_an_env_file_is_deploys(
        bench: Bench, monkeypatch) -> None:
    (bench.live / "key").write_text("k")
    (bench.live / "app.env").write_text("KEY=1\n")
    bench.web["volumes"] = [bench.bind("key", read_only=True)]
    bench.web["env_file"] = [{"path": str(bench.live / "app.env")}]
    kept, deploys = [], []
    real = isolate.copy_entry_nofollow

    def copy(src: int, name: str, dest: int, *, keep_owner: bool) -> None:
        kept.append((name, keep_owner))
        real(src, name, dest, keep_owner=keep_owner)
    monkeypatch.setattr(isolate, "copy_entry_nofollow", copy)
    monkeypatch.setattr(isolate, "chown_tree_deploy",
                        lambda holder: deploys.extend(p.name for p in holder.iterdir()))
    bench.build()
    assert sorted(kept) == [("app.env", False), ("key", True)] and deploys == ["app.env"]


def test_a_directory_that_is_written_starts_as_an_empty_volume(bench: Bench) -> None:
    (bench.live / "uploads").mkdir(mode=0o750)
    (bench.live / "uploads" / "photo").write_text("live data")
    bench.web["volumes"] = [bench.bind("uploads", read_only=False)]
    # Another service reads the same directory: it must see the same volume.
    bench.model["services"]["db"]["volumes"].append(bench.bind("uploads", read_only=True))
    made = bench.build()
    found = bench.resolved()
    ours, theirs = (found["services"][s]["volumes"][-1] for s in ("web", "db"))
    assert ours["type"] == theirs["type"] == "volume" and ours["source"] == theirs["source"]
    assert theirs["read_only"] is True
    assert made.owners[ours["source"]] == (os.getuid(), (bench.live / "uploads").stat().st_gid,
                                           0o750)
    assert not list(bench.run_dir.rglob("photo"))


def test_directories_with_like_names_stay_apart(bench: Bench) -> None:
    for name in ("a-b", "a_b"):
        (bench.live / name).mkdir()
    bench.web["volumes"] = [bench.bind("a-b", read_only=False, target="/1"),
                            bench.bind("a_b", read_only=False, target="/2")]
    bench.build()
    one, two = bench.resolved()["services"]["web"]["volumes"]
    assert one["source"] != two["source"]


@pytest.mark.parametrize("setting, value", [
    ("privileged", True), ("devices", [{"source": "/dev/fuse"}]), ("pid", "host"),
    ("ipc", "host"), ("userns_mode", "host"), ("uts", "host"), ("cgroup", "host"),
    ("cgroup_parent", "x"), ("volumes_from", ["container:shop-db-1"]), ("gpus", "all"),
    ("network_mode", "host"), ("network_mode", "service:db"), ("network_mode", "container:x"),
    ("dns", ["9.9.9.9"]), ("device_cgroup_rules", ["a"]), ("a_new_setting", "x"),
    ("deploy", {"resources": {"reservations": {"devices": [{"driver": "nvidia"}]}}}),
])
def test_a_setting_a_copy_cannot_have_refuses_by_name(bench: Bench, setting, value) -> None:
    bench.web[setting] = value
    reason = bench.refusal()
    assert "service web" in reason and (setting in reason or "device" in reason)


@pytest.mark.parametrize("source", [
    "/var/run/docker.sock", "/", "{live}", "{live}/../other/data", "/opt/shared"])
def test_a_mount_from_outside_the_project_refuses(bench: Bench, source) -> None:
    bench.web["volumes"] = [{"type": "bind", "source": source.format(live=bench.live),
                             "target": "/t", "read_only": True}]
    assert "not a file or directory of the project's own" in bench.refusal()


def test_other_mounts_that_cannot_be_separate_refuse(bench: Bench) -> None:
    bench.web["volumes"] = [{"type": "npipe", "source": "x", "target": "/t"}]
    assert "'npipe'" in bench.refusal()


def test_a_live_link_or_missing_file_refuses(bench: Bench) -> None:
    (bench.live / "link").symlink_to("/etc/hosts")
    bench.web["volumes"] = [bench.bind("link", read_only=True)]
    assert "not a plain file" in bench.refusal()


@pytest.mark.parametrize("error, advised", [
    (PermissionError(13, "Permission denied"), True),
    (PermissionError("key belongs to 10001:1000"), True), (OSError(5, "I/O error"), False)])
def test_a_file_private_to_another_user_says_what_its_owner_can_do(
        bench: Bench, monkeypatch, error, advised) -> None:
    (bench.live / "key").write_text("k")
    bench.web["volumes"] = [bench.bind("key", read_only=True)]
    bench.web["secrets"] = [{"source": "key", "target": "key"}]
    bench.model["secrets"] = {"key": {"file": str(bench.live / "key")}}
    monkeypatch.setattr(isolate, "copy_entry_nofollow", fails(error))
    monkeypatch.setattr(private, "read_bytes_nofollow", fails(error))
    said = [bench.refusal()]
    with pytest.raises(Ended) as e:   # looked at first, for the values to leave out
        private.service_values(bench.model, ["web"], "shop")
    assert e.value.lasting == advised
    said.append(e.value.reason)
    for reason in said:
        assert str(bench.live / "key") in reason and str(error) in reason
        assert ("in the bundle" in reason and "`secrets set`" in reason) == advised
        if advised:   # a key is never to be shipped readable by everyone
            assert reason.index("`secrets set`") < reason.index("nothing secret in it: ship")
        assert "sudo" not in reason and private.Private().scrub(reason) == reason


def test_a_mount_inside_a_written_directory_refuses(bench: Bench) -> None:
    (bench.live / "data" / "sub").mkdir(parents=True)
    bench.web["volumes"] = [bench.bind("data", read_only=False),
                            bench.bind("data/sub", read_only=True, target="/u")]
    assert "another mount writes" in bench.refusal()


def test_too_much_to_copy_refuses(bench: Bench, monkeypatch) -> None:
    monkeypatch.setattr(isolate, "COPY_LIMIT", 3)
    (bench.live / "big").write_text("four")
    bench.web["volumes"] = [bench.bind("big", read_only=True)]
    assert "more than" in bench.refusal()


def test_only_what_the_checks_need_is_started(bench: Bench) -> None:
    bench.model["services"]["worker"] = {"image": "x"}
    bench.model["services"]["cache"] = {"image": "y"}
    bench.model["services"]["db"]["depends_on"] = {"cache": {"condition": "service_started"}}
    assert isolate.wanted_services(manifest("shop"), "db", bench.model) == ["cache", "db", "web"]


def test_the_copy_is_started_without_a_pull_or_a_build(bench: Bench, monkeypatch) -> None:
    """Whatever the project's own pull_policy and build say."""
    bench.web["pull_policy"] = "always"
    made = bench.build()
    assert not {"pull_policy", "build"} & set(made.model["services"]["web"])
    asked = []
    monkeypatch.setattr(docker, "_run", lambda cmd, **_kw: asked.append(cmd))
    for how in ({"start": False}, {"services": ["db"]}, {"force_recreate": True}):
        compose_guard.compose_up_rehearsal(bench.run_dir, made.project,
                                           compose_file=isolate.COMPOSE_FILE, **how)
    assert len(asked) == 3
    for cmd in asked:
        assert cmd[cmd.index("--pull") + 1] == "never" and "--no-build" in cmd
        assert "--build" not in cmd


# -- the proof, on models the builder does not write ------------------------------

def _set(path: str, value):
    def change(found: dict) -> None:
        *way, last = path.split("/")
        for key in way:
            found = found[key]
        found[last] = value
    return change


@pytest.mark.parametrize("change, said", [
    (_set("name", "shop"), "Compose project is 'shop'"),
    (_set("services", {}), "no services"),
    (_set("services/web/privileged", True), "privileged is set"),
    (_set("services/web/ports", [{"target": 80}]), "ports is set"),
    (_set("services/web/container_name", "x"), "container_name is set"),
    (_set("services/web/pid", "host"), "pid is set"),
    (_set("services/web/devices", ["/dev/sda"]), "devices is set"),
    (_set("services/web/build", {"context": "."}), "build is set"),
    (_set("services/web/image", None), "not an image ID"),
    (_set("services/web/image", "boxmunge.invalid/shop/web:latest"), "not an image ID"),
    (_set("services/web/restart", "always"), "would be restarted"),
    (_set("services/web/logging", {"driver": "syslog"}), "log could go elsewhere"),
    (_set("services/web/labels", {}), "the run's label"),
    (_set("services/web/network_mode", "host"), "network_mode is 'host'"),
    (_set("services/web/networks", {}), "on no network"),
    (_set("services/web/networks", {"boxmunge-proxy": None}), "it joins boxmunge-proxy"),
    (_set("services/web/env_file", ["/live/.env"]), "reads the live file /live/.env"),
    (_set("services/web/deploy", {"replicas": 3}), "more than limits"),
    (_set("services/web/volumes", [{"type": "bind", "source": "/var/run/docker.sock",
                                    "target": "/s", "read_only": True}]), "the live path"),
    (_set("services/web/volumes", [{"type": "volume", "source": "x", "target": "/d"}]),
     "not the rehearsal's"),
    (_set("services/web/volumes", [{"type": "cluster", "source": "x", "target": "/d"}]),
     "mounted from 'cluster'"),
    (_set("networks/default/internal", False), "not a plain internal one"),
    (_set("networks/default/external", True), "not a plain internal one"),
    (_set("networks/default/driver_opts", {}), "not a plain internal one"),
    (_set("networks/default/ipam", {"config": [{"subnet": "10.0.0.0/8"}]}), "not a plain"),
    (_set("networks/default/name", "shop_default"), "shared with production: network"),
    (_set("volumes/dbdata/name", "shop_dbdata"), "shared with production: volume"),
    (_set("volumes/dbdata/external", True), "not a plain local one"),
    (_set("volumes/dbdata/driver_opts", {"device": "/live"}), "not a plain local one"),
    (_set("volumes/dbdata/labels", {}), "the run's label"),
    (_set("secrets", {"s": {"name": "shop-rehearsal_s", "file": "/live/s"}}), "the live file"),
    (_set("configs", {"c": {"name": "c", "external": True}}), "not a file or text"),
    (_set("include", ["x"]), "top-level 'include'"),
])
def test_the_proof_refuses(bench: Bench, change, said) -> None:
    bench.build()
    found = bench.resolved()
    assert bench.problems(copying.deepcopy(found)) == []
    change(found)
    assert any(said in problem for problem in bench.problems(found)), bench.problems(found)


def test_a_writable_host_path_is_refused_even_in_the_runs_directory(bench: Bench) -> None:
    bench.build()
    found = bench.resolved()
    found["services"]["web"]["volumes"] = [
        {"type": "bind", "source": str(bench.run_dir / "x"), "target": "/x"}]
    assert any("writable host path" in p for p in bench.problems(found))
    found["services"]["web"]["volumes"][0] |= {
        "read_only": True, "source": f"{bench.run_dir}/../../../projects/shop"}
    assert any("live path" in p for p in bench.problems(found))


def test_a_name_shared_with_staging_is_refused(bench: Bench) -> None:
    bench.build()
    staging = {"services": {"web": {"image": "x", "container_name": "shop-rehearsal-web-1"}}}
    found = proof.problems(bench.resolved(), "shop-rehearsal", bench.label, bench.run_dir,
                           [("staging", identities(staging, "shop-staging", bench.live))])
    assert found == ["shared with staging: container name shop-rehearsal-web-1"]


def test_prove_reads_what_compose_makes_of_the_file(bench: Bench, monkeypatch) -> None:
    made = bench.build()

    def altered(directory, _files, project, **_kw):
        found = json.loads(json.dumps(resolved(directory, project)))
        found["networks"]["default"]["internal"] = False
        return found
    monkeypatch.setattr(isolate, "resolve_deployed_config", altered)
    with pytest.raises(Ended, match="could not be shown to be separate"):
        made.prove([])
