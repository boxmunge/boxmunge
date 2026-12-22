"""Inventory classification and the canned-Docker inventory."""
from __future__ import annotations

import json

import pytest

from boxmunge.project_builder import BUILDKIT_IMAGE
from boxmunge.userns import inventory as inv_mod
from boxmunge.userns.inventory import Inventory, classify, take_inventory


@pytest.mark.parametrize("mount, name, kind", [
    ({"Type": "bind", "Source": "{p}/shop/uploads", "RW": True}, "shop-app-1", "data"),
    ({"Type": "bind", "Source": "{p}/shop/conf", "RW": False}, "shop-app-1", "readable"),
    ({"Type": "bind", "Source": "{p}", "RW": True}, "shop-app-1", "refuse"),
    ({"Type": "bind", "Source": "{c}/Caddyfile", "RW": False}, "boxmunge-caddy", "platform"),
    ({"Type": "bind", "Source": "{c}/logs", "RW": True}, "boxmunge-caddy", "refuse"),
    ({"Type": "bind", "Source": "{p}", "RW": True}, "boxmunge-system", "system"),
    ({"Type": "bind", "Source": "/etc", "RW": False}, "shop-app-1", "refuse"),
    ({"Type": "volume", "Name": "x"}, "shop-app-1", "volume"),
    ({"Type": "tmpfs"}, "shop-app-1", "tmpfs"),
    ({"Type": "npipe"}, "shop-app-1", "refuse"),
])
def test_classify(paths, mount, name, kind) -> None:
    mount = {**mount, "Source": mount.get("Source", "").format(p=paths.projects, c=paths.caddy)}
    assert classify(mount, name, paths) == kind


def _docker(paths, tmp_path, *, worker=False):
    full, empty, loose = (tmp_path / v for v in ("full", "empty", "loose"))
    for d in (full, empty, loose):
        d.mkdir()
    (full / "row").write_text("42")
    (loose / "f").write_text("x")
    containers = [
        {"Id": "c1", "Name": "/shop-db-1", "Image": "sha256:img", "State": {"Running": False},
         "Config": {"Image": "postgres:16@sha256:" + "f" * 64,
                    "Labels": {"com.docker.compose.project": "shop",
                               "com.docker.compose.service": "db"}},
         "HostConfig": {}, "Mounts": [
             {"Type": "volume", "Name": "a" * 64, "Destination": "/var/lib/postgresql/data", "RW": True},
             {"Type": "bind", "Source": f"{paths.projects}/shop/uploads/", "Destination": "/u",
              "RW": True}]},
    ]
    volumes = [
        {"Name": "a" * 64, "Driver": "local", "Labels": {"com.docker.volume.anonymous": ""},
         "Mountpoint": str(full), "Options": None},
        {"Name": "shop_cache", "Driver": "local", "Labels": {"com.docker.compose.volume": "cache"},
         "Mountpoint": str(empty), "Options": None},
        {"Name": "old_data", "Driver": "local", "Labels": None, "Mountpoint": str(loose), "Options": {}},
    ]
    if worker:
        containers.append({
            "Id": "w1", "Name": "/boxmunge-build-shop", "Image": "sha256:buildkit",
            "State": {"Running": False}, "HostConfig": {},
            "Config": {"Image": BUILDKIT_IMAGE,
                       "Labels": {"boxmunge.build-spec": "0123456789abcdef"}},
            "Mounts": [{"Type": "volume", "Name": "boxmunge-build-shop",
                        "Destination": "/home/user/.local/share/buildkit", "RW": True}]})
        volumes.append({"Name": "boxmunge-build-shop", "Driver": "local", "Labels": None,
                        "Mountpoint": str(loose), "Options": None})
        # Caches whose worker is gone (pruned): this release's and an earlier one's.
        volumes.append({"Name": "boxmunge-build-blog.cache", "Driver": "local",
                        "Labels": {"boxmunge.build-cache": "990:990:host"},
                        "Mountpoint": str(loose), "Options": None})
        volumes.append({"Name": "boxmunge-build-old", "Driver": "local", "Labels": None,
                        "Mountpoint": str(loose), "Options": None})
        # Named like a cache but not made as one: data, carried.
        volumes.append({"Name": "boxmunge-build-x.cache", "Driver": "local",
                        "Labels": {"com.docker.compose.project": "x",
                                   "boxmunge.build-cache": "1:1:host"},
                        "Mountpoint": str(loose), "Options": None})
        # A cache's one-shot a daemon crash left behind: not the project's.
        containers.append({
            "Id": "o1", "Name": "/eager_turing", "Image": "sha256:buildkit", "State": {"Running": False},
            "HostConfig": {}, "Mounts": [],
            "Config": {"Image": BUILDKIT_IMAGE,
                       "Labels": {"boxmunge.build-cache-chown": "boxmunge-build-shop.cache"}}})
        # A project service that sets the worker label is still the project's.
        containers.append({
            "Id": "i1", "Name": "/shop-web-1", "Image": "sha256:img", "State": {"Running": False},
            "HostConfig": {}, "Mounts": [],
            "Config": {"Image": "postgres:16@sha256:" + "f" * 64,
                       "Labels": {"boxmunge.build-spec": "x", "com.docker.compose.project": "shop",
                                  "com.docker.compose.service": "web"}}})

    def run(cmd, capture=False, timeout=None):
        class R:
            stdout = ""
        r = R()
        if cmd[:3] == ["docker", "ps", "-aq"]:
            r.stdout = "c1\nw1\no1\ni1\n" if worker else "c1\n"
        elif cmd[:3] == ["docker", "volume", "ls"]:
            r.stdout = "\n".join(v["Name"] for v in volumes)
        elif cmd[:3] == ["docker", "image", "ls"]:
            assert "-a" in cmd
            r.stdout = "sha256:img\nsha256:loose\nsha256:img\n"
        elif cmd[:3] == ["docker", "network", "ls"]:
            assert cmd[3:] == ["-q", "--no-trunc"]  # every network, whatever its driver
            r.stdout = "b0\nb1\nb2\nh0\nm0\n"
        elif cmd[:3] == ["docker", "network", "inspect"]:
            assert cmd[3:] == ["b0", "b1", "b2", "h0", "m0"]
            r.stdout = json.dumps([
                {"Name": "bridge", "Id": "b0" * 32, "Driver": "bridge"},
                {"Name": "boxmunge-proxy", "Id": "0123456789ab" + "f" * 52, "Driver": "bridge",
                 "IPAM": {"Config": [{"Subnet": "172.30.0.0/16"}]}, "Options": None,
                 "Labels": {}},
                {"Name": "shop_default", "Id": "e" * 64, "Driver": "bridge",
                 "Options": {"com.docker.network.bridge.name": "br-shop"}},
                {"Name": "host", "Id": "a" * 64, "Driver": "host"},
                {"Name": "shop_lan", "Id": "c" * 64, "Driver": "macvlan"}])
        elif cmd[:3] == ["docker", "container", "inspect"]:
            r.stdout = json.dumps(containers)
        elif cmd[:3] == ["docker", "volume", "inspect"]:
            r.stdout = json.dumps([v for v in volumes if v["Name"] in cmd[3:]])
        elif cmd[:3] == ["docker", "image", "inspect"]:
            assert cmd[3:] == ["sha256:img", "sha256:loose"]
            r.stdout = json.dumps([{"Id": "sha256:img", "Size": 10,
                                    "RepoTags": ["postgres:16", "postgres@sha256:" + "f" * 64]},
                                   {"Id": "sha256:loose", "RepoTags": None, "Size": 5}])
        else:
            raise AssertionError(cmd)
        return r
    return run


def _info(monkeypatch, **info) -> None:
    monkeypatch.setattr(inv_mod, "docker_info", lambda: {
        "Driver": "overlayfs", "DriverStatus": [["driver-type", "io.containerd.snapshotter.v1"]],
        "DockerRootDir": "/var/lib/docker", "ServerVersion": "29.9.0",
        "Containerd": {"Address": "/run/containerd/containerd.sock",
                       "Namespaces": {"Containers": "moby", "Plugins": "plugins.moby"}}, **info})


def test_inventory_from_docker(paths, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(inv_mod, "_run", _docker(paths, tmp_path))
    _info(monkeypatch)
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    inv = take_inventory(paths)
    assert (inv.driver, inv.driver_type) == ("overlayfs", inv_mod.CONTAINERD_STORE)
    assert (inv.containerd_address, inv.containerd_namespace) == (
        "/run/containerd/containerd.sock", "moby")
    by_name = {v.name: v for v in inv.volumes}
    assert by_name["a" * 64].anonymous and by_name["a" * 64].has_data and by_name["a" * 64].attached
    assert not by_name["shop_cache"].anonymous and not by_name["shop_cache"].has_data
    assert not by_name["old_data"].anonymous and not by_name["old_data"].attached
    assert inv.containers[0].mounts[0].kind == "anonymous"
    assert inv.data_binds() == [f"{paths.projects}/shop/uploads"]  # normalised
    assert [i.in_use for i in inv.images] == [True, False]
    assert inv.images[0].refs == ["postgres:16@sha256:" + "f" * 64] and inv.images[0].carried
    assert inv.images[0].tags == ["postgres:16"]  # the containerd store's name@digest is no tag
    assert not inv.images[1].carried
    assert inv.network == {"driver": "bridge", "ipam": {"Config": [{"Subnet": "172.30.0.0/16"}]},
                           "options": {}, "labels": {}, "ipv6": False}
    assert inv.edge_network == {}  # this daemon has none
    # docker0 is every daemon's; a host or macvlan network has no bridge interface.
    assert inv.bridges == ["br-0123456789ab", "br-shop"]
    assert Inventory.from_json(json.loads(json.dumps(inv.to_json()))) == inv


def test_an_inventory_lists_and_inspects_the_networks_once(paths, tmp_path, monkeypatch) -> None:
    """The proxy network's settings and the bridges come from one listing."""
    docker, calls = _docker(paths, tmp_path), []
    monkeypatch.setattr(inv_mod, "_run", lambda cmd, **kw: (calls.append(cmd), docker(cmd, **kw))[1])
    _info(monkeypatch)
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    take_inventory(paths)
    assert [c[:3] for c in calls if c[1] == "network"] == [["docker", "network", "ls"],
                                                           ["docker", "network", "inspect"]]


def test_no_proxy_network_and_no_network_at_all(monkeypatch) -> None:
    class R:
        stdout = "h0\n"
    monkeypatch.setattr(inv_mod, "_run", lambda cmd, **kw: R())
    monkeypatch.setattr(inv_mod, "_json", lambda cmd: [{"Name": "host", "Id": "a" * 64,
                                                        "Driver": "host"}])
    assert inv_mod._networks() == ({}, {}, [])
    R.stdout = ""
    monkeypatch.setattr(inv_mod, "_json", lambda cmd: pytest.fail("nothing to inspect"))
    assert inv_mod._networks() == ({}, {}, [])


def test_recorded_data_no_container_mounts_is_carried(paths, tmp_path, monkeypatch) -> None:
    project = paths.project_dir("shop")
    (project / "media").mkdir(parents=True)
    (project / "media" / "row").write_text("42")  # data a stopped service left
    (project / "media-staging").mkdir()
    (project / "uploads-staging").mkdir()  # the copy of the mounted uploads
    (project / "compose.yml").write_text("services:\n  app:\n    image: x\n")
    (project / ".releases").mkdir()
    (project / ".releases" / "data-dirs.json").write_text(
        json.dumps({"version": 1, "data_dirs": ["media", "gone"]}))
    monkeypatch.setattr(inv_mod, "_run", _docker(paths, tmp_path))
    _info(monkeypatch)
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    assert take_inventory(paths).data_binds() == [
        str(project / "media"), str(project / "media-staging"),
        f"{paths.projects}/shop/uploads", str(project / "uploads-staging")]


def test_running_state_survives_a_reinventory_after_quiesce(paths, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(inv_mod, "_run", _docker(paths, tmp_path))
    _info(monkeypatch, Driver="overlay2", DriverStatus=[])
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    earlier = take_inventory(paths)
    earlier.containers[0].running = True
    later = take_inventory(paths).with_running_from(earlier)
    assert later.containers[0].running and later.driver_type == ""


def test_containers_removed_since_are_kept_for_the_bring_up(paths, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(inv_mod, "_run", _docker(paths, tmp_path))
    _info(monkeypatch, Driver="overlay2", DriverStatus=[])
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    earlier = take_inventory(paths)
    earlier.containers[0].running = True
    later = Inventory("overlay2", "", "/v", "29.9.0").with_running_from(earlier)
    assert [(c.id, c.running) for c in later.containers] == [("c1", True)]


def test_a_tree_inside_another_is_shifted_with_it_not_again() -> None:
    """data-dirs records `storage` for ./storage/pg: shifting storage and then
    storage/pg would find pg's ids shifted already and refuse, the box down."""
    assert inv_mod.outermost({"/p/storage/pg", "/p/storage", "/p/storage-staging", "/p/st"}) == [
        "/p/st", "/p/storage", "/p/storage-staging"]
    inv = Inventory("overlay2", "", "/v", "29.9.0", record_data=["/p/storage"], containers=[
        inv_mod.ContainerEntry("c", "c", "p", "db", "i", True, False, "", "", "", "", [
            inv_mod.MountEntry("bind", "/p/storage/pg", "/d", True, "", "data")])])
    assert inv.data_binds() == ["/p/storage"]


def test_build_workers_and_their_caches_are_not_carried(paths, tmp_path, monkeypatch) -> None:
    """A project's build worker is a cache the migration removes, not a container to carry."""
    monkeypatch.setattr(inv_mod, "_run", _docker(paths, tmp_path, worker=True))
    _info(monkeypatch)
    monkeypatch.setattr(inv_mod, "load_registered_projects", lambda p: {"shop"})
    inv = take_inventory(paths)
    assert [c.name for c in inv.containers] == ["shop-db-1", "shop-web-1"]
    names = {v.name for v in inv.volumes}
    assert not names & {"boxmunge-build-shop", "boxmunge-build-blog.cache", "boxmunge-build-old"}
    assert "boxmunge-build-x.cache" in names
    assert [c.name for c in inv_mod.take_containers(paths)] == ["shop-db-1", "shop-web-1"]


def test_the_edge_network_is_recorded_with_its_ipv6(monkeypatch) -> None:
    """The migration recreates Caddy's edge network from this (engine)."""
    class R:
        stdout = "p\ne\n"
    ipam = {"Config": [{"Subnet": "172.20.0.0/16"}, {"Subnet": "fd62:6d65:6467::/64"}]}
    monkeypatch.setattr(inv_mod, "_run", lambda cmd, **kw: R())
    monkeypatch.setattr(inv_mod, "_json", lambda cmd: [
        {"Name": "boxmunge-proxy", "Id": "p" * 64, "Driver": "bridge", "EnableIPv6": False,
         "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]}},
        {"Name": "boxmunge-edge", "Id": "e" * 64, "Driver": "bridge", "EnableIPv6": True,
         "IPAM": ipam, "Labels": {"com.boxmunge.network": "edge"}}])
    proxy, edge, bridges = inv_mod._networks()
    assert proxy["ipv6"] is False
    assert edge == {"driver": "bridge", "ipam": ipam, "options": {},
                    "labels": {"com.boxmunge.network": "edge"}, "ipv6": True}
    assert bridges == ["br-eeeeeeeeeeee", "br-pppppppppppp"]


def test_a_journal_from_before_the_edge_network_still_loads() -> None:
    doc = Inventory("overlay2", "", "/var/lib/docker", "29.9.0").to_json()
    del doc["edge_network"]
    assert Inventory.from_json(doc).edge_network == {}
