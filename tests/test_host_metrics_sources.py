# SPDX-License-Identifier: Apache-2.0
"""host_metrics parsers and readers against fixture /proc, /sys and cgroup trees."""
from __future__ import annotations

from pathlib import Path

import pytest

from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics import MAPPING, NOT_MAPPED, UNREADABLE, Missing
from boxmunge.host_metrics.cgroups import (
    ContainerMap, parse_cgroup_path, parse_cpu_stat, parse_inspect, parse_io_stat, parse_memory,
)
from boxmunge.host_metrics.procfs import (
    BoxSources, parse_cpu, parse_diskstats, parse_meminfo, parse_net_dev,
)

STAT = """cpu  1000 50 300 8000 100 10 20 5 40 0
cpu0 500 25 150 4000 50 5 10 2 20 0
cpu1 500 25 150 4000 50 5 10 3 20 0
intr 12345
ctxt 999
"""
MEMINFO = "MemTotal:        8000000 kB\nMemFree:  100 kB\nMemAvailable:    6000000 kB\nBuffers: 1 kB\n"
NET_DEV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 5000      10    0    0    0     0          0         0     5000      10    0    0    0     0       0          0
  eth0: 1000000   900    0    0    0     0          0         0   2000000    800    0    0    0     0       0          0
docker0: 777      7    0    0    0     0          0         0      777      7    0    0    0     0       0          0
veth1a2b: 888     8    0    0    0     0          0         0      888      8    0    0    0     0       0          0
"""
DISKSTATS = """   8       0 sda 100 0 2000 50 200 0 4000 80 0 100 130 0 0 0 0 0 0
   8       1 sda1 90 0 1800 40 190 0 3900 70 0 90 110 0 0 0 0 0 0
   7       0 loop0 5 0 40 1 0 0 0 0 0 1 1 0 0 0 0 0 0
 253       0 dm-0 80 0 1500 30 150 0 3000 60 0 80 90 0 0 0 0 0 0
"""
INSPECT = ("aaa111|4242|bridge|shop\n"
           "bbb222|4343|container:aaa111|shop\n"
           "ccc333|0|bridge|shop\n"
           "ddd444|4444|bridge|someone-elses\n")


SYNC = lambda work: work()  # noqa: E731 - run the container map refresh inline


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def box(tmp_path: Path) -> tuple[Path, Path]:
    proc, sys = tmp_path / "proc", tmp_path / "sys"
    _write(proc / "stat", STAT)
    _write(proc / "meminfo", MEMINFO)
    _write(proc / "net" / "dev", NET_DEV)
    _write(proc / "diskstats", DISKSTATS)
    (sys / "class" / "net").mkdir(parents=True)
    for name in ("docker0", "veth1a2b", "lo"):
        (sys / "devices" / "virtual" / "net" / name).mkdir(parents=True)
        (sys / "class" / "net" / name).symlink_to(sys / "devices" / "virtual" / "net" / name)
    (sys / "devices" / "pci0000:00" / "net" / "eth0").mkdir(parents=True)
    (sys / "class" / "net" / "eth0").symlink_to(sys / "devices" / "pci0000:00" / "net" / "eth0")
    (sys / "devices" / "pci0000:00" / "sda").mkdir(parents=True)
    (sys / "devices" / "virtual" / "block" / "loop0").mkdir(parents=True)
    (sys / "devices" / "virtual" / "block" / "dm-0").mkdir(parents=True)
    (sys / "block").mkdir()
    (sys / "block" / "sda").symlink_to(sys / "devices" / "pci0000:00" / "sda")
    (sys / "block" / "loop0").symlink_to(sys / "devices" / "virtual" / "block" / "loop0")
    (sys / "block" / "dm-0").symlink_to(sys / "devices" / "virtual" / "block" / "dm-0")
    return proc, sys


def test_proc_parsers_read_real_layouts() -> None:
    # busy = total - idle - iowait over the first eight counters (guest is inside user).
    assert parse_cpu(STAT) == (1000 + 50 + 300 + 10 + 20 + 5, 9485, 2)
    assert parse_meminfo(MEMINFO) == (8000000 * 1024, 6000000 * 1024)
    assert parse_net_dev(NET_DEV, lambda name: name == "eth0") == (1000000, 2000000)
    assert parse_diskstats(DISKSTATS, {"sda"}.__contains__) == (2000 * 512, 4000 * 512)


@pytest.mark.parametrize("parse,text", [
    (parse_cpu, "intr 1\n"), (parse_cpu, "cpu  1 2 3\ncpu0 1 2 3 4 5 6 7 8\n"),
    (parse_cpu, "cpu  1 2 3 4 5 6 7 8\n"), (parse_meminfo, "MemTotal: 5 kB\n"),
    (lambda t: parse_net_dev(t, bool), "h\nh\n  eth0 1 2 3\n"),
    (lambda t: parse_diskstats(t, bool), "8 0 sda 1 2\n"),
])
def test_malformed_kernel_text_is_an_error_not_a_zero(parse, text) -> None:
    with pytest.raises(ValueError):
        parse(text)


def test_box_sources_count_physical_devices_only(box) -> None:
    reading = BoxSources(*box, disk_path="/").read()
    assert reading["cpu"] == (1385, 9485, 2)
    assert reading["memory"] == (8000000 * 1024, 6000000 * 1024)
    assert reading["network"] == (1000000, 2000000)   # lo, docker0 and veth left out
    assert reading["disk_io"] == (2000 * 512, 4000 * 512)   # partitions, loop and dm left out
    used, total = reading["disk_space"]
    assert 0 < used <= total


@pytest.mark.parametrize("victim,metric", [("stat", "cpu"), ("meminfo", "memory"),
                                           ("net/dev", "network"), ("diskstats", "disk_io")])
def test_a_missing_source_is_missing_with_its_reason(box, victim, metric) -> None:
    (box[0] / victim).unlink()
    reading = BoxSources(*box).read()
    assert isinstance(reading[metric], Missing)
    assert reading[metric].reason == UNREADABLE   # what plugins see: no host path
    assert victim in reading[metric].detail       # what the operational log gets
    assert all(not isinstance(value, Missing) for key, value in reading.items() if key != metric)


def test_an_interface_gone_from_sysfs_is_not_counted_as_physical(box) -> None:
    # A veth torn down between the net/dev read and the sysfs check.
    (box[1] / "class" / "net" / "veth1a2b").unlink()
    (box[1] / "devices" / "virtual" / "net" / "veth1a2b").rmdir()
    assert BoxSources(*box).read()["network"] == (1000000, 2000000)


def test_an_unreadable_filesystem_is_missing(box) -> None:
    reading = BoxSources(*box, disk_path=str(box[0] / "no-such-dir")).read()
    assert isinstance(reading["disk_space"], Missing)


def test_cgroup_parsers() -> None:
    assert parse_cpu_stat("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n") == 123456
    assert parse_memory("1000000\n", "anon 500000\ninactive_file 300000\nactive_file 1\n") == 700000
    assert parse_io_stat("8:0 rbytes=100 wbytes=200 rios=1 wios=2 dbytes=0 dios=0\n"
                         "253:0 rbytes=10 wbytes=20 rios=1 wios=2 dbytes=0 dios=0\n") == (110, 220)
    assert parse_io_stat("") == (0, 0)
    assert parse_cgroup_path("0::/system.slice/docker-aaa111.scope\n") == "system.slice/docker-aaa111.scope"
    assert parse_inspect(INSPECT) == ([("aaa111", 4242, "bridge", "shop"), ("bbb222", 4343, "container:aaa111", "shop"),
                                       ("ccc333", 0, "bridge", "shop"), ("ddd444", 4444, "bridge", "someone-elses")], [])
    # A label holding "|" costs that line only.
    assert parse_inspect("eee|1|bridge|a|b\naaa111|4242|bridge|shop\nfff|x|bridge|shop\n") == (
        [("aaa111", 4242, "bridge", "shop")], ["eee|1|bridge|a|b", "fff|x|bridge|shop"])
    for bad in ("1:cpu:/x\n", "0::/a/../../etc\n", "0::relative\n"):
        with pytest.raises(ValueError):
            parse_cgroup_path(bad)
    with pytest.raises(ValueError):
        parse_cpu_stat("user_usec 1\n")
    with pytest.raises(ValueError):
        parse_memory("1\n", "anon 1\n")


def _container(proc: Path, sys: Path, cid: str, pid: int, *, cpu: int, mem: int, net: bool = True) -> None:
    cgroup = sys / "fs" / "cgroup" / "system.slice" / f"docker-{cid}.scope"
    _write(proc / str(pid) / "cgroup", f"0::/system.slice/docker-{cid}.scope\n")
    _write(cgroup / "cpu.stat", f"usage_usec {cpu}\nuser_usec 1\n")
    _write(cgroup / "memory.current", f"{mem}\n")
    _write(cgroup / "memory.stat", "anon 1\ninactive_file 0\n")
    _write(cgroup / "io.stat", "8:0 rbytes=4096 wbytes=8192 rios=1 wios=2\n")
    _write(cgroup / "cgroup.procs", f"{pid}\n{pid + 1}\n")
    if net:
        _write(proc / str(pid) / "net" / "dev", NET_DEV)


def test_container_map_reads_each_registered_projects_cgroups(box) -> None:
    proc, sys = box
    _container(proc, sys, "aaa111", 4242, cpu=5000, mem=1 << 20)
    _container(proc, sys, "bbb222", 4343, cpu=7000, mem=2 << 20, net=False)
    calls, warned = [], []
    def listing():
        calls.append(1)
        return parse_inspect(INSPECT)
    containers = ContainerMap(lambda: {"shop", "blog"}, listing=listing, proc=proc, sys=sys, clock=lambda: 0.0,
                              warn=warned.append, spawn=SYNC)
    result = containers.read()
    assert result[STAGING] == {}
    result = result[PRODUCTION]
    assert set(result) == {"shop", "blog"}   # someone-elses is not registered; blog runs nothing
    assert result["blog"] == {}
    shop = result["shop"]
    assert set(shop) == {"aaa111", "bbb222"}   # ccc333 has no pid: not running
    assert shop["aaa111"] == {"cpu_usec": 5000, "mem_bytes": 1 << 20, "io": (4096, 8192),
                              "net": (1000000 + 777 + 888, 2000000 + 777 + 888)}
    assert shop["bbb222"]["net"] is None   # shares aaa111's network namespace
    containers.read()
    assert len(calls) == 1   # no Docker call per tick


def test_a_staging_copy_maps_to_its_projects_staging_unless_registered_under_that_name(box) -> None:
    proc, sys = box
    for cid, pid in (("aaa111", 4242), ("bbb222", 4343), ("ccc333", 4444), ("ddd444", 4545)):
        _container(proc, sys, cid, pid, cpu=1, mem=1)
    listing = lambda: ([("aaa111", 4242, "bridge", "shop"), ("bbb222", 4343, "bridge", "shop-staging"),  # noqa: E731
                        ("ccc333", 4444, "bridge", "old-staging"), ("ddd444", 4545, "bridge", "gone-staging")], [])
    containers = ContainerMap(lambda: {"shop", "old", "old-staging"}, listing=listing, proc=proc, sys=sys,
                              clock=lambda: 0.0, warn=lambda key, detail: None, spawn=SYNC)
    result = containers.read()
    assert set(result[PRODUCTION]["shop"]) == {"aaa111"} and set(result[STAGING]["shop"]) == {"bbb222"}
    # A project registered as `old-staging` is its own project, never old's staging copy;
    # an unregistered project's copy is nobody's.
    assert set(result[PRODUCTION]["old-staging"]) == {"ccc333"} and result[PRODUCTION]["old"] == {}
    assert set(result[STAGING]) == {"shop"}


def test_a_stopped_container_triggers_a_bounded_remap(box) -> None:
    proc, sys = box
    _container(proc, sys, "aaa111", 4242, cpu=1, mem=1)
    now = [0.0]
    calls = []
    def listing():
        calls.append(now[0])
        return [("aaa111", 4242, "bridge", "shop")], []
    containers = ContainerMap(lambda: {"shop"}, listing=listing, proc=proc, sys=sys, clock=lambda: now[0],
                              warn=lambda key, detail: None, spawn=SYNC)
    containers.read()
    import shutil
    shutil.rmtree(sys / "fs" / "cgroup" / "system.slice" / "docker-aaa111.scope")
    now[0] = 2.0
    assert containers.read() == {PRODUCTION: {"shop": {}}, STAGING: {}}
    now[0] = 4.0
    containers.read()
    assert calls == [0.0]   # not before MAP_RETRY
    now[0] = 10.0
    containers.read()
    assert calls == [0.0, 10.0]


def test_a_failed_docker_listing_is_missing_and_retried_later(box) -> None:
    from boxmunge.docker_run import DockerError
    now = [0.0]
    calls = []
    def listing():
        calls.append(now[0])
        raise DockerError("Cannot connect to the Docker daemon")
    warned = []
    containers = ContainerMap(lambda: {"shop"}, listing=listing, proc=box[0], sys=box[1], clock=lambda: now[0],
                              warn=lambda key, detail: warned.append(detail), spawn=SYNC)
    result = containers.read()
    assert isinstance(result, Missing) and result.reason == NOT_MAPPED
    assert "Docker daemon" in result.detail and "Docker daemon" in warned[0]
    now[0] = 5.0
    assert isinstance(containers.read(), Missing)
    assert calls == [0.0]


def test_an_unreadable_cgroup_file_is_missing_for_that_counter(box) -> None:
    proc, sys = box
    _container(proc, sys, "aaa111", 4242, cpu=1, mem=1)
    (sys / "fs" / "cgroup" / "system.slice" / "docker-aaa111.scope" / "io.stat").unlink()
    containers = ContainerMap(lambda: {"shop"}, listing=lambda: ([("aaa111", 4242, "bridge", "shop")], []),
                              proc=proc, sys=sys, clock=lambda: 0.0, warn=lambda key, detail: None, spawn=SYNC)
    counters = containers.read()[PRODUCTION]["shop"]["aaa111"]
    assert isinstance(counters["io"], Missing) and "io.stat" in counters["io"].detail
    assert counters["cpu_usec"] == 1


def test_a_hung_docker_never_delays_a_reading(box) -> None:
    import threading
    import time
    proc, sys = box
    _container(proc, sys, "aaa111", 4242, cpu=1, mem=1)
    release = threading.Event()
    now = [0.0]
    def listing():
        release.wait(10)   # docker hangs until released
        return [("aaa111", 4242, "bridge", "shop")], []
    containers = ContainerMap(lambda: {"shop"}, listing=listing, proc=proc, sys=sys, clock=lambda: now[0],
                              warn=lambda key, detail: None)
    try:
        started = time.monotonic()
        first = containers.read()
        now[0] = 2.0
        second = containers.read()
        assert time.monotonic() - started < 1.0
        assert isinstance(first, Missing) and first.reason == MAPPING and second == first
        assert containers.refreshes == 0   # one refresh in flight, not one per tick
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while containers.refreshes == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert set(containers.read()[PRODUCTION]["shop"]) == {"aaa111"}


def test_box_sources_reasons_carry_no_detail(box) -> None:
    (box[0] / "stat").write_text("garbage\n")
    cpu = BoxSources(*box).read()["cpu"]
    assert cpu.reason == UNREADABLE and str(box[0]) in cpu.detail
