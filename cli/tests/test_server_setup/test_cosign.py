# SPDX-License-Identifier: Apache-2.0
"""Resolving cosign: PATH first, else a hash-pinned, cached download."""

import hashlib
import re
import stat
from pathlib import Path

import pytest

from boxmunge_cli.server_setup.cosign import (
    COSIGN_PINS,
    COSIGN_VERSION,
    CosignError,
    cache_dir,
    resolve_cosign,
)
from boxmunge_cli.server_setup.download import DownloadError

BODY = b"#!/bin/sh\necho fake cosign\n"
SHA = hashlib.sha256(BODY).hexdigest()


class FakeDownload:
    def __init__(self, body: bytes = BODY, error: Exception | None = None) -> None:
        self.body, self.error, self.calls = body, error, []

    def __call__(self, url, sink, *, max_bytes, notice=None, **_):
        self.calls.append({"url": url, "notice": notice, "max_bytes": max_bytes})
        if self.error:
            raise self.error
        sink(self.body)
        return len(self.body)


@pytest.fixture
def pinned(monkeypatch):
    for key in COSIGN_PINS:
        monkeypatch.setitem(COSIGN_PINS, key, (COSIGN_PINS[key][0], SHA))


def _resolve(tmp_path: Path, download, system="Darwin", machine="arm64", path_dir=None, **env):
    env = {"PATH": str(path_dir or tmp_path / "empty-path"), **env}
    return resolve_cosign(download=download, system=system, machine=machine,
                          env=env, home=tmp_path / "home")


def test_path_cosign_wins_and_nothing_downloaded(tmp_path: Path, pinned) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "cosign"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    dl = FakeDownload()
    assert _resolve(tmp_path, dl, path_dir=bin_dir) == exe
    assert dl.calls == []


def test_downloads_verifies_caches_and_marks_executable(tmp_path: Path, pinned) -> None:
    dl = FakeDownload()
    path = _resolve(tmp_path, dl)
    assert path == tmp_path / "home/Library/Caches/boxmunge/cosign" / COSIGN_VERSION / "cosign"
    assert path.read_bytes() == BODY
    assert path.stat().st_mode & stat.S_IXUSR
    [call] = dl.calls
    assert call["url"] == ("https://github.com/sigstore/cosign/releases/download/"
                           f"{COSIGN_VERSION}/cosign-darwin-arm64")
    for text in (f"cosign {COSIGN_VERSION}", "one time", "under a minute", str(path.parent),
                 "nothing is compiled"):
        assert text in call["notice"], text


def test_cache_hit_not_redownloaded(tmp_path: Path, pinned) -> None:
    dl = FakeDownload()
    first = _resolve(tmp_path, dl)
    assert _resolve(tmp_path, dl) == first
    assert len(dl.calls) == 1


def test_cache_with_wrong_hash_is_replaced(tmp_path: Path, pinned) -> None:
    dl = FakeDownload()
    path = _resolve(tmp_path, dl)
    path.write_bytes(b"tampered")
    assert _resolve(tmp_path, dl).read_bytes() == BODY
    assert len(dl.calls) == 2


def test_hash_mismatch_refused_and_cache_left_empty(tmp_path: Path, pinned) -> None:
    with pytest.raises(CosignError, match="does not match") as e:
        _resolve(tmp_path, FakeDownload(body=b"evil"))
    assert SHA in str(e.value) and hashlib.sha256(b"evil").hexdigest() in str(e.value)
    cache = tmp_path / "home/Library/Caches/boxmunge/cosign" / COSIGN_VERSION
    assert not cache.exists() or list(cache.iterdir()) == []


@pytest.mark.parametrize("system,machine", [("Windows", "AMD64"), ("Linux", "riscv64")])
def test_unsupported_platform(tmp_path: Path, system, machine) -> None:
    dl = FakeDownload()
    with pytest.raises(CosignError, match="no pinned cosign") as e:
        _resolve(tmp_path, dl, system=system, machine=machine)
    assert "install cosign" in str(e.value) and dl.calls == []


@pytest.mark.parametrize("machine,asset", [("x86_64", "cosign-linux-amd64"),
                                            ("aarch64", "cosign-linux-arm64"),
                                            ("arm64", "cosign-linux-arm64")])
def test_machine_aliases(tmp_path: Path, pinned, machine, asset) -> None:
    dl = FakeDownload()
    _resolve(tmp_path, dl, system="Linux", machine=machine)
    assert dl.calls[0]["url"].endswith("/" + asset)


@pytest.mark.parametrize("system,env,expected", [
    ("Darwin", {}, "home/Library/Caches"),
    ("Linux", {}, "home/.cache"),
    ("Linux", {"XDG_CACHE_HOME": ""}, "home/.cache"),
    ("Darwin", {"XDG_CACHE_HOME": "ABS"}, "ABS"),
])
def test_cache_location(tmp_path: Path, system, env, expected) -> None:
    env = {k: str(tmp_path / "xdg") if v == "ABS" else v for k, v in env.items()}
    expected = str(tmp_path / "xdg") if expected == "ABS" else str(tmp_path / expected)
    got = cache_dir(system=system, env=env, home=tmp_path / "home")
    assert got == Path(expected) / "boxmunge" / "cosign" / COSIGN_VERSION


def test_relative_xdg_cache_home_refused(tmp_path: Path) -> None:
    with pytest.raises(CosignError, match="XDG_CACHE_HOME"):
        cache_dir(system="Linux", env={"XDG_CACHE_HOME": "rel/path"}, home=tmp_path)


def test_unwritable_cache_dir_names_it(tmp_path: Path, pinned) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a directory")
    with pytest.raises(CosignError, match="blocker"):
        _resolve(tmp_path, FakeDownload(), system="Linux", XDG_CACHE_HOME=str(blocker))


def test_download_error_becomes_cosign_error_with_manual_route(tmp_path: Path, pinned) -> None:
    with pytest.raises(CosignError, match="stalled") as e:
        _resolve(tmp_path, FakeDownload(error=DownloadError("Download stalled: u")))
    assert "releases" in str(e.value) and "several minutes" in str(e.value)


def test_cannot_move_into_place_is_a_cosign_error(tmp_path: Path, pinned) -> None:
    (cache_dir("Darwin", {}, tmp_path / "home") / "cosign").mkdir(parents=True)
    with pytest.raises(CosignError, match="cosign") as e:
        _resolve(tmp_path, FakeDownload())
    assert "releases" in str(e.value)
    assert list(cache_dir("Darwin", {}, tmp_path / "home").glob(".cosign-*")) == []


def test_linux_pins_and_version_match_bootstrap() -> None:
    text = (Path(__file__).resolve().parents[3] / "bootstrap" / "cosign.sh").read_text()
    assert re.search(r'^COSIGN_VERSION="([^"]+)"', text, re.M).group(1) == COSIGN_VERSION
    shell = dict(re.findall(rf'"{re.escape(COSIGN_VERSION)} (amd64|arm64)"\) echo "([0-9a-f]{{64}})"', text))
    assert COSIGN_PINS[("linux", "amd64")][1] == shell["amd64"]
    assert COSIGN_PINS[("linux", "arm64")][1] == shell["arm64"]
