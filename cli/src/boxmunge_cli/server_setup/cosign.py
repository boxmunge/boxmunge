# SPDX-License-Identifier: Apache-2.0
"""Find cosign, or fetch a hash-pinned copy of it, for release verification.

A cosign on PATH is used as it is. Otherwise the client downloads the
prebuilt cosign pinned here (version and per-platform SHA-256, taken from
upstream's cosign_checksums.txt; the Linux pins equal bootstrap/cosign.sh,
which a test checks) into a cache directory. A binary is run only after its
hash matched the pin: the cache is re-hashed on every use and a download is
hashed before it is made executable and moved into place.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import platform
import shutil
import tempfile
from pathlib import Path
from typing import Callable, Mapping

from boxmunge_cli.server_setup.download import DownloadError, stream_download

COSIGN_VERSION = "v2.4.1"
# (os, arch) -> (release asset, sha256)
COSIGN_PINS: dict[tuple[str, str], tuple[str, str]] = {
    ("darwin", "arm64"): ("cosign-darwin-arm64",
                          "13343856b69f70388c4fe0b986a31dde5958e444b41be22d785d3dc5e1a9cc62"),
    ("darwin", "amd64"): ("cosign-darwin-amd64",
                          "666032ca283da92b6f7953965688fd51200fdc891a86c19e05c98b898ea0af4e"),
    ("linux", "amd64"): ("cosign-linux-amd64",
                         "8b24b946dd5809c6bd93de08033bcf6bc0ed7d336b7785787c080f574b89249b"),
    ("linux", "arm64"): ("cosign-linux-arm64",
                         "3b2e2e3854d0356c45fe6607047526ccd04742d20bd44afb5be91fa2a6e7cb4a"),
}
_ARCH_ALIASES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
_RELEASES = "https://github.com/sigstore/cosign/releases"
_MAX_BYTES = 200 * 1024 * 1024
_MANUAL = (
    f"Or install cosign yourself: download the prebuilt binary for your platform from "
    f"{_RELEASES} and put it on your PATH, then re-run. (A package manager such as "
    "`brew install cosign` also works, but it may build from source and take several "
    "minutes.) boxmunge never installs a server release it cannot verify."
)

Download = Callable[..., int]


class CosignError(Exception):
    """Raised when cosign cannot be found or fetched safely."""


def cache_dir(system: str | None = None, env: Mapping[str, str] | None = None,
              home: Path | None = None) -> Path:
    """The directory holding the cached cosign of COSIGN_VERSION."""
    system = system or platform.system()
    env = os.environ if env is None else env
    home = home or Path.home()
    xdg = env.get("XDG_CACHE_HOME", "")
    if xdg:
        if not os.path.isabs(xdg):
            raise CosignError(f"XDG_CACHE_HOME must be an absolute path, got {xdg!r}.")
        base = Path(xdg)
    else:
        base = home / ("Library/Caches" if system == "Darwin" else ".cache")
    return base / "boxmunge" / "cosign" / COSIGN_VERSION


def _pin(system: str, machine: str) -> tuple[str, str]:
    key = (system.lower(), _ARCH_ALIASES.get(machine.lower(), machine.lower()))
    if key not in COSIGN_PINS:
        raise CosignError(f"There is no pinned cosign for {system} {machine} "
                          f"(supported: macOS and Linux on x86_64 and arm64). {_MANUAL}")
    return COSIGN_PINS[key]


def _sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _notice(cache: Path) -> str:
    return (f"cosign isn't installed, so boxmunge is fetching its own copy "
            f"(cosign {COSIGN_VERSION}, about 110 MB, one time only) to check the release "
            f"signature before anything goes on your server.\n"
            f"It's a prebuilt binary, nothing is compiled: usually under a minute, longer "
            f"on a slow connection. It is kept in {cache}; later runs skip this.")


def resolve_cosign(download: Download = stream_download, system: str | None = None,
                   machine: str | None = None, env: Mapping[str, str] | None = None,
                   home: Path | None = None) -> Path:
    """Path of a cosign to verify with: PATH's, else the pinned cached copy."""
    system = system or platform.system()
    machine = machine or platform.machine()
    env = os.environ if env is None else env
    on_path = shutil.which("cosign", path=env.get("PATH", os.defpath))
    if on_path:
        return Path(on_path)
    asset, expected = _pin(system, machine)
    cache = cache_dir(system, env, home)
    target = cache / "cosign"
    if target.is_file() and hmac.compare_digest(_sha256_of(target), expected):
        return target
    try:
        cache.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=cache, prefix=".cosign-")
    except OSError as e:
        raise CosignError(f"Cannot write the cosign cache directory {cache}: {e}. {_MANUAL}") from e
    tmp = Path(tmp_name)
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, "wb") as f:
            def sink(chunk: bytes) -> None:
                digest.update(chunk)
                f.write(chunk)
            download(f"{_RELEASES}/download/{COSIGN_VERSION}/{asset}", sink,
                     max_bytes=_MAX_BYTES, notice=_notice(cache))
        actual = digest.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise CosignError(
                f"The downloaded {asset} does not match its pinned SHA-256 (expected "
                f"{expected}, got {actual}); refusing to run it. {_MANUAL}")
        tmp.chmod(0o755)
        os.replace(tmp, target)
    except DownloadError as e:
        raise CosignError(f"{e}\n{_MANUAL}") from e
    except OSError as e:
        raise CosignError(f"Cannot put cosign into place in {cache}: {e}. {_MANUAL}") from e
    finally:
        tmp.unlink(missing_ok=True)
    return target
