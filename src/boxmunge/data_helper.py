# SPDX-License-Identifier: Apache-2.0
"""The helper container: every data operation that needs container-side ownership.

Deploy cannot read or change files a container owns: on a remapped box they
belong to host uid S+N, and on any box a 0600 file of uid 999 is closed to
deploy. Copies, chowns and deletes of such data run in a short-lived
container from the box's own boxmunge-system image (digest-pinned base,
built locally by install.sh; nothing is pulled: --pull never). It runs in
the daemon's namespace, remapped when the daemon is (boxmunge never opts
a container out of it), as container root, with no network, a read-only rootfs and only
the capabilities a copy needs. A missing -v source is created by the
daemon, owned by container root. Each run is named and force-removed:
`docker run --rm` alone outlives an interrupted boxmunge, whose signals
reach only the CLI.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import uuid
from pathlib import Path

from boxmunge.bind_sources import DIR, FILE, BindSourceError, source_kind
from boxmunge.compose_images import built_image_name
from boxmunge.docker import COMPOSE_PROJECT_LABEL, check_compose_project_name
from boxmunge.docker_run import DockerError, run as _run

# "system" is a reserved project name, so no project's build owns this name.
HELPER_IMAGE = built_image_name("system", "system")
_TIMEOUT = 1800
_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID")
_BUILD_HINT = "docker compose -f /opt/boxmunge/system/compose.yml build"
# Empty /x, hidden entries included, and prove it is empty.
EMPTY_X = 'rm -rf /x/* /x/.[!.]* /x/..?* && [ -z "$(ls -A /x)" ]'
_EMPTY_RC, _NOT_EMPTY_RC = 0, 3


class HelperError(DockerError):
    """The helper image is missing, or a helper run did not do its job."""


def helper_argv(name: str, mounts: list[str], script: str) -> list[str]:
    caps = [arg for cap in _CAPS for arg in ("--cap-add", cap)]
    return ["docker", "run", "--rm", "--name", name, "--pull", "never",
            "--user", "0:0", "--network", "none", "--read-only",
            "--cap-drop", "ALL", *caps, "--security-opt", "no-new-privileges",
            "--pids-limit", "64", "--entrypoint", "sh", *mounts,
            HELPER_IMAGE, "-c", script]


def run_helper(label: str, mounts: list[str], script: str, *, check: bool = True,
               timeout: int = _TIMEOUT) -> int:
    """Run `script` in the helper with `mounts`; return its exit code."""
    return _helper(label, mounts, script, check=check, timeout=timeout).returncode


def helper_output(label: str, mounts: list[str], script: str, *, timeout: int = _TIMEOUT) -> str:
    """Run `script` in the helper with `mounts`; return what it printed."""
    return _helper(label, mounts, script, check=True, timeout=timeout).stdout


def helper_result(label: str, mounts: list[str], script: str) -> subprocess.CompletedProcess[str]:
    """Run `script` in the helper with `mounts`; its exit code is the caller's to read."""
    return _helper(label, mounts, script, check=False, timeout=_TIMEOUT)


def _helper(label: str, mounts: list[str], script: str, *, check: bool,
            timeout: int) -> subprocess.CompletedProcess[str]:
    name = f"boxmunge-{label}-{uuid.uuid4().hex[:8]}"
    try:
        return _run(helper_argv(name, mounts, script), capture=True, check=check,
                    timeout=timeout)
    except DockerError as e:
        if "no such image" in str(e).lower():
            raise HelperError(f"the helper image {HELPER_IMAGE} is missing; it is the "
                              f"boxmunge-system image. Build it: {_BUILD_HINT}") from e
        raise
    finally:
        try:
            _run(["docker", "rm", "-f", name], capture=True)
        except DockerError as e:
            if "no such container" not in str(e).lower():
                raise


def volume(name: str, at: str, *, ro: bool = False) -> list[str]:
    return ["--mount", f"type=volume,src={name},dst={at}" + (",readonly" if ro else "")]


def empty_dir(label: str, path: Path) -> None:
    """Empty `path`, mounted as it is: only for a path no container can
    write on the way (a direct entry of the project directory, checked not
    to be a link), since the daemon follows links in it on the host."""
    run_helper(label, ["-v", f"{path}:/x"], EMPTY_X)


def _checked_source(root: Path, rel: Path, *, allow_file: bool = False) -> str:
    """The host path of `root`/`rel`, walked from `root` without following
    links, so it can be mounted: Docker follows links in a -v source as
    root. Raises BindSourceError for a link on the way, a missing component
    or a source that is not a directory (a regular file too, with
    `allow_file`).

    The walk checks the path and Docker mounts it afterwards, so this is
    only as strong as the caller's guarantee that nothing writable can swap
    a component in between. project_delete has it (it refuses while any
    container of the project exists). data_cmd and chown_staging rely on
    having stopped the service and on writable_by_a_container(below=True),
    which do not cover another running service sharing the same source;
    staging_copy_owner works on stores no container has started on."""
    if rel.is_absolute() or not rel.parts or ".." in rel.parts or str(rel) == ".":
        raise ValueError(f"{rel} is not a path inside {root}")
    kind = source_kind(root, rel.as_posix(), create=False)
    if kind != DIR and not (allow_file and kind == FILE):
        raise BindSourceError(f"{rel} under {root} is not a directory"
                              + (" or file" if allow_file else ""))
    return f"{root}/{rel.as_posix()}"


def empty_under(label: str, root: Path, rel: Path) -> None:
    """Empty `root`/`rel`, where `root` is a directory no container can
    write (the project directory) and `rel` a directory of data containers
    write. Only that directory is mounted, at /x, once checked to be
    reached without a link; a link inside it can lead only within it."""
    try:
        source = _checked_source(root, rel)
    except BindSourceError as e:
        raise BindSourceError(f"{e}: only a directory can be emptied") from e
    run_helper(label, ["-v", f"{source}:/x"], EMPTY_X)


def _under(root: Path, rel: Path) -> str:
    """The quoted in-helper path of `rel` under `root` mounted at /p."""
    if rel.is_absolute() or not rel.parts or ".." in rel.parts or str(rel) == ".":
        raise ValueError(f"{rel} is not a path inside {root}")
    return shlex.quote(f"/p/{rel.as_posix()}")


_NO_LINKS = ('[ "$(readlink -f "$d")" = "$d" ] '
             '|| {{ echo "{what} is reached through a symlink; nothing was changed" >&2; '
             'exit 3; }}')


def mkdir_under(label: str, root: Path, rel: Path, ids: tuple[int, int] | None) -> None:
    """Make `root`/`rel` (its parent exists) and give it to `ids`, reached
    inside the helper with only `root` mounted: a link on the way is
    refused, and could only lead within the helper anyway.
    The helper must be able to write the parent (an unremapped box)."""
    t = _under(root, rel)
    chown = f' && chown {ids[0]}:{ids[1]} "$t"' if ids else ""
    run_helper(label, ["-v", f"{root}:/p"],
               f't={t}; d=$(dirname "$t"); ' + _NO_LINKS.format(what="$d")
               + f'; mkdir "$t"{chown}')


def chown_under(label: str, root: Path, rel: Path, ids: tuple[int, int]) -> None:
    """chown -R -h `root`/`rel` to `ids`, mounting only that directory (see
    empty_under); links inside it are changed themselves, not followed. A
    single file bind is mounted as that file."""
    run_helper(label, ["-v", f"{_checked_source(root, rel, allow_file=True)}:/x"],
               f"chown -R -h {ids[0]}:{ids[1]} /x")


def copy_into_volume(label: str, src: str, dst: str) -> None:
    """Replace volume `dst`'s contents with a copy of `src`, owners kept."""
    run_helper(label, [*volume(src, "/src", ro=True), *volume(dst, "/dst")],
               EMPTY_X.replace("/x", "/dst") + " && cp -a /src/. /dst/")


def volume_is_empty(label: str, name: str) -> bool:
    rc = run_helper(label, volume(name, "/x", ro=True),
                    f'[ -z "$(ls -A /x)" ] && exit {_EMPTY_RC} || exit {_NOT_EMPTY_RC}',
                    check=False)
    if rc not in (_EMPTY_RC, _NOT_EMPTY_RC):
        raise HelperError(f"could not tell whether volume {name} is empty (exit {rc})")
    return rc == _EMPTY_RC


def container_owned_dirs(root: Path) -> list[Path]:
    """The top-most directories at or under `root` that the calling user
    does not own, found without following symlinks. Deploy can unlink
    everything else; the helper empties these first. Root needs none: it
    removes anything itself, and on a remapped box the helper could not
    empty a directory holding deploy's (unmapped) files."""
    me = os.geteuid()
    if me == 0:
        return []
    found: list[Path] = []
    stack = [root]
    while stack:
        path = stack.pop()
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode):
            continue
        if st.st_uid != me:
            found.append(path)
            continue
        with os.scandir(path) as it:
            stack.extend(Path(e.path) for e in it if e.is_dir(follow_symlinks=False))
    return sorted(found)


_ANONYMOUS_NAME = re.compile(r"[0-9a-f]{64}")
COMPOSE_VOLUME_LABEL = "com.docker.compose.volume"


def is_anonymous(labels: dict | None, name: str) -> bool:
    """An anonymous volume: Docker's own marker, or Docker's 64-hex name with
    no Compose volume label. A hand-made named volume (an `external:` one)
    is not anonymous, whatever its labels."""
    labels = labels or {}
    return "com.docker.volume.anonymous" in labels or (
        COMPOSE_VOLUME_LABEL not in labels and bool(_ANONYMOUS_NAME.fullmatch(name)))


def volume_labels(name: str) -> dict | None:
    """A volume's labels, or None when it does not exist."""
    try:
        out = _run(["docker", "volume", "inspect", "--format", "{{json .Labels}}", name],
                   capture=True).stdout
    except DockerError as e:
        if "no such volume" in str(e).lower():
            return None
        raise
    labels = json.loads(out)
    if labels is not None and not isinstance(labels, dict):
        raise DockerError(f"docker volume inspect {name}: labels are not an object: {out!r}")
    return labels or {}


def _compose_version() -> str:
    out = _run(["docker", "compose", "version", "--short"], capture=True).stdout.strip()
    if not out:
        raise DockerError("docker compose version --short printed nothing")
    return out.removeprefix("v")


def compose_volume_labels(compose_project: str, key: str) -> list[str]:
    """`--label` arguments that make Compose adopt a volume as its own
    (Compose >= 2.35 adopts these without its config-hash label)."""
    check_compose_project_name(compose_project)
    labels = {COMPOSE_PROJECT_LABEL: compose_project, COMPOSE_VOLUME_LABEL: key,
              "com.docker.compose.version": _compose_version()}
    return [arg for k, v in labels.items() for arg in ("--label", f"{k}={v}")]

