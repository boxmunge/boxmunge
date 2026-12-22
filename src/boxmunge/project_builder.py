# SPDX-License-Identifier: Apache-2.0
"""A separate BuildKit cache and worker for each project's builds.

Each project's worker is a container boxmunge creates itself,
`boxmunge-build-<project>`, running BuildKit rootless: not privileged, in
the daemon's user namespace (on a remapped box, the project containers'
range), with build steps as the worker's own unprivileged user. Rootless
BuildKit makes a user namespace of its own for build steps, so the worker
runs without Docker's seccomp, AppArmor and masked-/proc defaults, which
forbid that. The worker runs as the boxmunge-build account's uid and gid
(build_account), not the image's uid 1000: on a box that does not remap,
that is a host account no one logs in as. A build step's root is that uid
and its other ids are subordinate ids: on a remapped daemon every other
container id but 0 and the worker's own, so steps keep ids up to 65534
(nobody) inside the box's remapped range; otherwise the account's own
reserved block (build_account), which no other account's range or id
overlaps, or the build is refused. The cache volume (build_cache) is made for the worker's
ids on this daemon and its root given to them; one made for other ids is
dropped and made again (_ensure_volume). Releases before 0.12.8 kept the
cache, owned by uid 1000, in a volume named like the worker: a new worker
removes it, and a rolled-back release, which mounts that name, makes it anew.
buildx reaches it as a `remote` builder named `boxmunge-<project>`, so
the container, its cache volume and their removal belong to boxmunge, not
to whichever buildx store (deploy's or root's) registered it first.

A worker runs only for a build: `session` starts it and stops it after
pruning its cache to the limit. A recognised worker with different settings
is recreated, keeping its cache volume when it was made for the same ids.
A container without the worker identity is refused; the operator must
rename or remove it first."""
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager

from boxmunge.build_account import STEP_COUNT, BuildIds, step_ids_problem, worker_ids
from boxmunge.build_cache import (
    CACHE_LABEL, CHOWN_LABEL, cache_name, is_cache_chown, legacy_cache_name, owner_value, remove_cache,
    worker_caches,
)
from boxmunge.docker_run import DockerError, run
from boxmunge.paths import BoxPaths, validate_storage_project_name

# moby/buildkit:v0.35.1-rootless (2026-11-19).
BUILDKIT_IMAGE = "moby/buildkit@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be"
CACHE_RESERVED_MB = 1000
CACHE_MAX_MB = 5000
# A build must not take the whole box: half of RAM caps the worker, whose
# peaks (with dockerd's) reach 1.5 GB on a 4 GB box; swap is capped equally.
BUILD_MEMORY_FRACTION = 0.5
BUILD_MEMORY_FLOOR_MB = 512
BUILD_MEMORY_STEP_MB = 64   # a coarse step: a few KiB of MemTotal drift never recreates workers
_MEMINFO = "/proc/meminfo"
_STATE_DIR = "/home/user/.local/share/buildkit"
# The image's runtime directory (its XDG_RUNTIME_DIR and BUILDKIT_HOST) and
# temporary directory belong to its uid 1000: the worker gets a runtime
# directory of its own, and the container's own /tmp.
_RUNTIME_DIR = "/run/user/1000"
_TMP_DIR = "/tmp"
_BUILDKITD_FLAGS = (
    # What `build.network: host` and RUN --network=host reach: the worker's
    # own network namespace, as with buildx's own workers.
    "--allow-insecure-entitlement=network.host",
    "--oci-worker-gc", f"--oci-worker-gc-keepstorage={CACHE_RESERVED_MB},0,{CACHE_MAX_MB}",
)
_SECURITY = ("seccomp=unconfined", "apparmor=unconfined", "systempaths=unconfined")
WORKER_LABEL = "boxmunge.build-spec"
_STOP_SECONDS = 10
_USERNS_HINT = ("Rootless BuildKit needs unprivileged user namespaces. A host that restricts them "
                "(sysctl kernel.apparmor_restrict_unprivileged_userns=1 or "
                "kernel.unprivileged_userns_clone=0) refuses them; Debian 13 allows them by default.")
_NOT_FOUND = ('no builder', 'not found', 'does not exist', 'no such')
_COMPONENT = "build"


def builder_name(project: str) -> str:
    # Storage-level check: path-safe, and accepts registered projects that
    # predate the reserved platform prefix. Admission happens earlier.
    validate_storage_project_name(project)
    return f"boxmunge-{project}"


def worker_name(project: str) -> str:
    """The worker container's name; also the cache volume's before 0.12.8."""
    validate_storage_project_name(project)
    return f"boxmunge-build-{project}"


def _remapped() -> bool:
    options = run(['docker', 'info', '--format', '{{json .SecurityOptions}}'], capture=True).stdout
    return any(opt.startswith('name=userns') for opt in json.loads(options) or [])


def _subids(own: int, remapped: bool, steps: int) -> str:
    """The worker user's subordinate ids. A remapped container has ids 0-65535
    only, so its build steps get all of them but 0 and the worker's own."""
    if not remapped:
        return f"user:{steps}:{STEP_COUNT}\n"
    return f"user:1:{own - 1}\nuser:{own + 1}:{65535 - own}\n"


def _id_files(ids: BuildIds, remapped: bool) -> dict[str, str]:
    """The worker's /etc files: its user at the build account's ids (newuidmap
    needs the name) and its subordinate ids."""
    uid, gid, steps = ids
    return {"passwd": f"root:x:0:0:root:/root:/bin/sh\nuser:x:{uid}:{gid}::/home/user:/bin/sh\n"
                      f"nobody:x:65534:65534:nobody:/:/sbin/nologin\n",
            "group": f"root:x:0:\nuser:x:{gid}:\nnobody:x:65534:\n",
            "subuid": _subids(uid, remapped, steps), "subgid": _subids(gid, remapped, steps)}


def _owner(ids: BuildIds) -> str:
    return f"{ids[0]}:{ids[1]}"


def _mem_total_kib() -> int:
    with open(_MEMINFO, encoding="ascii") as f:
        for line in f:
            fields = line.split()
            if fields[:1] == ["MemTotal:"] and fields[2:] == ["kB"]:
                return int(fields[1])
    raise DockerError(f"Cannot read MemTotal from {_MEMINFO}: the build worker's memory cap is "
                      f"sized from it.")


def _memory_limit() -> str:
    """The worker's --memory and --memory-swap (docker's size syntax)."""
    mb = int(_mem_total_kib() * BUILD_MEMORY_FRACTION) // 1024
    return f"{max(BUILD_MEMORY_FLOOR_MB, mb // BUILD_MEMORY_STEP_MB * BUILD_MEMORY_STEP_MB)}m"


_OOM_ERROR_MARKS = ('exit code: 137', 'signal: killed')


def _oom_killed(worker: str, error: str = '') -> str | None:
    """Whether the build was killed for hitting the worker's memory cap:
    "certain" when docker set OOMKilled on the worker; "likely" when only
    its exit 137 or, for a build step killed inside a worker that kept
    running, the build's own error text says so (a plain SIGKILL or a
    timeout kill reads the same); None otherwise. An inspect that fails
    says nothing: it must not hide the error."""
    done = run(['docker', 'container', 'inspect', '--format', '{{.State.OOMKilled}} {{.State.ExitCode}}',
                worker], capture=True, check=False)
    fields = (done.stdout or '').split()
    if len(fields) == 2 and fields[0] == 'true':
        return 'certain'
    if (len(fields) == 2 and fields[1] == '137') or any(mark in error.lower() for mark in _OOM_ERROR_MARKS):
        return 'likely'
    return None


def _spec(remapped: bool, ids: BuildIds) -> str:
    """What a worker is made from; a worker made otherwise is recreated."""
    return hashlib.sha256(json.dumps([BUILDKIT_IMAGE, _BUILDKITD_FLAGS, _SECURITY, _STATE_DIR,
                                      _RUNTIME_DIR, _TMP_DIR, _id_files(ids, remapped),
                                      _memory_limit()]
                                     ).encode()).hexdigest()[:16]


def _missing(stderr: str | None) -> bool:
    return any(word in (stderr or '').lower() for word in _NOT_FOUND)


def _worker_spec(worker: str) -> str | None:
    """Inspect and validate the worker; None means it does not exist."""
    state = run(['docker', 'container', 'inspect', worker], capture=True, check=False)
    if state.returncode:
        if _missing(state.stderr):
            return None
        raise DockerError(f"Cannot inspect build worker {worker}: {state.stderr}. "
                          f"Check docker ps -a and retry.")
    doc = json.loads(state.stdout)[0]
    if not is_worker(doc) or doc.get("Name") != f"/{worker}":
        raise DockerError(f"Container {worker} is not a boxmunge build worker. "
                          "Rename or remove it with Docker, then retry.")
    return doc["Config"]["Labels"][WORKER_LABEL]


def _has_image() -> bool:
    return not run(['docker', 'image', 'inspect', '--', BUILDKIT_IMAGE], capture=True, check=False).returncode


def _volume_labels(cache: str) -> dict[str, str] | None:
    """The cache volume's labels, or None if it does not exist."""
    state = run(['docker', 'volume', 'inspect', '--format', '{{json .Labels}}', cache],
                capture=True, check=False)
    if state.returncode:
        if _missing(state.stderr):
            return None
        raise DockerError(f"Cannot inspect build cache volume {cache}: {state.stderr}. "
                          f"Check docker volume ls and retry.")
    return json.loads(state.stdout) or {}


def _remove_chown_containers(cache: str | None = None) -> list[str]:
    """Remove one-shots (build_cache.is_cache_chown) a daemon crash left
    behind, for one cache or all: one holds its volume, so the volume could
    not be removed. A project's own container carrying the label is not one."""
    label = CHOWN_LABEL if cache is None else f'{CHOWN_LABEL}={cache}'
    ids = run(['docker', 'ps', '-aq', '--no-trunc', '--filter', f'label={label}'], capture=True).stdout.split()
    docs = json.loads(run(['docker', 'container', 'inspect', *ids], capture=True).stdout) if ids else []
    leaked = [d["Id"] for d in docs if is_cache_chown(d)]
    for cid in leaked:
        run(['docker', 'rm', '--force', '--', cid], capture=True)
    return leaked


def _ensure_volume(cache: str, ids: BuildIds, remapped: bool) -> None:
    """The worker's cache volume, made for these ids on this daemon, its root
    theirs. Called whenever a worker is (re)created, with none using it. A
    cache made for other ids is dropped, never chowned: its snapshots hold
    build steps' own ids."""
    want = owner_value(ids, remapped)
    _remove_chown_containers(cache)
    labels = _volume_labels(cache)
    if labels is not None and labels.get(CACHE_LABEL) != want:
        print(f"  Dropping build cache {cache}: it was made for other ids "
              f"(the next build starts with an empty cache).")
        remove_cache(cache)
        labels = None
    made = labels is None
    if made:
        run(['docker', 'volume', 'create', '--label', f'{CACHE_LABEL}={want}', cache], capture=True)
        # create hands back a volume of that name unchanged: check it is the one asked for.
        if (_volume_labels(cache) or {}).get(CACHE_LABEL) != want:
            raise DockerError(f"Build cache volume {cache} is not the one boxmunge made. Remove it "
                              f"with docker volume rm {cache} and retry.")
    try:
        # Its root only, every time: a volume made but never given to the
        # worker (the run interrupted here) is repaired by the next. No
        # --pull never: on a box without the BuildKit image yet, this is what
        # pulls it, and _create_worker's message says so when it cannot.
        run(['docker', 'run', '--rm', '--network', 'none', '--user', '0:0', '--cap-drop', 'ALL',
             '--cap-add', 'CHOWN', '--security-opt', 'no-new-privileges',
             '--label', f'{CHOWN_LABEL}={cache}', '--entrypoint', 'chown',
             '--mount', f'type=volume,src={cache},dst={_STATE_DIR},volume-nocopy',
             '--', BUILDKIT_IMAGE, _owner(ids), _STATE_DIR], capture=True)
    except DockerError:
        # A volume this call made goes again; a warm cache that was already
        # the worker's stays (the next build retries the chown).
        if made:
            run(['docker', 'volume', 'rm', '--', cache], capture=True, check=False)
        raise


def _create_worker(project: str, remapped: bool, ids: BuildIds) -> None:
    worker, cache = worker_name(project), cache_name(project)
    uid, gid, _ = ids
    try:
        _ensure_volume(cache, ids, remapped)
        run(['docker', 'create', '--name', worker, '--label', f'{WORKER_LABEL}={_spec(remapped, ids)}',
             '--restart', 'no', '--user', _owner(ids),
             '--memory', _memory_limit(), '--memory-swap', _memory_limit(),
             *(arg for opt in _SECURITY for arg in ('--security-opt', opt)),
             '--tmpfs', f'{_RUNTIME_DIR}:uid={uid},gid={gid},mode=0700', '--env', f'TMPDIR={_TMP_DIR}',
             '--mount', f'type=volume,src={cache},dst={_STATE_DIR},volume-nocopy',
             '--', BUILDKIT_IMAGE, *_BUILDKITD_FLAGS], capture=True)
    except DockerError as e:
        if _has_image():
            raise
        raise DockerError(
            f"Could not create build worker {worker}: the box does not have the BuildKit image "
            f"yet, and a project's first build pulls it (about 250 MB) from Docker Hub "
            f"(registry-1.docker.io). Retry once this box can reach Docker Hub. Docker said:\n{e}") from e
    try:
        with tempfile.TemporaryDirectory(prefix='boxmunge-worker-ids-') as tmp:
            for name, text in _id_files(ids, remapped).items():
                path = os.path.join(tmp, name)
                with open(path, 'w', encoding='ascii') as f:
                    f.write(text)
                os.chmod(path, 0o644)
                run(['docker', 'cp', path, f'{worker}:/etc/{name}'], capture=True)
    except (DockerError, OSError):
        # Never leave a worker that carries the current spec without its ids.
        run(['docker', 'rm', '--force', '--', worker], capture=True, check=False)
        raise
    _remove_legacy_cache(project)


def _remove_legacy_cache(project: str) -> None:
    """Remove the cache a release before 0.12.8 kept (uid 1000's), now no
    worker mounts it. Never raises: a leftover costs disk, not the build."""
    legacy = legacy_cache_name(project)
    try:
        if remove_cache(legacy):
            print(f"  Removed {legacy}, the build cache of an earlier release.")
    except DockerError as e:
        _warn(project, f"the earlier release's build cache was not removed: {e}")


def _ensure_worker(project: str, remapped: bool, ids: BuildIds) -> bool:
    """Create the worker, or recreate it if it differs; True if it was (re)created."""
    worker = worker_name(project)
    spec = _worker_spec(worker)
    if spec == _spec(remapped, ids):
        return False
    if spec is None:
        print(f"  Creating missing build worker {worker}.")
    else:
        print(f"  Recreating build worker {worker} on this release's BuildKit image and settings.")
        run(['docker', 'rm', '--force', '--', worker], capture=True)
    _create_worker(project, remapped, ids)
    return True


def _register(name: str, worker: str) -> None:
    """Point this user's buildx store at the worker."""
    state = run(['docker', 'buildx', 'inspect', name], capture=True, check=False)
    if state.returncode and not _missing(state.stderr):
        raise DockerError(f"Cannot inspect project builder {name}: {state.stderr}. "
                          f"Check docker buildx ls and retry.")
    if not state.returncode:
        drivers = re.findall(r'^Driver:\s+(\S+)', state.stdout, re.M)
        endpoints = re.findall(r'^Endpoint:\s+(\S+)', state.stdout, re.M)
        if drivers == ['remote'] and endpoints == [f'docker-container://{worker}']:
            return
        print(f"  Re-registering project builder {name} for build worker {worker}.")
        run(['docker', 'buildx', 'rm', '--force', name], capture=True)
    run(['docker', 'buildx', 'create', '--name', name, '--driver', 'remote',
         '--driver-opt', 'default-load=true', f'docker-container://{worker}'], capture=True)


def _start(name: str, worker: str) -> None:
    run(['docker', 'start', worker], capture=True)
    try:
        run(['docker', 'buildx', 'inspect', '--bootstrap', name], capture=True)
    except DockerError as e:
        logs = run(['docker', 'logs', '--tail', '20', worker], capture=True, check=False)
        raise DockerError(f"{e}\nBuild worker {worker} did not start. Its last output:\n"
                          f"{(logs.stdout or '') + (logs.stderr or '')}{_USERNS_HINT}") from e


def ensure(project: str, *, builder: str | None = None) -> str:
    """Start the project's worker, creating or updating it as needed; returns the builder name."""
    name, worker = builder or builder_name(project), worker_name(project)
    remapped, ids = _remapped(), worker_ids()
    if not remapped and (problem := step_ids_problem(ids.steps)):
        raise DockerError(f"Cannot start build worker {worker}: {problem}.")
    created = _ensure_worker(project, remapped, ids)
    _register(name, worker)
    try:
        _start(name, worker)
    except DockerError:
        if created:
            raise
        print(f"  Recreating build worker {worker}: it could not start (its cache is kept).")
        run(['docker', 'rm', '--force', '--', worker], capture=True)
        _create_worker(project, remapped, ids)
        _start(name, worker)
    return name


def _warn(project: str, message: str) -> None:
    from boxmunge.log import log_warning
    print(f"  Warning: {message}")
    log_warning(_COMPONENT, message, BoxPaths(), project=project)


def _stop(project: str, name: str) -> None:
    """Prune the cache to its limit and stop the worker. Never raises: a
    worker left running costs memory, not the build."""
    worker = worker_name(project)
    try:
        run(['docker', 'buildx', 'prune', '--builder', name, '--force',
             '--reserved-space', f'{CACHE_RESERVED_MB}mb', '--max-used-space', f'{CACHE_MAX_MB}mb'],
            capture=True, timeout=120)
    except DockerError as e:
        _warn(project, f"the build cache of {worker} was not pruned ({e}); "
                       f"it is pruned again after the next build.")
    try:
        run(['docker', 'stop', '--time', str(_STOP_SECONDS), '--', worker],
            capture=True, timeout=_STOP_SECONDS + 50)
    except DockerError as e:
        _warn(project, f"build worker {worker} is still running and holding memory ({e}). "
                       f"Run docker stop {worker} to free it.")


@contextmanager
def session(project: str, *, builder: str | None = None) -> Iterator[str]:
    """Start the project's builder for one build and stop it afterwards.

    A stopped worker holds no memory; its cache volume survives the stop, so
    the next build starts warm within seconds. Callers hold the project lock
    for the whole build, so no other build of this project shares the worker
    while it stops."""
    name = ensure(project, builder=builder) if builder is not None else ensure(project)
    try:
        yield name
    except Exception as e:
        oom = _oom_killed(name, str(e))
        if oom:
            raise DockerError(
                f"The build {'most likely ' if oom == 'likely' else ''}used more than its {_memory_limit()[:-1]} MB memory cap (half this box's "
                f"RAM, swap included); build off-box or on a larger box. The build said:\n{e}") from e
        raise
    finally:
        _stop(project, name)


def is_worker(doc: dict) -> bool:
    """Whether a `docker container inspect` document is a build worker this
    module made. A label alone is not enough: a project's compose file can set
    any label, so the name, the image and the absence of a Compose project
    must match too."""
    from boxmunge.docker import COMPOSE_PROJECT_LABEL
    config = doc.get("Config") or {}
    labels = config.get("Labels") or {}
    return (WORKER_LABEL in labels and COMPOSE_PROJECT_LABEL not in labels
            and str(doc.get("Name", "")).lstrip("/").startswith("boxmunge-build-")
            and config.get("Image") == BUILDKIT_IMAGE)


def remove_all_workers() -> list[str]:
    """Remove every project's build worker, then every build cache
    (build_cache.is_worker_cache): this release's, an earlier release's, and
    one whose worker is gone. The buildx entries stay and reach a new worker
    at the next build. For the user-namespace migration, whose caller holds
    every project lock. Returns the workers removed."""
    ids = run(['docker', 'ps', '-aq', '--no-trunc', '--filter', f'label={WORKER_LABEL}'],
              capture=True).stdout.split()
    docs = json.loads(run(['docker', 'container', 'inspect', *ids], capture=True).stdout) if ids else []
    workers = [d for d in docs if is_worker(d)]
    for doc in workers:
        run(['docker', 'rm', '--force', '--', doc["Name"].lstrip("/")], capture=True)
    for cid in _remove_chown_containers():
        print(f"  Removed {cid[:12]}, a build cache's one-shot left behind.")
    mounted = {m.get("Name") for d in workers for m in d.get("Mounts") or [] if m.get("Type") == "volume"}
    for cache in worker_caches():
        remove_cache(cache)
        if cache not in mounted:
            print(f"  Removed build cache {cache}, which had no worker.")
    return [d["Name"].lstrip("/") for d in workers]


def remove(project: str) -> None:
    """Remove the project's worker, its cache volume (and an earlier release's)
    and this user's builder entry."""
    name, worker = builder_name(project), worker_name(project)
    _worker_spec(worker)  # Refuse a different container before removing any project resources.
    cache, legacy = cache_name(project), legacy_cache_name(project)
    _remove_chown_containers(cache)  # a leaked one would hold the cache
    for cmd, what in (
            (['docker', 'buildx', 'rm', '--force', name], f"project builder {name}"),
            (['docker', 'rm', '--force', '--', worker], f"build worker {worker}"),
            (['docker', 'volume', 'rm', '--', cache], f"build cache volume {cache}"),
            (['docker', 'volume', 'rm', '--', legacy], f"build cache volume {legacy}")):
        result = run(cmd, capture=True, check=False)
        if result.returncode and not _missing(result.stderr):
            raise DockerError(f"Cannot remove {what}: {result.stderr}. Remove it by hand and "
                              f"retry project-delete.")
