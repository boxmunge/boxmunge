# SPDX-License-Identifier: Apache-2.0
"""Persistent plugin volumes, independent of publisher images and project paths.

The portable local driver has no per-volume quota. Admission and health use
allocated bytes and directory entries, never claim a kernel write cap.
Only the platform helper sees this one volume, without network or secrets.
"""
import copy
import hashlib
import logging
import json
import subprocess
import uuid
import threading
import time

from boxmunge.data_helper import helper_argv, helper_output, run_helper, volume
from boxmunge.docker_run import DockerError, docker_env, run
from boxmunge.bounded_run import run_bounded
from boxmunge.paths import validate_project_name
from boxmunge.plugin_manifest import validate_release

DEFAULT_LIMIT = 256 * 1024 * 1024
FILE_LIMIT = 100_000
REFRESH_SECONDS = 30
STALE_SECONDS = 120
MEASUREMENT_SECONDS = 30
FIRST_SAMPLE_SECONDS = 40  # two 5 s volume inspections plus the 30 s helper
REFRESH_WORKERS = 4
_LABEL = "io.boxmunge.plugin-data"
_cache, _guard = {}, threading.Lock()
_locks = [threading.Lock() for _ in range(128)]
_changed = threading.Condition(_guard)
_watched, _inflight = {}, set()
_workers = []
_log = logging.getLogger(__name__)


def limit(value):
    if type(value) is not int or not DEFAULT_LIMIT <= value <= 1024**4:
        raise ValueError("Plugin data limit must be 256–1048576 MiB. Raise it with plugin install --data-limit-mib.")
    return value


def name(project):
    # No paths: this is the plugin's own name, which install never grandfathers.
    validate_project_name(project)
    # No underscore: cannot equal any ordinary project's <project>_<key>.
    return f"boxmunge-plugin-{project}-data"


class VolumeIdentityError(ValueError):
    """The named data volume exists but is not this plugin's (publisher, driver, labels)."""


def identity(release):
    """Bind data to a registry publisher or a stable source location."""
    validate_release(release)
    if release.get("kind", "registry") == "source":
        return {"kind": "source", "source": release["source"], "path": release["path"]}
    return release["publisher"]


def _labels(project, publisher):
    pin = hashlib.sha256(json.dumps(publisher, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    binding = ".source" if publisher.get("kind") == "source" else ".publisher"
    return {_LABEL: project, _LABEL + binding: pin, _LABEL + ".version": "1"}


def _docker(*args):
    try:
        return run(["docker", *args], capture=True, check=True, timeout=5).stdout
    except DockerError as exc:
        raise ValueError("Cannot inspect plugin data storage. Check Docker and plugin list over SSH.") from exc


def inspect(project, publisher, *, create=False):
    target = name(project)
    existing = _docker("volume", "ls", "--filter", "name=^" + target + "$", "--format", "{{.Name}}").splitlines()
    if not existing:
        if not create:
            raise ValueError(f"Plugin {project} data volume is missing. Retry plugin install over SSH.")
        labels = [arg for key, value in _labels(project, publisher).items() for arg in ("--label", key + "=" + value)]
        _docker("volume", "create", "--driver", "local", *labels, target)
    docs = json.loads(_docker("volume", "inspect", target))
    if (not isinstance(docs, list) or len(docs) != 1 or not isinstance(docs[0], dict)
            or docs[0].get("Name") != target or docs[0].get("Driver") != "local" or docs[0].get("Options")
            or any((docs[0].get("Labels") or {}).get(key) != value for key, value in _labels(project, publisher).items())):
        raise VolumeIdentityError(
            f"Plugin {project} data volume {target} does not match its publisher or source identity and local storage. "
            f"Inspect it over SSH; retained data was left untouched. To delete that data deliberately and start over, "
            f"run sudo boxmunge-server plugin remove {project} --purge.")
    return target


def ensure(project, entry):
    target = inspect(project, identity(entry["release"]), create=True)
    uid = entry["uid"]
    if type(uid) is not int or not 62000 <= uid < 62128:
        raise ValueError("Plugin data needs its allocated container UID.")
    # Check limits before ownership repair, including on upgrade/heal.
    require_room(project, entry, fresh=True)
    # find never follows links; -h changes a link itself. The volume cannot
    # contain a hard link to a different filesystem or any host bind path.
    try:
        run_helper("plugin-data-owner", volume(target, "/data"),
                   rf"find /data -xdev \( ! -user {uid} -o ! -group {uid} \) -exec chown -h {uid}:{uid} {{}} + && chmod 700 /data", timeout=1800)
    except DockerError as exc:
        raise ValueError("Cannot prepare plugin data ownership. Check Docker and retry plugin install over SSH.") from exc
    invalidate(project)
    require_room(project, entry, fresh=True)


def invalidate(project):
    with _changed:
        _cache.pop(project, None)
        _watched.pop(project, None)
        _changed.notify_all()


def _start_refresher_locked():
    if not _workers:
        for number in range(REFRESH_WORKERS):
            worker = threading.Thread(target=_refresher, name=f"plugin-storage-{number}", daemon=True)
            _workers.append(worker)
            worker.start()


def _track(project, entry, *, fresh=False, paths=None):
    name(project)
    uid = entry["uid"]
    if type(uid) is not int or not 62000 <= uid < 62128:
        raise ValueError("Plugin data needs its allocated container UID.")
    binding = (uid, json.dumps(identity(entry["release"]), sort_keys=True))
    with _changed:
        current = _watched.get(project)
        if (current is None or current[0] != binding
                or (paths is not None and current[4] is not None and paths.config != current[4].config)):
            # A UID has one active plugin; bound even stale registrations to 128.
            for old, record in list(_watched.items()):
                if record[0][0] == uid or (len(_watched) >= 128 and old == next(iter(_watched))):
                    _watched.pop(old)
                    _cache.pop(old, None)
            # Last refresh failure is scoped to this registration generation.
            current = [binding, copy.deepcopy(entry), object(), time.monotonic() + (REFRESH_SECONDS if fresh else 0), paths, None]
            _watched[project] = current
            _cache.pop(project, None)
            _changed.notify_all()
        if paths is not None:
            if current[4] is None:
                current[4] = paths
                _changed.notify_all()
            _start_refresher_locked()
        return current[2]


def _refresher():
    while True:
        with _changed:
            eligible = [(record[3], project, record) for project, record in _watched.items()
                        if record[4] is not None and record[2] not in _inflight]
            due, project, record = min(eligible, default=(None, None, None))
            now = time.monotonic()
            if due is None or due > now:
                _changed.wait(None if due is None else due - now)
                continue
            token = record[2]
            _inflight.add(token)
            record[3] = now + REFRESH_SECONDS
        try:
            _refresh(project, record[1], token)
        except Exception as exc:  # every failure must reach waiters, or they wait out the cap
            with _changed:
                if _watched.get(project) is record:
                    record[5] = (str(exc) if isinstance(exc, (ValueError, RuntimeError, OSError))
                                 else "an unexpected error; see the apid-worker journal.")
            if isinstance(exc, (ValueError, RuntimeError, OSError)):
                _log.warning("Plugin %s storage refresh failed: %s", project, exc)
            else:
                _log.exception("Plugin %s storage refresh failed unexpectedly", project)
        finally:
            with _changed:
                _inflight.discard(token)
                if _watched.get(project) is record:
                    record[3] = time.monotonic() + REFRESH_SECONDS
                _changed.notify_all()


def _reconcile(project, token):
    """Only background admission watches need an active checked registration."""
    from boxmunge.plugin_store import installed
    from boxmunge.state import StateError

    with _guard:
        current = _watched.get(project)
        if current is None or current[2] is not token:
            return False
        paths, entry = current[4], current[1]
    if paths is None:  # explicit supervisor setup/health, without a lasting watch
        return True
    try:
        grant = installed(paths).get(project)
    except StateError as exc:
        # Preserve the last successful sample's original age, never renew it
        # from an unverified registration. The normal retry delay still applies.
        raise ValueError(f"Cannot verify active plugin storage registration: {exc}") from exc
    if (grant is not None and grant.phase == "active" and grant.data_limit_bytes is not None
            and grant.uid == entry["uid"] and isinstance(grant.release, dict)
            and identity(grant.release) == identity(entry["release"])):
        return True
    with _changed:
        # An older read must never discard a newer registration generation.
        current = _watched.get(project)
        if current is not None and current[2] is token:
            _watched.pop(project)
            _cache.pop(project, None)
            _changed.notify_all()
    return False


def _refresh(project, entry, token):
    # Setup/health and the bounded background pool share each UID's lock.
    with _locks[entry["uid"] - 62000]:
        with _guard:
            current = _watched.get(project)
            if current is None or current[2] is not token:
                return None
        if not _reconcile(project, token):
            return None
        target = inspect(project, identity(entry["release"]))
        # Count entries, not newline-delimited names: hostile filenames cannot
        # hide files. Hard-linked names count separately, conservatively.
        script = ("du -sk /data && counts=$(find /data -xdev -exec sh -c "
                  "'printf \"%s\\n\" \"$#\"' sh {} +) && "
                  "printf '%s\\n' \"$counts\" | awk '{n += $1} END {print n+0}'")
        try:
            text = helper_output("plugin-data-usage", volume(target, "/data", ro=True),
                                 script, timeout=MEASUREMENT_SECONDS)
        except DockerError as exc:
            raise ValueError("Cannot measure plugin data within thirty seconds. Inspect its /data volume over SSH.") from exc
        fields = text.split()
        if (len(fields) != 3 or fields[1] != "/data"
                or any(not value.isascii() or not value.isdecimal() for value in (fields[0], fields[2]))):
            raise ValueError("Cannot measure plugin data storage. Inspect its volume over SSH.")
        measured = (int(fields[0]) * 1024, int(fields[2]))
        if measured[1] < 1:
            raise ValueError("Plugin data measurement omitted its root directory. Inspect its volume over SSH.")
        if not _reconcile(project, token):
            return None
        with _changed:
            current = _watched.get(project)
            if current is None or current[2] is not token:
                return None
            _cache[project] = (token, time.monotonic(), measured)
            current[3] = time.monotonic() + REFRESH_SECONDS
            current[5] = None
            _changed.notify_all()
        return measured


def measurement(project, entry, *, fresh=False, paths=None):
    """Handlers may wait for the first cached figure; stale figures refuse at once."""
    token = _track(project, entry, fresh=fresh, paths=paths)
    if fresh:
        measured = _refresh(project, entry, token)
        if measured is not None:
            return measured
    with _changed:
        cached = _cache.get(project)
        if cached is None and not fresh:
            def ready():
                current = _watched.get(project)
                return (project in _cache or current is None or current[2] is not token
                        or current[5] is not None)
            _changed.wait_for(ready, timeout=FIRST_SAMPLE_SECONDS)
            cached = _cache.get(project)
        if cached and cached[0] is token and time.monotonic() - cached[1] <= STALE_SECONDS:
            return cached[2]
        current = _watched.get(project)
        if current is not None and current[2] is token and current[5] is not None:
            raise ValueError(f"Plugin {project} data measurement failed: {current[5]} "
                             "Retry shortly; inspect plugin storage and Docker over SSH if this persists.")
        if current is None or current[2] is not token:
            raise ValueError(f"Plugin {project} registration changed during measurement. Retry.")
        if cached is None or cached[0] is not token:
            raise ValueError(f"Plugin {project} data has not been measured yet: the first measurement "
                             f"did not finish within {FIRST_SAMPLE_SECONDS} seconds. Retry shortly; "
                             "inspect plugin storage and Docker over SSH if this persists.")
    raise ValueError(f"Plugin {project} data measurement is older than 120 seconds. "
                     "Retry shortly; inspect plugin storage and Docker over SSH if this persists.")


def usage(project, entry, *, fresh=False, paths=None):
    return measurement(project, entry, fresh=fresh, paths=paths)[0]


def require_room(project, entry, *, fresh=False, paths=None):
    maximum = limit(entry["data_limit_bytes"])
    used, files = measurement(project, entry, fresh=fresh, paths=paths)
    if files > FILE_LIMIT:
        raise ValueError(f"Plugin {project} data has {files} files and directories, above its {FILE_LIMIT}-entry limit. "
                         "Free entries in its retained /data volume before retrying. The local Docker driver has no hard inode quota.")
    if used >= maximum:
        raise ValueError(f"Plugin {project} data uses {used} bytes, reaching its {maximum}-byte limit. "
                         "The operator must raise --data-limit-mib with plugin install or free space in its retained /data volume before retrying. "
                         "The local Docker driver has no hard write quota.")
    return used


def purge(project, entry, *, discard_mismatched=False):
    """Delete the data volume. `discard_mismatched`: the operator asked for the
    data to go (plugin remove --purge), so a volume failing the identity check
    is removed too, after saying whose it is."""
    try:
        target = inspect(project, identity(entry["release"]))
    except VolumeIdentityError:
        if not discard_mismatched:
            raise
        target = name(project)
        print(f"Plugin {project}: data volume {target} did not match this plugin's publisher or source identity; "
              f"removing it anyway because --purge was given.")
    _docker("volume", "rm", target)
    invalidate(project)


def dump(project, publisher, output, timeout):
    """Stream a data archive into the normal encrypted, signed backup pipeline."""
    target = inspect(project, publisher)
    container = "boxmunge-plugin-data-backup-" + uuid.uuid4().hex
    try:
        return run_bounded(helper_argv(container, volume(target, "/data", ro=True),
                           "tar -czf - -C /data ."), stdout=output, stderr=subprocess.PIPE,
                           timeout=timeout, env=docker_env(), keep=8192, budget=65536)
    finally:
        run(["docker", "rm", "-f", container], capture=True, check=False, timeout=15)
