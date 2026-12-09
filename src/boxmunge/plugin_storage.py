# SPDX-License-Identifier: Apache-2.0
"""Persistent plugin volumes, independent of publisher images and project paths.

The portable local driver has no per-volume quota. Admission and health use
allocated bytes (five-second cached checks), never claim a kernel write cap.
Only the platform helper sees this one volume, without network or secrets.
"""
import hashlib
import json
import subprocess
import uuid
import threading
import time

from boxmunge.data_helper import helper_argv, helper_output, run_helper, volume
from boxmunge.docker_run import DockerError, docker_env, run
from boxmunge.bounded_run import run_bounded
from boxmunge.paths import validate_project_name

DEFAULT_LIMIT = 256 * 1024 * 1024
_LABEL = "io.boxmunge.plugin-data"
_cache, _guard = {}, threading.Lock()
_locks = [threading.Lock() for _ in range(128)]


def limit(value):
    if type(value) is not int or not DEFAULT_LIMIT <= value <= 1024**4:
        raise ValueError("Plugin data limit must be 256–1048576 MiB. Raise it with plugin install --data-limit-mib.")
    return value


def name(project):
    validate_project_name(project)
    # No underscore: cannot equal any ordinary project's <project>_<key>.
    return f"boxmunge-plugin-{project}-data"


def _labels(project, publisher):
    pin = hashlib.sha256(json.dumps(publisher, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {_LABEL: project, _LABEL + ".publisher": pin, _LABEL + ".version": "1"}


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
        raise ValueError(f"Plugin {project} data volume does not match its publisher and local storage. Inspect it over SSH; retained data was left untouched.")
    return target


def ensure(project, entry):
    target = inspect(project, entry["release"]["publisher"], create=True)
    uid = entry["uid"]
    if type(uid) is not int or not 62000 <= uid < 62128:
        raise ValueError("Plugin data needs its allocated container UID.")
    # find never follows links; -h changes a link itself. The volume cannot
    # contain a hard link to a different filesystem or any host bind path.
    try:
        run_helper("plugin-data-owner", volume(target, "/data"),
                   f"find /data -xdev -exec chown -h {uid}:{uid} {{}} + && chmod 700 /data", timeout=15)
    except DockerError as exc:
        raise ValueError("Cannot prepare plugin data ownership. Check Docker and retry plugin install over SSH.") from exc
    invalidate(project)
    require_room(project, entry, fresh=True)


def invalidate(project):
    with _guard:
        _cache.pop(project, None)


def usage(project, entry, *, fresh=False):
    identity = (entry["uid"], entry["data_limit_bytes"], entry["release"]["publisher"])
    with _guard:
        cached = _cache.get(project)
    if not fresh and cached and cached[0] == identity and time.monotonic() - cached[1] < 5:
        return cached[2]
    lock = _locks[entry["uid"] - 62000]
    if not lock.acquire(blocking=False):
        raise ValueError("This plugin's data measurement is already running. Retry in a moment.")
    try:
        target = inspect(project, entry["release"]["publisher"])
        try:
            text = helper_output("plugin-data-usage", volume(target, "/data", ro=True),
                                 "du -sk /data", timeout=5)
        except DockerError as exc:
            raise ValueError("Cannot measure plugin data within five seconds. Inspect its /data volume over SSH.") from exc
        fields = text.split()
        if len(fields) != 2 or not fields[0].isascii() or not fields[0].isdecimal() or fields[1] != "/data":
            raise ValueError("Cannot measure plugin data storage. Inspect its volume over SSH.")
        used = int(fields[0]) * 1024
        with _guard:
            if len(_cache) >= 128:
                _cache.pop(next(iter(_cache)))
            _cache[project] = (identity, time.monotonic(), used)
        return used

    finally:
        lock.release()


def require_room(project, entry, *, fresh=False):
    maximum = limit(entry["data_limit_bytes"])
    used = usage(project, entry, fresh=fresh)
    if used >= maximum:
        raise ValueError(f"Plugin {project} data uses {used} bytes, reaching its {maximum}-byte limit. "
                         "The operator must raise --data-limit-mib with plugin install or free space in its retained /data volume before retrying. "
                         "The local Docker driver has no hard write quota.")
    return used


def purge(project, entry):
    target = inspect(project, entry["release"]["publisher"])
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
