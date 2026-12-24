# SPDX-License-Identifier: Apache-2.0
"""The values a project's containers are given, so that what the copy prints
can be kept without them: a smoke test's message or a restore command's error
goes into the record, the alert and the job's result."""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.recovery import could_not_run
from boxmunge.root_health_scrub import with_encoded
from boxmunge.secrets import SecretsFile, SecretsFileError, values

_URL_PASSWORD = re.compile(r"://[^/\s:@]*:([^@\s]+)@")


def project_values(paths: BoxPaths, project: str) -> frozenset[str]:
    """Those of the project's secrets.env. Raises Ended when it cannot be read."""
    secrets = SecretsFile.project(paths, project)
    try:
        return _values(values(secrets), set())
    except (OSError, SecretsFileError) as e:   # its text may quote the line
        raise could_not_run("set-up", f"{secrets.path} cannot be read "
                                      f"({type(e).__name__})") from None


def service_values(model: dict[str, Any], services: list[str], project: str) -> frozenset[str]:
    """Those the services' environment, env files and secrets give them.
    A name boxmunge itself writes in a result stays readable."""
    found: list[str] = []
    for name in services:
        svc = model["services"][name]
        found += [str(v) for v in (svc.get("environment") or {}).values() if v is not None]
        for entry in svc.get("env_file") or []:
            found += _env_values(_read(entry["path"] if isinstance(entry, dict) else entry))
        for ref in svc.get("secrets") or []:
            item = model["secrets"][ref["source"]]
            text = item["content"] if "content" in item else _read(item.get("file"))
            found += [text.strip(), *(line.strip() for line in text.splitlines())]
    return _values(found, {project, *model["services"]})


def _values(found: list[str], names: set[str]) -> frozenset[str]:
    passwords = [p for value in found for p in _URL_PASSWORD.findall(value)]
    return with_encoded(set(found + passwords) - names)


def _read(path: str | None) -> str:
    """A missing file has no values: the copy refuses one it needs, by name."""
    if path is None:
        return ""
    try:
        return read_bytes_nofollow(Path(path)).decode("utf-8", "replace")
    except FileNotFoundError:
        return ""
    except OSError as e:
        raise could_not_run("isolation", f"{path} could not be read: {e}") from e


def _env_values(text: str) -> Iterator[str]:
    """Each line's value as written, without its quotes, and without a comment."""
    for line in text.splitlines():
        raw = line.partition("=")[2].strip()
        yield from (raw, raw.strip("'\""), raw.split(" #", 1)[0].strip().strip("'\""))
