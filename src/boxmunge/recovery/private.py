# SPDX-License-Identifier: Apache-2.0
"""The values a project's containers are given, so that what the copy prints
can be kept without them: a smoke test's message or a restore command's error
goes into the record, the alert and the job's result."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.recovery import could_not_run
from boxmunge.root_health_scrub import MIN_VALUE, REDACTED, redact, scrub, with_encoded
from boxmunge.secrets import SecretsFile, SecretsFileError, named_values

_URL_PASSWORD = re.compile(r"://[^/\s:@]*:([^@\s]+)@")
# A value too short to replace wherever it occurs (MIN_VALUE) is replaced as a
# whole word when its variable's name says that it is a secret.
_SECRET_NAME = re.compile(r"(?i)pass|secret|token|key")
_MIN_WORD = 3
_SECRET = "secret"   # the name given to a value that is one whatever it is called

Named = tuple[str, str]   # a variable's name, its value


@dataclass(frozen=True)
class Private:
    """What a text must not repeat: `values` anywhere, `words` as whole words."""
    values: frozenset[str] = frozenset()
    words: frozenset[str] = frozenset()

    def __or__(self, other: Private) -> Private:
        return Private(self.values | other.values, self.words | other.words)

    def scrub(self, text: str) -> str:
        """`text` as root_health_scrub.scrub returns it. The words go after
        the values, for one of them may be a part of a value."""
        text = redact(text, self.values)
        if self.words:
            words = "|".join(map(re.escape, sorted(self.words, key=len, reverse=True)))
            text = re.sub(rf"(?<!\w)(?:{words})(?!\w)", REDACTED, text)
        return scrub(text, frozenset())   # nothing left to replace; cut to length


def project_values(paths: BoxPaths, project: str) -> Private:
    """Those of the project's secrets.env. Raises Ended when it cannot be read."""
    secrets = SecretsFile.project(paths, project)
    try:
        return _private(named_values(secrets), set())
    except (OSError, SecretsFileError) as e:   # its text may quote the line
        raise could_not_run("set-up", f"{secrets.path} cannot be read "
                                      f"({type(e).__name__})") from None


def service_values(model: dict[str, Any], services: list[str], project: str) -> Private:
    """Those the services' environment, env files and secrets give them.
    A name boxmunge itself writes in a result stays readable."""
    found: list[Named] = []
    for name in services:
        svc = model["services"][name]
        found += [(k, str(v)) for k, v in (svc.get("environment") or {}).items()
                  if v is not None]
        for entry in svc.get("env_file") or []:
            found += _env_values(_read(entry["path"] if isinstance(entry, dict) else entry))
        for ref in svc.get("secrets") or []:
            item = model["secrets"][ref["source"]]
            text = item["content"] if "content" in item else _read(item.get("file"))
            found += [(_SECRET, line.strip()) for line in (text, *text.splitlines())]
    return _private(found, {project, *model["services"]})


def _private(found: Iterable[Named], names: set[str]) -> Private:
    found = list(found)
    found += [(_SECRET, p) for _name, value in found for p in _URL_PASSWORD.findall(value)]
    # An error may show a value as Python writes it, with its escapes.
    found += [(name, repr(value)[1:-1]) for name, value in found]
    return Private(with_encoded({value for _name, value in found} - names),
                   frozenset(value for name, value in found
                             if _MIN_WORD <= len(value) < MIN_VALUE
                             and _SECRET_NAME.search(name)) - names)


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


def _env_values(text: str) -> Iterator[Named]:
    """Each line's value as written, without its quotes, and without a comment."""
    for line in text.splitlines():
        name, _, raw = line.partition("=")
        raw = raw.strip()
        for value in (raw, raw.strip("'\""), raw.split(" #", 1)[0].strip().strip("'\"")):
            yield name, value
