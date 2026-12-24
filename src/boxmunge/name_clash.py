# SPDX-License-Identifier: Apache-2.0
"""A message that names another project, and who reads which form of it.

The box's owner is told which project holds a name (proxy_names); a project
key is told only that another project does. One run writes for both: a
project key's start alerts the owner, and the owner's deploy logs lines the
project's keys read with `log`. So a Clash holds the full text and carries
the general one, and each place that hands it on picks by reader:

- told: what is printed or raised, to whoever asked for this run.
- log_told: the box's log, where a project's own entries are its keys'.
- worded_for_keys: a project's log entry made from an exception, whose
  traceback is formatted by str().
- an alert, its de-duplication and a cached check take the text as it is,
  which is the full one.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

from boxmunge.log import log_file_only, no_log_file

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


_FOR_KEYS: ContextVar[bool] = ContextVar("boxmunge_worded_for_keys", default=False)


class Clash(str):
    """The full text; `general` is the same message for a project key."""
    general: str

    def __new__(cls, full: str, general: str) -> Clash:
        clash = super().__new__(cls, full)
        clash.general = general
        return clash


def general(text: str) -> str:
    """*text* as a project key may read it."""
    return text.general if isinstance(text, Clash) else text


def told(text: str) -> str:
    """*text* for whoever asked for what this process is doing."""
    if not isinstance(text, Clash):
        return text
    from boxmunge.access.caller import for_project_key   # it imports the release core
    return text.general if _FOR_KEYS.get() or for_project_key() else str(text)


@contextmanager
def worded_for_keys() -> Iterator[None]:
    """Word every message made in here as a project key may read it, whoever
    asked for this run."""
    token = _FOR_KEYS.set(True)
    try:
        yield
    finally:
        _FOR_KEYS.reset(token)


def reworded(build: Callable[[Callable[[str], str]], str]) -> str:
    """A message made from others: *build* gets the function that words each
    of them. A Clash when one of them is (an f-string alone would keep only
    the full text)."""
    full, hidden = build(str), build(general)
    return full if full == hidden else Clash(full, hidden)


def log_told(log: Callable[..., None], component: str, texts: Iterable[str],
             paths: BoxPaths, project: str) -> None:
    """*log* (log_error or log_warning) each of *texts* for *project*. A
    Clash's entry for the project has the general text; the full one is
    logged beside it without a project, which no project key is shown, and
    stderr gets the words for whoever asked. Clashes that read the same are
    one line there: how many projects there are is not said either."""
    texts = list(texts)
    if not any(isinstance(text, Clash) for text in texts):
        for text in texts:
            log(component, text, paths, project=project)
        return
    with no_log_file(paths):
        for text in dict.fromkeys(map(told, texts)):
            log(component, text, paths, project=project)
    with log_file_only(paths):
        for text in texts:
            if isinstance(text, Clash):
                log(component, str(text), paths)
        for text in dict.fromkeys(map(general, texts)):
            log(component, text, paths, project=project)


class ToldError(Exception):
    """An exception raised with one message, which may be a Clash: `problem`
    is that message, and str() is the words for whoever asked."""

    @property
    def problem(self) -> str:
        return self.args[0]

    def __str__(self) -> str:
        return told(self.args[0]) if len(self.args) == 1 else super().__str__()
