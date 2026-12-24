# SPDX-License-Identifier: Apache-2.0
"""A message that names another project, and who reads which form of it.

The box's owner is told which project holds a name (proxy_names); a project
key is told only that another project does. One run writes for both: a
project key's start alerts the owner, and the owner's deploy logs lines the
project's keys read with `log`. So a Clash reads as the general text, also
in an f-string, a log line, JSON or a traceback, and the full one is had
only by asking for it:

- told: what is printed or put in a result, for whoever asked for this run.
- log_told: the box's log, where a project's own entries are its keys'.
- full_error: a log line for the owner alone, about an exception.
- full: an alert, and the key that decides whether it was sent already
  (two clashes with different projects can read the same in general).

An exception about a clash is a ToldError, whose str() is the general text
too: a place that shows the owner a refusal says told(error).
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING

from boxmunge.log import log_file_only, no_log_file

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class Clash(str):
    """The message for a project key; `full` is the same one for the owner."""
    full: str

    def __new__(cls, full: str, general: str) -> Clash:
        clash = super().__new__(cls, general)
        clash.full = full
        return clash

    def __getnewargs__(self) -> tuple[str, str]:
        return self.full, str(self)


class ToldError(Exception):
    """An exception raised with one message, which may be a Clash: `problem`
    is that message. str(), repr() and args have its general text, whoever
    formats them: a traceback does so for each exception in its chain."""

    def __init__(self, problem: str) -> None:
        Exception.__init__(self, str(problem))
        self.problem = problem


def full(text: str) -> str:
    """*text* as the box's owner may read it."""
    return text.full if isinstance(text, Clash) else text


def full_error(error: BaseException) -> str:
    """An exception's text as the box's owner may read it: for a log line
    without a project."""
    return full(error.problem) if isinstance(error, ToldError) else str(error)


def told(said: str | Exception) -> str:
    """A message, or an exception's, for whoever asked for what this process
    is doing."""
    text = said.problem if isinstance(said, ToldError) else said
    if not isinstance(text, Clash):
        return str(text)
    from boxmunge.access.caller import for_project_key   # it imports the release core
    return str(text) if for_project_key() else text.full


def reworded(build: Callable[[Callable[[str], str]], str]) -> str:
    """A message made from others: *build* gets the function that words each
    of them. A Clash when one of them is (an f-string alone would keep only
    the general text)."""
    whole, general = build(full), build(str)
    return whole if whole == general else Clash(whole, general)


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
                log(component, text.full, paths)
        for text in dict.fromkeys(map(str, texts)):
            log(component, text, paths, project=project)
