# SPDX-License-Identifier: Apache-2.0
"""What the identity health check collects: findings, each with its fix."""
from __future__ import annotations

from datetime import datetime

_RANK = {"ok": 0, "warn": 1, "error": 2}


class Findings:
    def __init__(self) -> None:
        self.items: list[tuple[str, str]] = []
        self.notes: list[str] = []   # detail that is no problem yet

    def add(self, status: str, what: str, fix: str) -> None:
        self.items.append((status, f"{what} Fix: {fix}"))

    @property
    def status(self) -> str:
        return max((s for s, _ in self.items), key=_RANK.__getitem__, default="ok")


def as_root(command: str) -> str:
    """A remedy that needs root, said once and the same way in every fix."""
    return f"run sudo {command} (needs root)"


def logs(unit: str) -> str:
    return f"journalctl -u {unit} says why (reading it may need root)"


def utc(text: str) -> datetime:
    """A timestamp with a time zone; a naive one is refused."""
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError(f"{text!r} has no time zone")
    return moment
