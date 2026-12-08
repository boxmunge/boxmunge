# SPDX-License-Identifier: Apache-2.0
"""Risk is declared by trusted action definitions, never by request parameters."""
from enum import Enum


class Risk(Enum):
    HIGH = "high"
    LOW = "low"


# Everything else defaults to high. Adding an action cannot silently bypass UV.
SESSION_ACTIONS = frozenset({"project.resume", "project.backup", "project.stage",
                             "project.unstage", "project.rescan", "project.scan"})


def platform_risk(name: str) -> Risk:
    return Risk.LOW if name in SESSION_ACTIONS else Risk.HIGH


def app_risk(declaration: dict) -> Risk:
    return Risk.LOW if declaration.get("risk") == "low" else Risk.HIGH
