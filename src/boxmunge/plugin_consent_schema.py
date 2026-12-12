# SPDX-License-Identifier: Apache-2.0
"""Bounded project consent for named plugins and observation wildcards."""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Mapping

from boxmunge.closed_manifest import check_fields, shown
from boxmunge.paths import validate_project_name

ConsentTier = Literal["observe", "operate"]
MAX_ENTRIES = 64


@dataclass(frozen=True)
class ProjectConsent:
    allow: Mapping[str, ConsentTier]
    wildcard: Literal["observe"] | None

    def __post_init__(self):
        object.__setattr__(self, "allow", MappingProxyType(dict(self.allow)))


def parse_project_consent(block: dict | None) -> ProjectConsent:
    """Parse a project's optional plugins block without granting platform access."""
    if block is None:
        return ProjectConsent({}, None)
    check_fields(block, "plugins", set(), {"allow"})
    entries = block.get("allow", {})
    if not isinstance(entries, dict):
        raise ValueError("plugins.allow must be a mapping of plugin names to observe or operate.")
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"plugins.allow must contain at most {MAX_ENTRIES} entries, including the wildcard.")
    allow, wildcard = {}, None
    for name, tier in entries.items():
        if not isinstance(tier, str) or tier not in ("observe", "operate"):
            raise ValueError(f"plugins.allow.{shown(name)} must be observe or operate.")
        if name == "*":
            if tier == "operate":
                raise ValueError("plugins.allow: a wildcard with operate would cover plugins installed later; name each plugin instead.")
            wildcard = "observe"
        else:
            validate_project_name(name)
            allow[name] = tier
    return ProjectConsent(allow, wildcard)
