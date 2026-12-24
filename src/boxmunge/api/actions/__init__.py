# SPDX-License-Identifier: Apache-2.0
"""Action definitions, grouped by family, and the default registry."""
from __future__ import annotations

from boxmunge.api.actions import (
    access, appearance, themes, walls, settings, apps, backups, certs, domains, gate_sessions, identity, jobs, logs, metrics, operate_release, operate_runtime, project, recovery, rescan, schedule, security, status, traffic, usage,
)
from boxmunge.api.actions import supply_chain_decisions, supply_chain_trust, supply_chain_views
from boxmunge.api.registry import Registry

FAMILIES = (appearance, themes, walls, settings, gate_sessions, rescan, apps, status, metrics, traffic, schedule, usage, project, logs, domains, security, backups, recovery, jobs, operate_release, operate_runtime,
            supply_chain_views, supply_chain_decisions, supply_chain_trust, certs, identity, access)


def build_registry() -> Registry:
    """A registry holding every action of every family."""
    registry = Registry()
    for family in FAMILIES:
        for action in family.ACTIONS:
            registry.register(action)
    return registry
