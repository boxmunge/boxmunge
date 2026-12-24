# SPDX-License-Identifier: Apache-2.0
"""The actions a preset opens to project keys that need a conscious decision."""
from __future__ import annotations

from boxmunge.access.presets import PRESETS, SCOPE_PROJECT
from boxmunge.api.actions import build_registry

ALLOWED = [action for action in build_registry().actions()
           if any(preset.allows_action(action.name) for preset in PRESETS.values())]

# A preset stands in for an action's `kinds`, so a preset that allows an
# action with kinds opens it to a caller its author did not name.
# The access actions speak about the key that calls, so a plugin has no use for them.
WITH_KINDS = {"identity.status", "identity.rotate_secret", "access.whoami", "access.requests", "access.request"}

_CADDY = "Reloads Caddy, which checks every project's site file; the answer is this project's."
_RELEASE = ("Compares the release's hosts with the box's reserved hosts and applies the box's policy; "
            "a refusal names this project's own host.")
_DECISION = "The project's own decisions and ledger, with the box's own settings for updates and trust."

# Every project-scope action a preset allows, and what it reads beyond its
# project. No test can tell this from the code (the reads are many calls
# down), so each action is listed by hand: before adding one, check that
# neither its answer nor its errors show another project's data.
BOX_WIDE_READS = {
    "backups.list": "None: the project's own snapshots, and the box's signing keys to check them.",
    "identity.rotate_secret": "The identity service, which serves every realm; asked for this project's client only.",
    "identity.status": "The identity service, which serves every realm; asked for this project's realm only.",
    "project.backup": "None: the project's own data, and the box's backup key.",
    "project.certs_retry": "Every project's domains, and one box-wide wait between retries: its refusal "
                           "says another project retried last, not which.",
    "project.deploy": _RELEASE,
    "project.get": "None: the project's own state files.",
    "project.health": "None: the project's own smoke checks.",
    "project.logs": "None: the project's own containers.",
    "project.pause": _CADDY,
    "project.promote": _RELEASE,
    "project.rehearse": "The box's backup key and off-site remote, for this project's directory on it, the "
                        "box's free disk and memory, and whether a rehearsal of any project is running.",
    "project.rescan": "The box's one scan lock and its KEV catalog; the findings are this project's.",
    "project.resume": _CADDY,
    "project.rollback": _RELEASE,
    "project.stage": _RELEASE,
    "project.tls_log": "Every project's domains and Caddy's whole log, to keep only this project's lines.",
    "project.unstage": _CADDY,
    "security.project": "None: the project's own scan state, suppressions and manifest.",
    "supply_chain.approve": _DECISION,
    "supply_chain.pin": _DECISION,
    "supply_chain.project": _DECISION,
    "supply_chain.unpin": _DECISION,
    "supply_chain.untrust": _DECISION,
}


def test_a_preset_opens_an_action_with_kinds_only_on_purpose() -> None:
    assert {action.name for action in ALLOWED if action.kinds} == WITH_KINDS


def test_every_project_action_a_preset_opens_says_what_it_reads_of_the_box() -> None:
    assert {action.name for action in ALLOWED if action.scope == SCOPE_PROJECT} == set(BOX_WIDE_READS)
    assert all(reason.strip() for reason in BOX_WIDE_READS.values())
