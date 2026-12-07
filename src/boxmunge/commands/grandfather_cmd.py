# SPDX-License-Identifier: Apache-2.0
"""_supply-chain-grandfather [--no-render]: install.sh's step before the
Caddy seed (supply_chain.grandfather). Root only: it takes every project's
lock and asks Docker what each runs. Not in the deploy shell.

Then, unless --no-render, each project whose ledger it changed has its
overlay (compose.boxmunge.yml) rendered again under its project lock, so
the next start runs the digests just approved, and Caddy's override
likewise. Nothing is started. A project the upgrade's regeneration would
leave alone (an open install, a compose file or Caddy override this
release refuses, a manifest it cannot read) is not rendered, and is named:
a redeploy identifies it. Under the upgrade shim install.sh passes
--no-render: the shim's `upgrade --apply`, after the slot swap, regenerates
every overlay with this release's code anyway, and rendering before the
swap would leave a rolled-back box with an overlay its release did not
write.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone

from boxmunge.caddy import override_refusal
from boxmunge.commands.upgrade_offline import UnreadableRecord
from boxmunge.commands.upgrade_steps import (
    compose_refusal, exclusion, install_exclusion_text, require_manifest,
)
from boxmunge.compose_errors import ComposeError
from boxmunge.compose import prepare_compose_override
from boxmunge.fileutil import LockError, project_lock
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.paths import BoxPaths
from boxmunge.redeploy_hint import redeploy_command
from boxmunge.release_txn import InstallTxn
from boxmunge.state import StateError
from boxmunge.supply_chain import caddy_digest
from boxmunge.supply_chain.grandfather import (
    CADDY, Grandfathered, GrandfatherFailed, grandfather,
)
from boxmunge.supply_chain.ledger import read_ledger

COMMAND = "_supply-chain-grandfather"
# Exit status when everything was recorded but Caddy's digest could not be
# confirmed (containerd store): install.sh notes that the seed approves the
# release floor.
CADDY_UNCONFIRMED = 3
# Exit status when everything else was recorded but a project stayed busy
# through the lock wait: not an error, install.sh retries it on its next run.
PROJECT_BUSY = 4
COMPONENT = "supply-chain"
_TONIGHT = ("tonight's update records them (a project with container updates "
          "disabled needs a redeploy)")


def cmd_supply_chain_grandfather(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(COMMAND, args, flags={"--no-render"})
    if not running_as_root():
        print(f"ERROR: {COMMAND} takes every project's lock and asks Docker what it runs, "
              f"as root. Run: sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    rc = 0
    try:
        result = grandfather(paths, datetime.now(timezone.utc))
    except GrandfatherFailed as e:
        result, rc = e.result, 1
        message = (f"boxmunge could not record the running images of "
                   f"{', '.join(sorted(e.failures))} as your approved baseline. Nothing was "
                   f"stopped or pulled and they keep running; {_TONIGHT}. To record them "
                   f"now, fix the cause below and run: sudo boxmunge-server {COMMAND}")
        log_error(COMPONENT, f"{message}: {e}", paths)
        print(f"ERROR: {message}", file=sys.stderr)
        for target, why in sorted(e.failures.items()):
            print(f"  {target}: {why}", file=sys.stderr)
    else:
        done = "running images were recorded as approved; nothing was frozen"
        log_operation(COMPONENT, done, paths)
        print(done)
    if not parsed.has("--no-render") and not _render(paths, result.changed):
        rc = 1
    _report(paths, result)
    if rc == 0 and result.busy:
        rc = PROJECT_BUSY
    elif rc == 0 and result.unconfirmed:
        rc = CADDY_UNCONFIRMED
    sys.exit(rc)


def _render(paths: BoxPaths, changed: list[str]) -> bool:
    """Render the overlay of each changed target; False when one failed."""
    ok = True
    for target in changed:
        try:
            if target == CADDY:
                _render_caddy(paths)
                continue
            why = _render_project(paths, target)
        except (StateError, ManifestError, ComposeError, LockError, OSError) as e:
            fix = ("sudo boxmunge-server " + COMMAND if target == CADDY
                   else redeploy_command(paths, target))
            print(f"ERROR: {target}: its overlay was not rendered again: {e}. Its ledger "
                  f"is recorded; fix the cause, then run: {fix}", file=sys.stderr)
            log_error(COMPONENT, f"{target}: overlay not rendered: {e}", paths)
            ok = False
            continue
        if why is not None:
            print(f"  {target}: not rendered again ({why}); redeploy to identify: "
                  f"{redeploy_command(paths, target)}")
            log_warning(COMPONENT, f"{target}: overlay not rendered: {why}", paths,
                        project=target)
    return ok


def _render_caddy(paths: BoxPaths) -> None:
    entry = read_ledger(paths, CADDY).services.get(caddy_digest.SERVICE)
    if entry is not None and entry.approved is not None:
        caddy_digest.render(paths)


def _render_project(paths: BoxPaths, project: str) -> str | None:
    """Render the project's overlay, or say why the upgrade would not."""
    with project_lock(project, paths):
        excluded = exclusion(paths, project)
        if isinstance(excluded, InstallTxn):
            return install_exclusion_text(paths, project, excluded)
        if isinstance(excluded, UnreadableRecord):
            return excluded.text
        if excluded is not None:
            return str(excluded)
        manifest = load_manifest(require_manifest(paths.project_dir(project)))
        refusal = compose_refusal(paths, project, manifest) or override_refusal(paths, project)
        if refusal is not None:
            return refusal
        prepare_compose_override(paths, manifest, component=COMPONENT)
    return None


def _report(paths: BoxPaths, result: Grandfathered) -> None:
    for target, services in result.unconfirmed.items():
        for service, why in sorted(services.items()):
            line = (f"{target}/{service}: its running digest was not confirmed ({why}); it "
                    f"is not yet identified, so the Caddy seed approves the release floor")
            print(f"WARNING: {line}", file=sys.stderr)
            log_warning(COMPONENT, line, paths)
    for target, r in sorted(result.targets.items()):
        for line in r.warnings:
            print(f"WARNING: {line}", file=sys.stderr)
            log_warning(COMPONENT, line, paths)
        for service, why in sorted(r.skipped.items()):
            print(f"  {target}/{service}: not recorded, {why}; redeploy to identify")
    if result.unidentified:
        print(f"Not yet recorded as approved; {_TONIGHT}:")
        for target, services in result.unidentified.items():
            print(f"  {target}: {', '.join(services)}")
    for project in sorted(result.busy):
        line = (f"{project} was busy, so boxmunge could not record its running images as your "
                f"approved baseline. Nothing changed and it keeps running on its image tags; "
                f"nothing is quarantined or blocked. Tonight's update records them; if container updates "
                f"are disabled for it, run: {redeploy_command(paths, project)} (or "
                f"`sudo boxmunge-server {COMMAND}` once it is idle)")
        print(f"WARNING: {line}", file=sys.stderr)
        log_warning(COMPONENT, line, paths, project=project)
