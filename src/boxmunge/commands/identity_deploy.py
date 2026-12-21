# SPDX-License-Identifier: Apache-2.0
"""Where application identity meets the deploy path (brief §4.1, D-D, D-G, D-H).

The deploy side never reaches the identity service: every step here goes
through `identity_client` (the root helper). A box where no project has ever
used identity (no `config/identity/`) and a release without `identity:` or a
route `gate:` cause no helper call at all, so non-identity deploys are
byte-for-byte what they were.

- `before_caddy`: from `release_config.generate_release_config`, before the
  Caddy site is written: D-H and D-G refusals, the auth host's DNS preflight,
  then `identity_client.ensure`. On a box with identity, a release without
  `identity:` still calls ensure, so a member project's leave is staged (the
  helper is a no-op for a non-member and finishes an intent a crash left).
- `settle`: from `deploy_steps.record_deploy_state` (deploy, promote and
  rollback all reach it): commit when the switch was recorded deployed,
  revert when it was recorded failed.
- `gate_probe_ok`: from the smoke step, before the switch is recorded.
- `rollback_refusal`: rollback never changes membership (§4.1).
- `remove_staging_client`: every staging teardown (failed stage, unstage,
  promote) removes the `<project>-staging` client and identity-staging.env.
- `leave_before_delete`: project delete leaves the realm first; the helper
  refuses the last member project, and nothing is deleted then.
"""
from __future__ import annotations

import os
import sys
from typing import Any

from boxmunge import identity_client
from boxmunge.log import log_error
from boxmunge.release_target import DeployRefused

# The commands whose --dns-pending the preflight honours, by deploy component.
_DNS_COMMAND = {"promote": "promote"}


def gated_routes(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    """(service, path) of every route with a `gate:`."""
    found = []
    services = manifest.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        routes = svc.get("routes") if isinstance(svc, dict) else None
        for route in routes if isinstance(routes, list) else ():
            if isinstance(route, dict) and "gate" in route:
                found.append((str(name), str(route.get("path"))))
    return found


def uses_identity(manifest: dict[str, Any]) -> bool:
    return "identity" in manifest or bool(gated_routes(manifest))


def box_has_identity(paths) -> bool:
    """Some project on this box has used identity: root's realms directory exists."""
    from boxmunge.identity.realms import identity_dir
    return os.path.lexists(identity_dir(paths))


def _spec(manifest: dict[str, Any]):
    from boxmunge.identity.manifest import parse
    spec, errors = parse(manifest)
    if errors:
        raise DeployRefused(errors)
    return spec


def override_refusals(paths, project: str, manifest: dict[str, Any]) -> list[str]:
    """D-H (gated routes with caddy.override.conf) and D-G (identity: with
    caddy.staging.override.conf)."""
    problems = []
    gated = gated_routes(manifest)
    if gated and os.path.lexists(paths.project_caddy_override(project)):
        where = ", ".join(path for _, path in gated)
        problems.append(f"caddy.override.conf replaces the generated site, so the gate on {where} "
                        f"would not apply. Remove the override or the gate.")
    if "identity" in manifest and os.path.lexists(paths.project_staging_caddy_override(project)):
        problems.append("caddy.staging.override.conf replaces the generated staging site, so the "
                        "staging gate and its own sign-in client would not apply. Remove "
                        "caddy.staging.override.conf or identity:.")
    return problems


def _records(paths, host: str) -> str:
    from boxmunge.box_addresses import BoxAddressError, box_addresses
    try:
        addresses, _ = box_addresses(paths)
    except BoxAddressError as e:
        return (f"an A record (and an AAAA record if the box has IPv6) for {host} pointing at "
                f"this box; its addresses could not be read: {e}")
    return "; ".join(f"{host}. {'AAAA' if ':' in a else 'A'} {a}" for a in addresses)


def auth_host_dns(paths, project: str, auth_host: str, component: str) -> None:
    """D-D: the sign-in host must point here before the first certificate.
    Honours --dns-pending (dns_preflight.dns_pending) like the release's hosts."""
    from boxmunge.dns_preflight import FLAG, dns_ready
    command = _DNS_COMMAND.get(component, "prod-deploy")
    if dns_ready(paths, project, [auth_host], command=command):
        return
    raise DeployRefused([
        f"identity.auth_host {auth_host} does not point at this box yet, so its sign-in pages "
        f"would have no certificate. Add these DNS records: {_records(paths, auth_host)}. Then "
        f"run {command} {project} again, or go ahead now with {command} {project} {FLAG}."])


def before_caddy(paths, project: str, manifest: dict[str, Any], component: str) -> bool:
    """Everything identity needs before the Caddy site is written. True when the
    helper was asked to ensure (the caller reverts on a later failure).
    Raises DeployRefused."""
    uses = uses_identity(manifest)
    if not uses and not box_has_identity(paths):
        return False
    if uses:
        spec = _spec(manifest)
        problems = override_refusals(paths, project, manifest)
        if problems:
            raise DeployRefused(problems)
        if component == "rollback":
            # The target was served here before, and the auth host never changes (D-A).
            print(f"  DNS preflight: identity.auth_host {spec.auth_host}: not run for a rollback.")
        else:
            auth_host_dns(paths, project, spec.auth_host, component)
    try:
        identity_client.ensure(paths, project, staging=False)
        require_env_file(paths, project, manifest, staging=False)
    except DeployRefused as refused:
        revert_after(paths, project, refused)   # whatever it staged before refusing
        raise
    return True


def require_env_file(paths, project: str, manifest: dict[str, Any], *, staging: bool) -> None:
    """After a successful ensure, a release with an OIDC client has its env file:
    compose.identity_env_file leaves a missing one out of the overlay, so a
    missing file here would start the app without its sign-in settings."""
    if "identity" not in manifest or _spec(manifest).oidc is None:
        return
    from boxmunge.identity.env_files import env_path
    path = env_path(paths, project, staging)
    if not os.path.lexists(path):
        raise DeployRefused([f"The identity helper reported success but {path} doesn't exist, so "
                             f"{project}'s OIDC service would start without its sign-in settings. Deploy "
                             f"again; if it repeats, run boxmunge identity status {project} and report it."])


def revert_after(paths, project: str, failure: BaseException) -> None:
    """A deploy failed after ensure: drop its staged change. A failed revert is
    added to the refusal being raised (the next ensure or health finishes it)."""
    try:
        identity_client.revert(paths, project)
    except identity_client.IdentityHelperError as e:
        note = f"and its staged identity change could not be reverted: {e}"
        if isinstance(failure, DeployRefused):
            failure.problems.append(note)
            failure.args = ("\n".join(f"- {p}" for p in failure.problems),)
        else:
            print(f"  WARNING: {note}", file=sys.stderr)


def settle(paths, project: str, meta: dict | None) -> None:
    """Commit the staged membership once the switch is recorded deployed, else
    revert it. Never raises: the release is already recorded; a failure is
    an ERROR with the fix, and health reports the open intent until the next
    ensure finishes it."""
    if not box_has_identity(paths):
        return
    healthy = meta is not None and meta.get("outcome") == "deployed"
    verb = identity_client.commit if healthy else identity_client.revert
    try:
        verb(paths, project)
    except identity_client.IdentityHelperError as e:
        what = "committed" if healthy else "reverted"
        text = (f"{project}'s identity change could not be {what}: {e.message} Fix: {e.fix} "
                f"The next deploy of {project} finishes it.")
        print(f"  ERROR: {text}", file=sys.stderr)
        log_error("deploy", text, paths, project=project)


def gate_probe_ok(paths, project: str, manifest: dict[str, Any]) -> bool:
    """The deploy-time gate probe for a release with gated routes, before the
    switch is recorded (and so before commit). It can only ask the box's
    Caddy once the new site is loaded, so a failure fails closed: the
    project's site is replaced by the maintenance page at once
    (close_gated_site), and the deploy fails. Before go-live, no identity
    deploy starts unless the throwaway probe of the running Caddy passed
    (gate_probe.deploy_blocked, checked again here)."""
    if not gated_routes(manifest):
        return True
    from boxmunge.identity.gate_probe import probe_deploy
    print("  Probing the gated routes through Caddy...")
    try:
        probe_deploy(paths, project, manifest, staging=False)
    except DeployRefused as e:
        print(f"  ERROR: The gate probe failed:\n{e}", file=sys.stderr)
        log_error("deploy", f"Gate probe failed: {e}", paths, project=project)
        close_gated_site(paths, project, manifest)
        return False
    print("  Gate probe passed.")
    return True


def close_gated_site(paths, project: str, manifest: dict[str, Any]) -> None:
    """Serve the maintenance page (503) on every host of the project, so a
    gated route whose gate failed its probe never answers ungated. Not the
    previous site: it would route the new release's containers without the
    gate. The next deploy that passes the probe writes the site again."""
    from boxmunge.caddy_journal import write_site
    from boxmunge.docker import caddy_config_lock, caddy_reload_locked
    from boxmunge.pause import render_maintenance_caddy_config
    hosts = list(manifest.get("hosts") or [])
    try:
        with caddy_config_lock(paths.state):
            write_site(paths.caddy, paths.project_caddy_site(project),
                       render_maintenance_caddy_config(hosts))
            caddy_reload_locked(paths.caddy)
    except Exception as e:  # noqa: BLE001 - every failure is reported loudly with the manual fix
        text = (f"{project}'s gated routes may be served WITHOUT the gate: the maintenance page could not "
                f"replace its site after the failed gate probe ({type(e).__name__}: {e}). Fix: run "
                f"pause {project} now, then fix the probe's failure and deploy again.")
        print(f"  ERROR: {text}", file=sys.stderr)
        log_error("deploy", text, paths, project=project)
        return
    print(f"  {project} now serves the maintenance page (503) on {', '.join(hosts)}, so nothing gated "
          f"is served without its gate. Fix the probe's failure and deploy again.", file=sys.stderr)


def rollback_refusal(paths, project: str, target_manifest: dict[str, Any], *,
                     leave_realm: bool) -> str | None:
    """Why a rollback to a release with `target_manifest` would change the
    project's realm membership, or None. --leave-realm lets a rollback to a
    release without identity leave (the helper's normal leave, last member
    refused); joining or moving is never done by rollback."""
    try:
        target = _spec(target_manifest).realm if "identity" in target_manifest else None
    except DeployRefused as e:
        return f"its manifest's identity block cannot be read ({'; '.join(e.problems)})"
    if target is None and not box_has_identity(paths):
        return None
    try:
        current = identity_client.membership(paths, project) if box_has_identity(paths) else None
    except identity_client.IdentityHelperError as e:
        return f"{project}'s realm membership could not be read: {e.message} Fix: {e.fix}"
    if target == current:
        return None
    if leave_realm and target is None:
        print(f"  --leave-realm: {project} leaves realm {current} once the rollback is live.")
        return None
    if leave_realm:
        return (f"This rollback would change {project}'s realm membership. Deploy the change "
                f"instead. (--leave-realm only leaves a realm; a rollback never joins one.)")
    return (f"This rollback would change {project}'s realm membership. Deploy the change "
            f"instead." + (f" To leave realm {current} with this rollback, add --leave-realm."
                           if target is None else ""))


def rollback_refused(paths, project: str, target, *, leave_realm: bool) -> bool:
    """rollback_refusal for a RollbackTarget, its manifest read as
    rollback_git.reserved_refusal reads it. Prints the refusal; True when refused."""
    from boxmunge.git_slot import GitRefError
    from boxmunge.git_target import manifest_at, recorded_target
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.state import StateError
    try:
        manifest = (load_manifest(target.tree / "manifest.yml") if target.tree is not None else
                    manifest_at(paths.project_dir(project) / "repo", target.ref,
                                recorded_target(paths, project)))
    except (GitRefError, ManifestError, StateError) as e:
        reason = f"its manifest cannot be read to check its realm membership: {e}"
    else:
        reason = rollback_refusal(paths, project, manifest, leave_realm=leave_realm)
    if reason is not None:
        print(f"ERROR: rollback {project} refused: {reason}\n  Nothing was changed.",
              file=sys.stderr)
    return reason is not None


def leave_before_delete(paths, project: str) -> None:
    """Project delete: leave the realm before anything is removed (the helper
    removes the env files from the project directory, and refuses the last
    member project). Raises DeployRefused; --yes never retires a realm."""
    if box_has_identity(paths):
        identity_client.leave(paths, project)   # prints what it did


def remove_staging_client(paths, project: str, component: str) -> None:
    """Staging is torn down: remove its sign-in client and identity-staging.env
    (`identity revert --staging`; no helper call on a box without identity).
    A failure is reported, never raised; the next stage or unstage retries."""
    if not box_has_identity(paths):
        return
    try:
        identity_client.revert(paths, project, staging=True)
    except identity_client.IdentityHelperError as e:
        text = (f"staging's sign-in client of {project} could not be removed: {e.message} "
                f"Fix: {e.fix} Then run unstage {project} again.")
        print(f"  WARNING: {text}", file=sys.stderr)
        log_error(component, text, paths, project=project)
