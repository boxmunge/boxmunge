"""Generate Docker Compose override files for boxmunge proxy networking."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

import yaml

from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge import built_images, compose_resolve
from boxmunge.bind_sources import OVERLAY, refresh_control_hash
from boxmunge.compose_approved import apply_approved
from boxmunge.compose_errors import ComposeError, LedgerMismatch
from boxmunge.compose_images import built_image_name, describe_image
from boxmunge.compose_mounts import SMOKE_SOURCE
from boxmunge.fileutil import atomic_write_text
from boxmunge.image_pins import ImagePin, read_pins
from boxmunge.log import log_operation
from boxmunge.overlay_stamp import stamp_line
from boxmunge.paths import BoxPaths
from boxmunge.proxy_names import (
    PROXY_GW_PRIORITY, PROXY_NETWORK, proxy_namespace_services, routed_services,
)
from boxmunge.published_ports import overlay_ports
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.compose_hardening import apply_run_user, hardening_fragment
from boxmunge.run_as import RunAsError, read_users
from boxmunge.security_warn import (
    warn_off_services, warn_published_ports, warn_routed_net_raw, warn_writable_state,
)
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import overlay_bases, overlay_images, read_ledger
from boxmunge.writable import WritableState, classify_state

if TYPE_CHECKING:
    from boxmunge.run_as import ServiceUser


_NONE: Mapping[str, Any] = MappingProxyType({})


def _build_env_file_list(env_files: dict[str, str] | None) -> list[str]:
    """Build ordered env_file list from an env_files dict."""
    if not env_files:
        return []
    result = []
    for key in ("host_secrets", "project_env", "project_secrets"):
        if key in env_files:
            result.append(env_files[key])
    return result


def _user_services(user_compose: dict[str, Any]) -> dict[str, Any]:
    """Return the `services` mapping of a parsed user compose document."""
    if not isinstance(user_compose, dict):
        raise ComposeError(
            f"user compose must be a mapping (got {type(user_compose).__name__})"
        )
    services = user_compose.get("services") or {}
    if not isinstance(services, dict):
        raise ComposeError(
            f"compose.yml 'services' must be a mapping "
            f"(got {type(services).__name__})"
        )
    return services


def _build_service_override(
    manifest: dict[str, Any],
    env_file_list: list[str],
    *,
    user_compose: dict[str, Any],
    alias_prefix: str | None = None,
    users: dict[str, ServiceUser] | None = None,
) -> dict[str, Any]:
    """Build per-service overrides for every service.

    Every service, whether the manifest declares it or it exists only in
    compose.yml (a database, cache, or sidecar), gets the container
    hardening fragment for its effective profile. Compose-only services
    resolve against the project-level `security:` block and, for now, do
    not get the read-only rootfs or its /tmp tmpfs. Manifest services add
    routing on top: network aliases for routable services, env_files,
    resource limits, the smoke-script mount, and the writable: translation.

    `user_compose` (the resolved compose model) supplies the compose-only
    services and the user's own read_only / tmpfs declarations. `users`
    (the users record) gives each service its decided user, and a numeric
    non-root one its tmpfs mounts.
    """
    users = users or {}
    project = manifest["project"]
    prefix = alias_prefix or project
    project_security = manifest.get("security")
    services: dict[str, Any] = {}

    manifest_services = manifest.get("services", {})
    if not isinstance(manifest_services, dict):
        raise ComposeError(
            f"manifest 'services' must be a mapping "
            f"(got {type(manifest_services).__name__})"
        )

    user_services = _user_services(user_compose)

    for svc_name, svc in manifest_services.items():
        svc_override: dict[str, Any] = {}
        routes = svc.get("routes", [])

        if routes:
            # The shared network is the container's last resort for names
            # and its default route: its own project's networks come first.
            alias = f"{prefix}-{svc_name}"
            svc_override["networks"] = {
                "default": {},
                PROXY_NETWORK: {"aliases": [alias], "gw_priority": PROXY_GW_PRIORITY},
            }

        if env_file_list:
            svc_override["env_file"] = list(env_file_list)

        limits = svc.get("limits")
        if limits:
            svc_override["deploy"] = {"resources": {"limits": dict(limits)}}

        # Collect service-level volumes here so smoke + persistent
        # writable entries can coexist on one list (Compose merge with
        # the user's compose.yml extends lists, never replaces).
        # Long syntax throughout: a path is never re-read as `src:dst:opts`.
        # create_host_path keeps the short syntax's behaviour for the smoke
        # mount (an absent scripts dir surfaces as a smoke failure).
        svc_volumes: list[dict[str, Any]] = []
        if svc.get("smoke"):
            # Relative: each environment mounts its own release's scripts.
            svc_volumes.append({"type": "bind", "source": SMOKE_SOURCE,
                                "target": "/boxmunge-scripts", "read_only": True,
                                "bind": {"create_host_path": True}})

        # Security hardening — silent defaults injected here.
        sec_fragment = hardening_fragment(
            project_security, svc.get("security"), user_services.get(svc_name),
        )

        # v0.9: writable: block translation. Three states.
        # See docs/superpowers/specs/2026-05-08-v0.9-writable-abstraction-design.md
        state = classify_state(svc)
        if state is WritableState.EXTERNAL:
            # Operator owns writability entirely. Overlay emits no tmpfs
            # (not even /tmp) and no volumes. read_only baseline is left
            # alone — operator can still opt out separately via compose.
            sec_fragment.pop("tmpfs", None)
        elif state is WritableState.MANAGED:
            writable_block = svc.get("writable") or {}
            ephemeral = writable_block.get("ephemeral") or []
            persistent = writable_block.get("persistent") or []
            # Append ephemeral entries to the baseline tmpfs list, deduping
            # the /tmp baseline if the operator declared /tmp explicitly.
            baseline_tmpfs = list(sec_fragment.get("tmpfs", []))
            for path in ephemeral:
                if path not in baseline_tmpfs:
                    baseline_tmpfs.append(path)
            if baseline_tmpfs:
                sec_fragment["tmpfs"] = baseline_tmpfs
            # Translate persistent entries into named-volume references
            # keyed <project>_<name>. Compose prefixes the key with the
            # compose project name, so the Docker volume is
            # <compose-project>_<project>_<name> (staging gets its own).
            # Cross-service uniqueness of `name` is enforced at manifest
            # validation time.
            for entry in persistent:
                if not isinstance(entry, dict):
                    continue
                vol_name = f"{project}_{entry['name']}"
                svc_volumes.append({"type": "volume", "source": vol_name,
                                    "target": entry["mount"]})

        if svc_volumes:
            svc_override["volumes"] = svc_volumes

        # Avoid Docker Compose's "can't set distinct values on 'pids_limit'
        # and 'deploy.resources.limits.pids'" error: when manifest limits
        # already created a deploy.resources.limits block, nest pids_limit
        # under it as `pids` rather than emitting at the top level.
        if "deploy" in svc_override and "pids_limit" in sec_fragment:
            pids_value = sec_fragment.pop("pids_limit")
            svc_override["deploy"]["resources"]["limits"]["pids"] = pids_value

        svc_override.update(apply_run_user(sec_fragment, users.get(svc_name)))

        if svc_override:
            services[svc_name] = svc_override

    # Opt-in published ports, production only: staging would collide with
    # production's host ports.
    if alias_prefix is None:
        for svc_name, ports in overlay_ports(project_security).items():
            services.setdefault(svc_name, {})["ports"] = ports

    # Compose-only services get every flag but read_only/tmpfs, which would break
    # existing databases on the next regen (see security_warn.undeclared_services).
    for svc_name, user_svc in user_services.items():
        if svc_name in manifest_services:
            continue
        fragment = hardening_fragment(project_security, None, user_svc)
        fragment.pop("read_only", None)
        fragment.pop("tmpfs", None)
        fragment = apply_run_user(fragment, users.get(svc_name))
        if fragment:
            services[svc_name] = {**services.get(svc_name, {}), **fragment}

    # The platform names every built image (see compose_images); `prefix` is
    # the compose project, so staging builds never replace production's.
    for svc_name, user_svc in user_services.items():
        if isinstance(user_svc, dict) and user_svc.get("build") is not None:
            services.setdefault(svc_name, {})["image"] = built_image_name(prefix, svc_name)

    # This shared-network floor applies even when the hardening profile is off.
    for svc_name in sorted(proxy_namespace_services(user_services, routed_services(manifest))):
        fragment = services.setdefault(svc_name, {})
        dropped = fragment.setdefault("cap_drop", [])
        if "NET_RAW" not in dropped:
            dropped.append("NET_RAW")

    return services


def managed_volume_keys(manifest: dict[str, Any]) -> list[str]:
    """Compose keys (`<project>_<name>`) of the named volumes the overlay
    emits for State MANAGED services' `writable.persistent` entries.

    See the note in `_build_service_override` for the resulting Docker
    volume name.
    """
    project = manifest.get("project", "")
    keys: list[str] = []
    services_block = manifest.get("services", {})
    if not isinstance(services_block, dict):
        return keys
    for svc in services_block.values():
        if not isinstance(svc, dict):
            continue
        if classify_state(svc) is not WritableState.MANAGED:
            continue
        writable_block = svc.get("writable") or {}
        persistent = writable_block.get("persistent") or []
        for entry in persistent:
            if not isinstance(entry, dict):
                continue
            keys.append(f"{project}_{entry['name']}")
    return keys


def _build_top_level_volumes(manifest: dict[str, Any]) -> dict[str, dict]:
    """Build the top-level `volumes:` block declaring the managed named
    volumes. Each gets an empty mapping — Docker auto-creates on first deploy.
    """
    return {key: {} for key in managed_volume_keys(manifest)}


def generate_compose_override(
    manifest: dict[str, Any],
    env_files: dict[str, str] | None = None,
    *,
    user_compose: dict[str, Any],
    users: dict[str, ServiceUser] | None = None,
    pins: tuple[ImagePin, ...] = (),
    digests: Mapping[str, str] = _NONE,
    bases: Mapping[str, Mapping[str, str]] = _NONE,
    identity_env: tuple[str, str] | None = None,
) -> str:
    """Generate compose.boxmunge.yml content.

    Hardens every service in `user_compose` and the manifest, adds
    boxmunge-proxy network aliases to routable services, env_file
    directives to manifest services, and resource limits where declared.
    `digests` (service -> `repository@digest`) runs each registry service
    at its approved digest; `bases` (build service -> {FROM ref ->
    `repository@digest`}) builds each on its approved bases. Each of
    `pins` sets its service's image to the pin's tag (image_pins), over
    its digest: the pinned image was built from that digest.

    `user_compose`: the parsed user compose.yml dict, the same document
    `validate_user_compose` checked. Required: without it the overlay
    could not see compose-only services, and they would run unhardened.

    `identity_env` (identity_env_file): (service, path) of the OIDC client
    settings, added to that service's env_file after the others.
    """
    return _render_override(manifest, env_files, user_compose, alias_prefix=None,
                            users=users, pins=pins, digests=digests, bases=bases,
                            identity_env=identity_env)


def _render_override(
    manifest: dict[str, Any],
    env_files: dict[str, str] | None,
    user_compose: dict[str, Any],
    alias_prefix: str | None,
    users: dict[str, ServiceUser] | None,
    pins: tuple[ImagePin, ...] = (),
    digests: Mapping[str, str] = _NONE,
    bases: Mapping[str, Mapping[str, str]] = _NONE,
    identity_env: tuple[str, str] | None = None,
) -> str:
    env_file_list = _build_env_file_list(env_files)
    services = _build_service_override(
        manifest, env_file_list, user_compose=user_compose, alias_prefix=alias_prefix,
        users=users,
    )
    if identity_env is not None:
        service, path = identity_env
        services.setdefault(service, {}).setdefault("env_file", []).append(path)
    declared = _user_services(user_compose)
    apply_approved(services, declared, digests, bases)
    for pin in pins:
        if pin.service not in declared:
            raise ComposeError(
                f"the image pin of service {pin.service!r} ({pin.ref}): compose.yml has "
                f"no such service. A pin belongs to the release it was written for, and "
                f"the switch to another release clears it")
        services.setdefault(pin.service, {})["image"] = pin.ref
    override: dict[str, Any] = {"networks": {"boxmunge-proxy": {"external": True}}}
    if services:
        override["services"] = services
    top_level_volumes = _build_top_level_volumes(manifest)
    if top_level_volumes:
        override["volumes"] = top_level_volumes
    return yaml.dump(override, default_flow_style=False, sort_keys=False)


def load_user_compose(compose_path: Path, project_name: str) -> dict[str, Any]:
    """Return the resolved user compose model for overlay generation.

    Validation has already been done upstream by `validate_user_compose`;
    the overlay needs every service Compose will run, including ones that
    arrive through `include:` or `extends:`, and the user's own
    read_only / tmpfs declarations, so it reads the same resolved model
    (`docker compose config`, plus the user's `read_only: false`, which
    that output drops). Raises ComposeError if the file cannot be
    resolved: generating an overlay without it would leave services
    unhardened.
    """
    try:
        return compose_resolve.resolve_compose_config(compose_path, project_name)
    except compose_resolve.ComposeResolveError as e:
        raise ComposeError(f"cannot resolve {compose_path}: {e}") from e


def production_env_files(paths: BoxPaths, project_name: str) -> dict[str, str]:
    """The env files production's overlay names: those that exist, the
    project's relative to the project dir it runs from."""
    env_files: dict[str, str] = {}
    if paths.host_secrets.exists():
        env_files["host_secrets"] = str(paths.host_secrets)
    if (paths.project_dir(project_name) / "project.env").exists():
        env_files["project_env"] = "./project.env"
    if paths.project_secrets(project_name).exists():
        env_files["project_secrets"] = "./secrets.env"
    return env_files


def identity_env_file(paths: BoxPaths, manifest: dict[str, Any], *,
                      staging: bool) -> tuple[str, str] | None:
    """(service, env file) of the project's OIDC client settings: only the
    service `identity.oidc.service` names gets them (least privilege; the
    other services get secrets.env but not this), and only when root has
    written the file. Production reads identity.env, relative to the project
    dir; staging reads identity-staging.env by absolute path; neither ever
    the other's. None for a manifest without an OIDC client. A missing file is
    left out here (a scratch render runs before the ensure that writes it);
    the deploy and the stage refuse to go on without it after their ensure
    (identity_deploy.require_env_file)."""
    if "identity" not in manifest:
        return None
    from boxmunge.identity import env_files
    from boxmunge.identity.manifest import parse
    spec, errors = parse(manifest)
    if errors:
        raise ComposeError("the manifest's identity block is invalid: " + "; ".join(errors))
    if spec is None or spec.oidc is None:
        return None
    path = env_files.env_path(paths, manifest["project"], staging)
    if not path.exists():
        return None
    return spec.oidc.service, str(path) if staging else f"./{env_files.PRODUCTION_FILE}"


def recorded_users(paths: BoxPaths, project_name: str, *,
                   staging: bool = False) -> dict[str, ServiceUser]:
    """The users record the overlay replays. Raises ComposeError for one
    that cannot be read: guessing would change who a service runs as."""
    try:
        return read_users(paths, project_name, staging=staging)
    except RunAsError as e:
        raise ComposeError(str(e)) from e


def recorded_pins(paths: BoxPaths, project_name: str) -> tuple[ImagePin, ...]:
    """The image pins the overlay runs. Raises ComposeError for a record
    that cannot be read: dropping a pin would run the image it replaced."""
    try:
        return read_pins(paths, project_name)
    except StateError as e:
        raise ComposeError(str(e)) from e


def recorded_digests(paths: BoxPaths, project_name: str
                     ) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """The approved digests and bases the overlay runs (ledger.overlay_images,
    ledger.overlay_bases). Raises ComposeError for a ledger that cannot be
    read: rendering tags instead would run whatever they name now."""
    try:
        ledger = read_ledger(paths, project_name)
    except StateError as e:
        raise ComposeError(str(e)) from e
    return overlay_images(ledger), overlay_bases(ledger)


def render_compose_override(paths: BoxPaths, manifest: dict[str, Any],
                            user_compose: dict[str, Any],
                            users: dict[str, ServiceUser] | None = None, *,
                            installing: bool = False,
                            users_unresolved: bool = False,
                            digests: Mapping[str, str] | None = None,
                            bases: Mapping[str, Mapping[str, str]] | None = None) -> str:
    """compose.boxmunge.yml's content for the release in the project dir
    (`user_compose`: its resolved compose.yml), with the users the record
    holds, the project's image pins and the digests its ledger approved;
    nothing is written. `installing`: the release is one a deploy, promote
    or rollback is switching to, which runs its own images, so no pin of
    the release it replaces is rendered (the switch clears them:
    image_pins), and it runs the `digests` and `bases` its caller resolved
    rather than the ledger's. An installing render must pass both (empty
    only for what runs no registry image and builds on no tracked base):
    without them it would run whatever the tags name now, and the next
    restart would refuse it (supply_chain.start_check). `users_unresolved`
    is only for an installing scratch overlay before users are decided:
    it reads no users record and visibly defers the admin socket owner
    check. Render again with the decided users before using the release."""
    project_name = manifest["project"]
    if users_unresolved and (not installing or users is not None):
        raise ValueError("unresolved users are only allowed in an installing scratch render "
                         "without decided users")
    if installing:
        if digests is None or bases is None:
            raise ValueError("a render of a release being installed must pass the digests "
                             "and bases it approves; without them it would run tags")
    elif digests is not None or bases is not None:
        raise ValueError("digests and bases are passed only for a release being installed; "
                         "any other render runs the ledger's")
    else:
        digests, bases = recorded_digests(paths, project_name)
    try:
        actual_users = ({} if users_unresolved else
                        users if users is not None else recorded_users(paths, project_name))
        rendered = generate_compose_override(
            manifest, env_files=production_env_files(paths, project_name) or None,
            user_compose=user_compose,
            users=actual_users,
            pins=() if installing else recorded_pins(paths, project_name),
            digests=digests, bases=bases,
            identity_env=identity_env_file(paths, manifest, staging=False),
        )
        if "admin" in manifest:
            from boxmunge.admin_overlay import add
            return add(paths, manifest, rendered, actual_users,
                       users_unresolved=users_unresolved)
        return rendered
    except LedgerMismatch as e:
        if installing:
            raise
        raise LedgerMismatch(f"{e} Run `{redeploy_or_bare(paths, project_name)}`, which "
                             f"approves what the release runs") from e


def prepare_compose_override(
    paths: BoxPaths,
    manifest: dict[str, Any],
    component: str = "deploy",
    *,
    users: dict[str, ServiceUser] | None = None,
    installing: bool = False,
    digests: Mapping[str, str] | None = None,
    bases: Mapping[str, Mapping[str, str]] | None = None,
) -> None:
    """Generate compose.boxmunge.yml for the release in the project dir,
    with `users`, or (None) the users the record holds, and the image pins
    and the ledger's digests unless `installing`, which takes `digests` and
    `bases` instead (render_compose_override).

    `component` labels the SECURITY OFF log entry so callers from upgrade /
    resume don't misattribute the warning as "deploy". Lives here, not in
    commands/, to avoid `commands/`-to-`commands/` imports (audit A-2).
    """
    project_name = manifest["project"]
    project_dir = paths.project_dir(project_name)
    override_path = paths.project_compose_override(project_name)
    mkdir_p_deploy(override_path.parent)

    user_compose = load_user_compose(project_dir / "compose.yml", project_name)
    content = render_compose_override(paths, manifest, user_compose, users,
                                      installing=installing, digests=digests, bases=bases)
    # The stamp ends an upgrade's pending entry for it (regen_pending).
    atomic_write_text(override_path, stamp_line() + content)
    refresh_control_hash(project_dir, paths.project_bind_record(project_name), OVERLAY)
    # Before the overlay named built images under boxmunge.invalid/, Compose
    # tagged them `<project>-<service>` or the service's own `image:`, names
    # any other project could run. Drop those names from images whose
    # Compose labels prove this project built them. The image a production
    # container runs gets its platform name first, so it keeps one and the
    # next start runs it; a build service with no container to take it from
    # is refused for want of an image until a deploy builds one. Staging's
    # builds are the staged release's, which production reads nothing of:
    # staging's own start names them, from its overlay (compose_guard).
    services = _user_services(user_compose)
    build_services = {name: svc.get("image") for name, svc in services.items()
                      if isinstance(svc, dict) and svc.get("build") is not None}
    # No build service has no container whose image wants a name.
    named = built_images.name_running_builds(project_name, build_services) \
        if build_services else []
    if named:
        log_operation(component, f"named the images {project_name}'s containers run: "
                      f"{', '.join(describe_image(n) for n in named)}", paths,
                      project=project_name, detail={"images": named})
    for compose_project in (project_name, f"{project_name}-staging"):
        built_images.untag_old_built_names(
            compose_project, build_services, set(services) - set(build_services))

    # Deploy-time warning for any service resolving to profile: off.
    # Repeated by design — see spec §"Deploy-time warning".
    warn_off_services(paths, manifest, component=component)
    warn_routed_net_raw(paths, manifest, user_compose, component=component)
    # v0.9: deploy-time visibility for writable surface choices —
    # [WARNING] for read_only:false in user compose, [INFO] for
    # writable.external in manifest. Both repeated every deploy.
    warn_writable_state(paths, manifest, user_compose, component=component)
    warn_published_ports(paths, manifest, component=component)


def generate_staging_compose_override(
    manifest: dict[str, Any],
    env_files: dict[str, str] | None = None,
    *,
    user_compose: dict[str, Any],
    users: dict[str, ServiceUser] | None = None,
    digests: Mapping[str, str] = _NONE,
    bases: Mapping[str, Mapping[str, str]] = _NONE,
    identity_env: tuple[str, str] | None = None,
) -> str:
    """Generate compose.boxmunge-staging.yml content.

    Like the standard override, but with '-staging' suffixed network aliases.
    Includes env_files and resource limits so staging matches production,
    and runs the `digests` and builds on the `bases` the stage resolved.

    `user_compose`: parsed user compose.yml. Same threading as the
    production override — see `generate_compose_override`.
    """
    return _render_override(
        manifest, env_files, user_compose,
        alias_prefix=f"{manifest['project']}-staging", users=users,
        digests=digests, bases=bases, identity_env=identity_env,
    )
