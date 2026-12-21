# SPDX-License-Identifier: Apache-2.0
"""Where the root helper takes a project's identity block from: the release on disk.

Production: the release being deployed is installed in the project directory
before its config is generated (the point the app-keys helper reads the same
manifest). Staging: the staged release in the slot (`.releases/staged/release`).
Brand images are read from that same tree without following links. Nothing
comes from the helper's arguments or stdin.

Also here: the auth-host checks assigned to root (brief D-D), the release id an
intent records, and whether that release is now the recorded, healthy one.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.identity import realms
from boxmunge.identity.manifest import parse
from boxmunge.identity.membership import block_for
from boxmunge.identity.model import BRAND_IMAGE_MAX_BYTES


class ReleaseRefused(Exception):
    """The release's identity can't be used as it is: (message, fix)."""

    def __init__(self, message: str, fix: str, *, missing: bool = False):
        self.message, self.fix, self.missing = message, fix, missing
        super().__init__(f"{message} Fix: {fix}")


@dataclass(frozen=True)
class Release:
    project: str
    staging: bool
    tree: Path          # the release's own files (manifest, brand images)
    manifest: dict
    ref: str            # what the intent records; see release_id

    def read_image(self, project: str, rel: str) -> bytes:
        if project != self.project:
            raise ValueError(f"brand image requested for {project}, but this release is {self.project}'s")
        data = read_bytes_nofollow(self.tree / rel, limit=BRAND_IMAGE_MAX_BYTES)
        if not data:
            raise ReleaseRefused(f"identity.brand image {rel} is empty in the release.",
                                 "Use a PNG, JPEG, WebP or SVG file, then deploy again.")
        return data


def _registered(paths, project: str) -> None:
    from boxmunge.project_registry import is_registered
    if not is_registered(project, paths):
        raise ReleaseRefused(f"Project {project} is not registered on this server.",
                             "Check the name with boxmunge list.", missing=True)


def release_id(paths, project: str, staging: bool) -> str:
    """Production: the open install transaction's ref (every install runs in one),
    else the installed release (a redeploy). Staging: the stage's id."""
    if staging:
        from boxmunge.staged_release import load_slot
        meta = load_slot(paths, project)
        if meta is None:
            raise ReleaseRefused(f"{project} has no staged release.", f"Stage it first: boxmunge stage {project}.",
                                 missing=True)
        return f"staged:{meta.id}"
    from boxmunge.release import live_ref
    from boxmunge.release_txn import load_txn
    txn = load_txn(paths, project)
    return txn.ref if txn is not None else live_ref(paths, project)


def load_release(paths, project: str, staging: bool) -> Release:
    """The manifest of the release being deployed (or staged), read by root."""
    from boxmunge.manifest import ManifestError, load_manifest
    _registered(paths, project)
    if staging:
        from boxmunge.staged_release import release_dir, slot_dir
        tree = release_dir(slot_dir(paths, project))
    else:
        tree = paths.project_dir(project)
    try:
        manifest = load_manifest(tree / "manifest.yml")
    except ManifestError as exc:
        raise ReleaseRefused(f"{exc}.", f"Deploy {project} again.", missing=True) from exc
    if manifest.get("project") != project:
        raise ReleaseRefused(f"The release's manifest names project {manifest.get('project')!r}, not {project}.",
                             f"Fix project: in the manifest and run prod-deploy {project} again.")
    return Release(project, staging, tree, manifest, release_id(paths, project, staging))


def identity_block(paths, release: Release) -> dict | None:
    """The project's identity block (membership.block_for), or None without `identity:`."""
    spec, errors = parse(release.manifest, project_dir=release.tree)
    if errors:
        raise ReleaseRefused(f"{release.project}'s manifest: {errors[0]}",
                             "Correct the manifest and deploy again.")
    if spec is None:
        return None
    from boxmunge.domain_index import collect
    index = collect(paths)
    check_auth_host(paths, release.project, spec.auth_host, index)
    from boxmunge.identity.membership import BrandImageError
    try:
        block = block_for(release.manifest, spec, release.tree)
    except BrandImageError as exc:
        raise ReleaseRefused(str(exc), "Fix the image in the bundle and deploy again.") from exc
    check_client_hosts(release.project, block, index, staging=release.staging)
    return block


def check_client_hosts(project: str, block: dict, index, *, staging: bool) -> None:
    """Root's host check, before the realm lock: every host the project's client
    names (redirects, post-logout, gate routes) is one of its manifest hosts (or
    their staging. forms), and no other project serves it (domain_index, which
    reads every other project's hosts). A manifest naming another project's host
    would otherwise get an OIDC client redirecting there."""
    from boxmunge.domain_index import EXACT, lookup, normalise
    from boxmunge.identity.membership import client_entry, site_hosts
    entry = client_entry(project, block, staging)
    named = {urlsplit(u).hostname for u in entry["redirect_uris"] + entry["post_logout_redirect_uris"]}
    named |= {r["host"] for r in entry["gate_routes"]}
    own = {normalise(h) for h in site_hosts(block, staging)}
    for host in sorted(h for h in named if h):
        if normalise(host) not in own:
            raise ReleaseRefused(f"{project}'s identity client names host {host}, which is not one of its "
                                 f"{'staging ' if staging else ''}hosts.", "Add the host to hosts, or remove it.")
        for match in lookup(index, host):
            if match.domain.project != project and match.via == EXACT:
                raise ReleaseRefused(f"{project}'s identity client names host {host}, which project "
                                     f"{match.domain.project} serves.",
                                     f"Remove {host} from {project}'s hosts; a sign-in client may only name "
                                     f"its own project's hosts.")


def check_auth_host(paths, project: str, auth_host: str, index=None) -> None:
    """D-D: not a wildcard, not reserved by the platform, not any project's host
    or its staging. form. Several realms may share one auth host, so a host that
    already is a realm's auth host is not reserved against another realm."""
    from boxmunge import reserved_hosts
    from boxmunge.domain_index import PRODUCTION, collect, normalise
    fix_host = "Use a dedicated sign-in host, such as auth.<your domain>, as identity.auth_host"
    if "*" in auth_host:
        raise ReleaseRefused(f"identity.auth_host {auth_host} is a wildcard.", fix_host + ".")
    wanted = normalise(auth_host)
    data = realms.load(paths)
    known = {normalise(e["auth_host"]) for e in (data or realms.empty())["realms"].values()}
    if wanted not in known:
        try:
            claims = reserved_hosts.claims(paths, [auth_host])
        except reserved_hosts.ReservedHostsUnreadable as exc:
            raise ReleaseRefused(f"{exc}.", "Inspect it over SSH, then deploy again.") from exc
        for host, holder in claims:
            raise ReleaseRefused(f"identity.auth_host {host} is {holder.what}.",
                                 f"{fix_host}, or {holder.remedy}.")
    for entry in (collect(paths) if index is None else index):
        if entry.problem is not None and not entry.domains:
            raise ReleaseRefused(
                f"Project {entry.project}'s hosts can't be read ({entry.problem}), so identity.auth_host "
                f"{auth_host} can't be checked against them.",
                f"Repair {entry.project} (boxmunge health names how), then run prod-deploy {project} again.")
        for domain in entry.domains:
            if domain.environment != PRODUCTION or domain.wildcard:
                continue
            name = normalise(domain.name)
            if wanted in (name, f"staging.{name}"):
                raise ReleaseRefused(
                    f"identity.auth_host {auth_host} is served by project {entry.project} "
                    f"({'its host' if wanted == name else 'the staging form of its host'} {domain.name}).",
                    fix_host + " that no project serves.")


def active_and_healthy(paths, project: str, release: str) -> bool:
    """Whether `release` is the project's recorded current release AND that switch
    is recorded as deployed. A failed redeploy also records current_ref (with
    meta.outcome "failed"), so the ref alone would commit a failed join."""
    from boxmunge.state import read_state
    state = read_state(paths.project_deploy_state(project))
    meta = state.get("meta")
    return (state.get("current_ref") == release and isinstance(meta, dict)
            and meta.get("outcome") == "deployed")
