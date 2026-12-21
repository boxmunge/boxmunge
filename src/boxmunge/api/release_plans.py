# SPDX-License-Identifier: Apache-2.0
"""Plans over the existing release resolver and recorded-image execution cores.

No second image resolver. A missing digest, unpinned build input or host hook
keeps that release on SSH until its existing core can consume a full plan.
"""
import hashlib
import os
from dataclasses import asdict
from pathlib import Path

from boxmunge.api.admission import canonical
from boxmunge.api.policy import differences, fingerprint, projection
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.compose_references import compose_sources
from boxmunge.compose_resolve import resolve_compose_config
from boxmunge.intake import validate_release_tree
from boxmunge.manifest import load_manifest
from boxmunge.project_yaml import read_project_bytes
from boxmunge.release_txn import load_txn
from boxmunge.staged_release import load_slot, load_slot_digests, release_dir, slot_dir
from boxmunge.supply_chain.release_record import digests_doc


def _ssh(message):
    raise ActionError(ErrorCode.UNAVAILABLE, message + " Run this release command over SSH.")


def _no_hook(manifest):
    if manifest.get("deploy", {}).get("pre_deploy"):
        _ssh("This release has a host pre_deploy hook and needs an SSH review.")


def _relative(value, root):
    if isinstance(value, dict):
        return {k: _relative(v, root) for k, v in value.items()}
    if isinstance(value, list):
        return [_relative(v, root) for v in value]
    if isinstance(value, str) and value.startswith(str(root) + "/"):
        return "project/" + value[len(str(root)) + 1:]
    return value


def policy(tree, project, manifest):
    """Full resolved user model plus every unnormalised Compose source.

    The generated hardening follows the manifest, which is governed in full.
    Compare roots as project-relative paths so staging's temporary directory
    cannot hide or invent a policy change. Unknown keys remain governed.
    """
    _no_hook(manifest)
    source = tree / "compose.yml"
    sources = compose_sources(source, (tree,))
    effective = resolve_compose_config(source, project, sources=sources)
    documents = [_relative(value, tree) for _, value in sorted(sources.documents.items())]
    try:
        caddy = hashlib.sha256(read_project_bytes(tree / "caddy.override.conf", tree)).hexdigest()
    except FileNotFoundError:
        caddy = "absent"
    return projection(manifest, _relative(effective, tree), documents, hooks={}, caddy=caddy)


def _policy(paths, project, candidate, manifest):
    current = paths.project_dir(project)
    before = policy(current, project, load_manifest(paths.project_manifest(project)))
    after = policy(candidate, project, manifest)
    changed = differences(before, after)
    if changed:
        raise ActionError(ErrorCode.GOVERNED_CHANGE, "Release changes project policy: " + ", ".join(changed[:20]) + ". Nothing was queued. Review and deploy it over SSH.")
    return fingerprint(after)


def _code(tree):
    # Release trees hold code, not live data. All files must stay bounded and
    # regular; a FIFO or link is refused by the existing no-follow helper.
    from boxmunge.api.plans import file_hash
    values = {}
    for directory, dirs, files in os.walk(tree, followlinks=False):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                _ssh("The candidate release has a linked directory.")
        for name in files:
            path = Path(directory) / name
            values[str(path.relative_to(tree))] = file_hash(path, within=tree)
            if len(values) > 4096:
                _ssh("The candidate release has more than 4096 files.")
    return hashlib.sha256(canonical(values).encode()).hexdigest()


def _recorded(digests):
    if digests is None or any(digests.untracked.values()) or digests.unpinned or digests.local:
        _ssh("This release has missing or unpinned image/build records.")
    return digests_doc(digests)


def promote(params, paths):
    project = params["project"]
    if load_txn(paths, project) is not None:
        _ssh("An install is open. Finish or recover it before requesting a promotion.")
    meta = load_slot(paths, project)
    if meta is None or meta.state != "ready":
        _ssh("There is no ready staged release to approve.")
    tree = release_dir(slot_dir(paths, project))
    manifest = load_manifest(tree / "manifest.yml")
    governed = _policy(paths, project, tree, manifest)
    validate_release_tree(tree, project, paths, "ui-plan")
    staged = load_slot_digests(slot_dir(paths, project))
    recorded = _recorded(staged.digests)
    return {"environment": "production", "slot": meta.id, "kind": meta.kind, "ref": meta.ref,
            "bundle_sha256": meta.bundle_sha256, "code": _code(tree), "digests": recorded,
            "policy": governed}


def rollback(params, paths):
    from boxmunge.commands.rollback import checked_target, find_rollback_target
    from boxmunge.snapshot_trust import TrustOptions, preview
    project = params["project"]
    if load_txn(paths, project) is not None:
        _ssh("An install is open. Review rollback recovery over SSH.")
    target = checked_target(paths, project, find_rollback_target(paths, project), None, whole=False)
    if target.tree is None:
        _ssh("Git rollback has no isolated candidate tree yet.")
    manifest = load_manifest(target.tree / "manifest.yml")
    governed = _policy(paths, project, target.tree, manifest)
    validate_release_tree(target.tree, project, paths, "ui-plan")
    statement = None
    if target.snapshot:
        claim = preview(paths, project, target.snapshot, TrustOptions())
        if claim.statement is None:
            _ssh("Plugin rollback needs a signed data snapshot.")
        statement = asdict(claim.statement)
    return {"environment": "production", "ref": target.ref, "snapshot": target.snapshot,
            "tree": str(target.tree), "statement": statement, "digests": _recorded(target.digests),
            "code": _code(target.tree), "policy": governed}


def _candidate_images(paths, project, tree, manifest, params, ref):
    from boxmunge.release_target import ReleaseTarget
    from boxmunge.staged_release import ComposeTarget
    from boxmunge.supply_chain.ledger import read_ledger
    from boxmunge.supply_chain.release_digests import resolve_release_digests
    source = tree / "compose.yml"
    services = resolve_compose_config(source, project)["services"]
    target = ReleaseTarget(project, ComposeTarget(cwd=tree, project_name=project, files=["compose.yml"]))
    # This reuses the release resolver. It does not pull or build during
    # admission: missing local registry images need an SSH pull/stage first.
    digests = resolve_release_digests(target, services, pull=not params.get("no_pull", False),
        ledger=read_ledger(paths, project), rerun=f"stage {project} --ref {ref}")
    return _recorded(digests)


def candidate(name, params, paths):
    from boxmunge.intake import incoming_workspace, extract_candidate
    from boxmunge.source import resolve_bundle_source, bundle_ref
    from boxmunge.commands.stage_cmd import _sha256
    project = params["project"]
    if load_txn(paths, project) is not None or params.get("redeploy"):
        _ssh("An open install or explicit redeploy needs review over SSH.")
    current = paths.project_dir(project)
    # A plugin cannot bootstrap policy for an undeployed project.
    load_manifest(paths.project_manifest(project))
    with incoming_workspace(paths, project) as workspace:
        bundle_hash = None
        if (current / "repo").is_dir():
            from boxmunge.git_slot import fetch, resolve_ref, materialise
            from boxmunge.git_target import recorded_target, require_target_files
            from boxmunge.fs_tree import mkdir_nofollow
            git_target = recorded_target(paths, project)
            wanted = params.get("ref") or load_manifest(paths.project_manifest(project)).get("ref", "main")
            fetch(current / "repo")
            ref = resolve_ref(current / "repo", wanted)
            require_target_files(current / "repo", ref, git_target, wanted)
            tree = workspace / "release"
            mkdir_nofollow(tree)
            from boxmunge.staging_copies import slot_made
            materialise(current, ref, tree, target=git_target, made=slot_made(paths, project))
            kind = "git"
        else:
            bundle = resolve_bundle_source(project, paths, ref=params.get("ref"))
            ref, bundle_hash = bundle_ref(bundle), _sha256(bundle)
            tree, kind = extract_candidate(bundle, workspace), "bundle"
        manifest = load_manifest(tree / "manifest.yml")
        governed = _policy(paths, project, tree, manifest)
        validate_release_tree(tree, project, paths, "ui-plan", staging=name == "project.stage")
        return {"project": project, "environment": "staging" if name == "project.stage" else "production",
            "kind": kind, "ref": ref, "bundle_sha256": bundle_hash, "code": _code(tree),
            "policy": governed, "digests": _candidate_images(paths, project, tree, manifest, params, ref)}
