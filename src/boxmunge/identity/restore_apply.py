# SPDX-License-Identifier: Apache-2.0
"""After `restore.finalise`: the realm's spec, brand images and secrets again.

Runs under the realm lock the restore took before stopping the identity
service, so no deploy's apply can land in between (brief §4.1 and §5.1):

1. `configuration: requires_apply` (the journal held no configuration): put
   every brand image, then the first apply carries the whole spec (roles,
   brand, every gate-only client) with the first OIDC client's `mint_for`.
   Contract §6.5 makes a new client with redirect URIs need its own
   `mint_for`, which names one label, so each further OIDC client gets one
   apply of its own; they omit the brand, which the first apply already set,
   so no image is removed. `configuration: journal`: put only the images
   `brand_assets_missing` names.
2. Every member's client, production and staging, is applied again with its
   deployed spec and, when it has redirect URIs, `mint_for`: finalise
   invalidated every secret, so this is mandatory. Each label is its own
   step; one that fails is reported and the rest still run.
3. realms.json's entry is rebuilt from the identity service (as reconcile does).
"""
from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, field

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.membership import client_entry, client_label, display_name
from boxmunge.identity.reconcile import ReconcileRefused, deployed_block, rebuild_entry


class RestoreError(Exception):
    """A step after finalise failed in a way the rest can't continue past."""


@dataclass
class Member:
    project: str
    block: dict          # the deployed identity block
    staging: bool        # whether the member had a staging client


@dataclass
class AfterFinalise:
    paths: object
    idp: AdminClient
    realm: str
    revision: int
    read_image: Callable[[str, str], bytes]
    lines: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    minted: list[tuple[str, bool]] = field(default_factory=list)    # (project, staging)

    # ---- images ---------------------------------------------------------------
    def put_images(self, members: list[Member], only: list[str] | None = None) -> None:
        sources = {sha: (m.project, rel) for m in members if m.block["brand"] is not None
                   for sha, rel in m.block["brand_images"].items()}
        for sha in sorted(sources if only is None else only):
            if sha not in sources:
                raise RestoreError(f"The brand of realm {self.realm} names image {sha}, but no member "
                                   f"project's deployed release holds it. Redeploy the project whose "
                                   f"identity.brand names it, then run: sudo boxmunge-server identity "
                                   f"reconcile {self.realm}")
            project, rel = sources[sha]
            data = self.read_image(project, rel)
            result = self.idp.call("asset.put", {"realm": self.realm, "data": base64.b64encode(data).decode()})
            if result["sha256"] != sha:
                raise RestoreError(f"Brand image {rel} of {project} no longer matches its deployed hash. "
                                   f"Redeploy {project}, then reconcile {self.realm}.")
        if sources:
            self.lines.append(f"Put {len(only if only is not None else sources)} brand image(s) of realm "
                              f"{self.realm} back.")

    # ---- applies ----------------------------------------------------------------
    def _spec(self, members: list[Member], clients: list[dict], with_brand: bool) -> dict:
        brand = next((m.block["brand"] for m in members if m.block["brand"] is not None), None)
        spec = {"auth_host": members[0].block["auth_host"], "display_name": display_name(brand, self.realm),
                "roles": sorted({r for m in members for r in m.block["roles"]}), "clients": clients}
        if with_brand and brand is not None:
            spec["brand"] = brand
        return spec

    def _apply(self, spec: dict, mint: tuple[Member, bool] | None) -> None:
        args = {"realm": self.realm, "expected_revision": self.revision, "spec": spec}
        if mint is not None:
            args["mint_for"] = client_label(mint[0].project, mint[1])
        result = self.idp.call("realm.apply", args)
        self.revision = result["revision"]
        if mint is None:
            if result["secret"] is not None:
                raise RestoreError(f"The identity service returned a secret for {result['secret']['label']} that "
                                   f"wasn't asked for. Nothing was delivered. Report it.")
            return
        member, staging = mint
        label = client_label(member.project, staging)
        secret = result["secret"]
        if secret is None or secret["label"] != label:
            raise RestoreError(f"The identity service returned no secret, or another client's, for {label}. "
                               f"Nothing was delivered for it.")
        issuer = f"https://{member.block['auth_host']}/r/{self.realm}"
        env_files.write(self.paths, member.project, staging, env_files.OidcEnv(
            issuer, secret["client_id"], secret["client_secret"],
            env_files.app_origin(member.block["hosts"], staging)))
        self.minted.append((member.project, staging))
        self.lines.append(f"Delivered a new OIDC client secret for {label} into {env_files.file_name(staging)}.")

    def _labels(self, members: list[Member]) -> list[tuple[Member, bool]]:
        return [(m, s) for m in members for s in (False, True) if not s or m.staging]

    def reapply(self, members: list[Member], requires_apply: bool) -> None:
        """Steps 1 and 2 of the module docstring; per-label failures are collected."""
        todo = self._labels(members)
        if requires_apply:
            oidc = [(m, s) for m, s in todo if client_entry(m.project, m.block, s)["redirect_uris"]]
            gate_only = [(m, s) for m, s in todo if (m, s) not in oidc]
            first = oidc[:1]
            clients = [client_entry(m.project, m.block, s) for m, s in gate_only + first]
            self.put_images(members)
            self._apply(self._spec(members, clients, with_brand=True), first[0] if first else None)
            todo = oidc[1:]
        for member, staging in todo:
            entry = client_entry(member.project, member.block, staging)
            try:
                self._apply(self._spec(members, [entry], with_brand=False),
                            (member, staging) if entry["redirect_uris"] else None)
            except (IdentityRefusal, RestoreError, OSError, ValueError) as exc:
                self.failures.append(f"{entry['label']}: {exc} Retry it with: boxmunge identity rotate-secret "
                                     f"{member.project}{' --staging' if staging else ''}")

    def rebuild_entry(self) -> dict:
        """realms.json's entry for the realm, rebuilt from the identity service and the deployed manifests."""
        status = self.idp.call("realm.status", {"realm": self.realm})
        try:
            entry = rebuild_entry(status, lambda p: deployed_block(self.paths, p, self.realm))
        except ReconcileRefused as exc:
            raise RestoreError(str(exc)) from exc
        realms.save_realm(self.paths, self.realm, entry)
        for project, member in sorted(entry["members"].items()):
            if member["state"] == "adopted":
                self.lines.append(f"{project} has a client in realm {self.realm} but isn't deployed with it: its "
                                  f"secret is minted at its next deploy, and its OIDC login fails until then.")
        if status["brand_assets_missing"]:
            self.failures.append(f"Realm {self.realm} still misses brand image(s) "
                                 f"{', '.join(status['brand_assets_missing'])} after the restore. Run: sudo "
                                 f"boxmunge-server identity reconcile {self.realm}, and redeploy the project "
                                 f"whose identity.brand names them.")
        return entry


def members_of(paths, realm: str, entry: dict | None) -> list[Member]:
    """Every project deployed with this realm: realms.json's members plus any registered
    project whose deployed manifest names it (a rebuilt box has no realms.json)."""
    from boxmunge.project_registry import read_registry
    projects = set(entry["members"]) if entry else set()
    projects |= set(read_registry(paths).names)
    out = []
    for project in sorted(projects):
        try:
            block = deployed_block(paths, project, realm)
        except ReconcileRefused as exc:
            raise RestoreError(str(exc)) from exc
        if block is not None:
            had_staging = bool(entry and project in entry["members"]
                               and entry["members"][project]["staging_client_id"])
            out.append(Member(project, block, had_staging))
    return out
