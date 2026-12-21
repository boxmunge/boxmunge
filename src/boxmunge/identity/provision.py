# SPDX-License-Identifier: Apache-2.0
"""Realm provisioning: stage, apply, commit and revert a project's membership.

Runs only inside the root helper, under the realm lock (lock order project ->
realm -> realms-file -> caddy; the deploy holds the project lock). Every save
merges only this realm's entry into the file as it is then (realms.save_realm). Brief §4.1 and §5.1:
nothing is removed by omission; removals are explicit `remove_clients` and
`retire_roles` sent by a committed leave or the commit's soft retirement.
Every refusal says what is wrong, that nothing was changed when that is so,
and the fix.
"""
from __future__ import annotations

import base64
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.membership import (
    block_digest, brand_disagreement, client_entry, client_label, display_name, project_of_label, realm_brand)
from boxmunge.identity.provision_commit import MembershipChanges
from boxmunge.lock_file import LockBusy, root_lock_bounded

LOCK_WAIT_SECONDS = 15
MAX_RETRIES = 3


class ProvisionRefused(Exception):
    """A refusal for the deploy's output: one plain paragraph naming the fix."""


@dataclass
class Outcome:
    lines: list[str] = field(default_factory=list)     # for the deploy's output
    notices: list[str] = field(default_factory=list)   # also audited and sent as a priority-0 notice


@contextmanager
def realm_lock(paths, realm: str, holder: str) -> Iterator[None]:
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    try:
        with root_lock_bounded(paths, paths.upgrade_root / f"identity-realm-{realm}.lock", deadline):
            yield
    except LockBusy:
        raise ProvisionRefused(f"Realm {realm} is being changed by another deploy ({holder} waited "
                               f"{LOCK_WAIT_SECONDS} s); retry in a minute. Nothing was changed.") from None


def _reconcile(realm: str, why: str) -> ProvisionRefused:
    return ProvisionRefused(f"realms.json disagrees with the identity service for realm {realm} ({why}). "
                            f"Nothing was changed. Run: sudo boxmunge-server identity reconcile {realm}")


def _retired(realm: str, when: str | None = None) -> ProvisionRefused:
    at = f" at {when}" if when else ""
    return ProvisionRefused(f"Realm {realm} was retired{at}. Its gated routes answer 503 until you remove "
                            f"identity: from the manifest and deploy, or name another realm.")


def staging_before_production(project: str, realm: str) -> str:
    return (f"Deploy production first: staging joins the realm production created, and {project} is not "
            f"in realm {realm} yet. Nothing was changed. Deploy {project} with identity: to production, "
            f"then stage again.")


def read_status(idp: AdminClient, realm: str) -> dict | None:
    try:
        status = idp.call("realm.status", {"realm": realm})
    except IdentityRefusal as exc:
        if exc.code == "realm_not_found":
            return None
        if exc.code == "realm_tombstoned":
            raise _retired(realm) from exc
        raise ProvisionRefused(str(exc)) from exc
    if status["state"] != "ready":
        raise ProvisionRefused(f"Realm {realm} is {status['state']} in the identity service, so it can't be "
                               f"changed now. Nothing was changed. See boxmunge health for the fix.")
    return status


def agreement_problem(entry: dict | None, status: dict | None) -> str | None:
    """Why realms.json and realm.status disagree (clients by label, revision), or None."""
    if entry is None and status is None:
        return None
    if entry is None:
        return "the identity service has the realm but realms.json has no entry for it"
    if status is None:
        return "realms.json has the realm but the identity service doesn't"
    if entry["revision"] != status["revision"]:
        return f"revision {entry['revision']} in realms.json, {status['revision']} in the identity service"
    known = {}
    for project, m in entry["members"].items():
        for staging, cid in ((False, m["client_id"]), (True, m["staging_client_id"])):
            if cid is not None:
                known[client_label(project, staging)] = cid
    seen = {c["label"]: c["client_id"] for c in status["clients"]}
    for label, cid in seen.items():
        if known.get(label) != cid:
            return f"client {label} is in the identity service but not in realms.json"
    for label in known:
        if label not in seen:
            return f"client {label} is in realms.json but not in the identity service"
    return None


def client_roles(status: dict | None, *, leaving: str | None = None) -> set[str]:
    """Every role a client in the identity service still lists (staging and adopted
    clients included), except the clients of `leaving`, which the same apply removes.
    The contract refuses to retire a role a client still names."""
    if status is None:
        return set()
    return {r for c in status["clients"] if leaving is None or project_of_label(c["label"]) != leaving
            for r in c["allowed_roles"]}


def declared_roles(entry: dict, status: dict | None, *, pending: bool, leaving: str | None = None) -> set[str]:
    """Roles committed blocks declare (and pending ones, if asked), plus every role a
    client still lists (client_roles): what a commit must keep."""
    roles = client_roles(status, leaving=leaving)
    for m in entry["members"].values():
        for b in (m["deployed"], m["pending"] if pending else None):
            if b:
                roles |= set(b["roles"])
    return roles


@dataclass
class Provisioner(MembershipChanges):
    paths: object
    idp: AdminClient
    now: Callable[[], str]
    read_image: Callable[[str, str], bytes] = None   # (project, relative path) -> bytes

    # ---- ensure -------------------------------------------------------------
    def ensure(self, project: str, block: dict | None, *, staging: bool, release: str) -> Outcome:
        data = self._load()
        member_of = realms.realm_of(data, project)
        if block is None:
            return self._stage_leave(data, project, member_of, release) if member_of and not staging else Outcome()
        realm = block["realm"]
        if member_of and member_of != realm:
            raise ProvisionRefused(f"{project} is in realm {member_of}; moving it to {realm} is an identity "
                                   f"migration and is refused. Nothing was changed. Leave first (remove "
                                   f"identity: and deploy), then join {realm}.")
        if staging and member_of is None:
            raise ProvisionRefused(staging_before_production(project, realm))
        out = Outcome()
        with realm_lock(self.paths, realm, project):
            data = self._load()
            for _ in range(MAX_RETRIES):
                entry = data["realms"].get(realm)
                status = read_status(self.idp, realm)
                problem = agreement_problem(entry, status)
                if problem:
                    raise _reconcile(realm, problem)
                if entry and entry["state"] == "retired":
                    raise _retired(realm)
                self._check_join(project, block, entry, status, staging)
                if not staging:
                    entry = self._stage(data, realm, project, block, status, release)
                try:
                    self._apply_member(data, realm, project, block, status, staging, out)
                    return out
                except IdentityRefusal as exc:
                    if exc.code != "revision_conflict":
                        raise ProvisionRefused(str(exc)) from exc
                    data = self._load()
        raise ProvisionRefused(f"Realm {realm} is being changed by another deploy; retry in a minute. "
                               f"{project}'s change is staged and the next deploy finishes it.")

    def _load(self) -> dict:
        data = realms.load(self.paths)
        if data is not None:
            return data
        known = self.idp.call("realm.list", {})["realms"]
        if known:
            raise _reconcile(known[0]["realm"], "realms.json is missing")
        return realms.empty()

    def _check_join(self, project, block, entry, status, staging) -> None:
        realm = block["realm"]
        others = sorted(p for p in (entry or {"members": {}})["members"] if p != project)
        if others and not block["realm_explicit"] and project not in entry["members"]:
            raise ProvisionRefused(f"Realm {realm} already has member projects {', '.join(others)}. To join it, "
                                   f"write identity.realm: {realm}; otherwise choose another realm name.")
        current_host = entry["auth_host"] if entry else (status or {}).get("auth_host")
        if current_host and current_host != block["auth_host"]:
            holder = others[0] if others else "the realm"
            raise ProvisionRefused(f"identity.auth_host of {project} is {block['auth_host']}, but realm {realm} "
                                   f"uses {current_host} (set by {holder}). The auth host can't change once "
                                   f"provisioned. Nothing was changed. Use auth_host: {current_host}.")
        if entry:
            problem = brand_disagreement(entry, project, block)
            if problem:
                raise ProvisionRefused(problem + " Nothing was changed.")

    def _stage(self, data, realm, project, block, status, release) -> dict:
        entry = data["realms"].get(realm)
        if entry is None:
            entry = realms.new_entry("", block["auth_host"], 0)
            data["realms"][realm] = entry
        member = entry["members"].setdefault(project, realms.new_member(None, None))
        if entry["intent"] and entry["intent"]["project"] != project:
            raise ProvisionRefused(f"Realm {realm} has an unfinished change by {entry['intent']['project']}. "
                                   f"Nothing was changed. Redeploy {entry['intent']['project']}, or retry once "
                                   f"its deploy has finished.")
        joining = member["deployed"] is None
        member["pending"] = block
        entry["intent"] = {"op": "join" if joining else "update", "project": project,
                           "block_digest": block_digest(block), "started": self.now(), "release": release,
                           "created_clients": (entry["intent"] or {}).get("created_clients", [])}
        realms.save_realm(self.paths, realm, entry)
        return entry

    def _apply_member(self, data, realm, project, block, status, staging, out: Outcome) -> None:
        entry = data["realms"][realm]
        member = entry["members"][project]
        joining = member["deployed"] is None and not staging
        mine = client_entry(project, block, staging)
        label = mine["label"]
        prior = next((c for c in (status or {}).get("clients", []) if c["label"] == label), None)
        # Staging never sends a brand (M3): a staged, unpromoted release must not change the
        # brand production's members agreed on. Omitted, the realm keeps its brand; the
        # production deploy or promote of that release applies it.
        branded = block["brand"] is not None and not staging
        brand, _ = realm_brand(entry, None if staging else block)
        roles = sorted(declared_roles(entry, status, pending=True) | set(block["roles"]))
        spec = {"auth_host": block["auth_host"], "display_name": display_name(brand, realm),
                "roles": roles, "clients": [mine]}
        mint = self._needs_mint(project, staging, mine, status, block, out)
        args = {"realm": realm, "expected_revision": status["revision"] if status else 0, "spec": spec}
        if mint:
            args["mint_for"] = label
        new_realm = status is None
        if branded and not new_realm:
            self._put_images(realm, project, block)
            spec["brand"] = block["brand"]
        result = self._apply_with_assets(realm, project, block, args)
        env = self._after_apply(entry, project, staging, label, mint, result, block, out, joining, prior)
        # realms.json records the client before its env file names it: a crash between
        # the two leaves an env file that doesn't match, and the next ensure mints again.
        realms.save_realm(self.paths, realm, entry)
        self._deliver(project, staging, label, env, prior, out)
        if branded and new_realm:
            # asset.put needs a ready realm: create brandless, put, then apply the brand.
            self._put_images(realm, project, block)
            second = {"realm": realm, "expected_revision": result["revision"],
                      "spec": {**spec, "brand": block["brand"]}}
            result = self._apply_with_assets(realm, project, block, second)
            self._after_apply(entry, project, staging, label, False, result, block, out, False, prior)
        if branded:
            entry["brand_digest"], entry["brand_assets"] = block["brand_digest"], sorted(block["brand_images"])
        realms.save_realm(self.paths, realm, entry)

    def _deliver(self, project, staging, label, env, prior, out: Outcome) -> None:
        if env is None:
            return
        env_files.write(self.paths, project, staging, env)
        out.lines.append(f"Delivered the OIDC client secret for {label} into {env_files.file_name(staging)}.")
        if prior is not None and prior["has_secret"]:
            out.lines.append(f"The previous secret of {label} stays valid for one hour. {project}'s "
                             f"containers pick up the new one when this deploy starts them; if the deploy "
                             f"stops before that, retry the deploy of {project} within the hour.")

    def _needs_mint(self, project, staging, mine, status, block, out: Outcome) -> bool:
        if not mine["redirect_uris"]:
            return False
        current = next((c for c in (status or {}).get("clients", []) if c["label"] == mine["label"]), None)
        if current is None or not current["has_secret"]:
            return True
        try:
            env = env_files.read(self.paths, project, staging)
        except env_files.EnvFileMalformed as exc:
            out.lines.append(f"{exc}; a new secret is minted and the file written again now.")
            return True
        issuer = f"https://{block['auth_host']}/r/{block['realm']}"
        return (env is None or env.get("OIDC_CLIENT_ID") != current["client_id"]
                or env.get("OIDC_ISSUER") != issuer
                or env.get("OIDC_APP_ORIGIN") != env_files.app_origin(block["hosts"], staging))

    def _put_images(self, realm, project, block) -> None:
        for sha, rel in sorted(block["brand_images"].items()):
            data = self.read_image(project, rel)
            result = self.idp.call("asset.put", {"realm": realm, "data": base64.b64encode(data).decode()})
            if result["sha256"] != sha:
                raise ProvisionRefused(f"Brand image {rel} changed while deploying (its hash no longer matches). "
                                       f"Nothing was changed. Redeploy.")

    def _apply_with_assets(self, realm, project, block, args) -> dict:
        for attempt in range(MAX_RETRIES):
            try:
                return self.idp.call("realm.apply", args)
            except IdentityRefusal as exc:
                if exc.code == "conflict" and "asset.put" in exc.fix and attempt < MAX_RETRIES - 1:
                    self._put_images(realm, project, block)
                    continue
                raise
        raise AssertionError("unreachable")

    def _after_apply(self, entry, project, staging, label, minted, result, block, out, joining, prior):
        """Record the apply's result in `entry`; the env file to deliver (after the save), or None."""
        secret = result["secret"]
        issuer = f"https://{block['auth_host']}/r/{block['realm']}"
        if result["issuer"] != issuer:
            raise ProvisionRefused(f"The identity service answered with issuer {result['issuer']} for realm "
                                   f"{block['realm']}, not {issuer}. The deploy stops here; nothing was "
                                   f"delivered. Run sudo boxmunge-server identity reconcile {block['realm']}.")
        if minted and (secret is None or secret["label"] != label):
            raise ProvisionRefused(f"The identity service returned no secret, or another client's, for {label}. "
                                   f"The deploy stops here; nothing was delivered. Redeploy, and report it if it "
                                   f"repeats.")
        if not minted and secret is not None:
            raise ProvisionRefused(f"The identity service returned a secret for {secret['label']} that wasn't asked "
                                   f"for. The deploy stops here; nothing was delivered. Report it.")
        member = entry["members"][project]
        for created in result["diff"]["clients_created"]:
            if created["label"] != label:
                raise ProvisionRefused(f"The identity service created an unexpected client {created['label']}. "
                                       f"Report it. Run sudo boxmunge-server identity reconcile {block['realm']}.")
            if not staging and entry["intent"]:
                entry["intent"]["created_clients"].append(created["client_id"])
        key = "staging_client_id" if staging else "client_id"
        created = next((c["client_id"] for c in result["diff"]["clients_created"]), None)
        cid = created or (prior["client_id"] if prior else member[key])
        if secret and secret["client_id"] != cid:
            raise ProvisionRefused(f"The identity service minted a secret for client id {secret['client_id']}, "
                                   f"but {label} is client {cid}. The deploy stops here; nothing was delivered. "
                                   f"Run sudo boxmunge-server identity reconcile {block['realm']}.")
        member[key] = cid
        entry["id"], entry["revision"] = result["realm_id"], result["revision"]
        realm = block["realm"]
        if result["created"]:
            out.lines.append(f"Realm {realm} at {result['issuer']}. Invite the first admin: "
                             f"boxmunge identity invite {realm} --realm-admin")
        if joining and not result["created"]:
            out.notices.append(f"{project} joined realm {realm}.")
            for role in result["diff"]["roles_existing"]:
                out.notices.append(f"Role {role['name']} already exists in realm {realm} and is assigned to "
                                   f"{role['assigned_users']} users; {project} will see them as {role['name']}.")
        for role in result["diff"]["roles_reenabled"]:
            out.notices.append(f"Role {role['name']} re-enabled in realm {realm}: {role['assigned_users']} "
                               f"assignments active again.")
        for warning in result["warnings"]:
            out.lines.append(f"Brand advice for realm {realm}: {warning['message']} {warning['fix']}")
        if secret is None:
            return None
        return env_files.OidcEnv(issuer, secret["client_id"], secret["client_secret"],
                                 env_files.app_origin(block["hosts"], staging))
