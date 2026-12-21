# SPDX-License-Identifier: Apache-2.0
"""The second phase of a membership change: leave staging, commit and revert.

Mixed into `provision.Provisioner`. Commit runs once the deploy is recorded as
active and healthy (`record_deploy_state`); revert runs when it failed. Soft
role retirement happens only here, at commit. A leave removes only the
leaver's own clients and retires only roles its own block declared that no
other committed member (or adopted member) still declares.
"""
from __future__ import annotations

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import IdentityRefusal


def _p():
    from boxmunge.identity import provision
    return provision


class MembershipChanges:
    def _stage_leave(self, data: dict, project: str, realm: str, release: str):
        P = _p()
        with P.realm_lock(self.paths, realm, project):
            data = self._load()
            entry = data["realms"][realm]
            others = sorted(p for p in entry["members"] if p != project)
            if not others:
                status = P.read_status(self.idp, realm)
                users = (status or {}).get("users") or {}
                count = users.get("active", 0) + users.get("disabled", 0)
                raise P.ProvisionRefused(
                    f"{project} is the last project in realm {realm}; leaving would retire the realm and its "
                    f"{count} users for good. Run: sudo boxmunge-server identity retire {realm} (asks you to "
                    f"type the realm name), or keep identity:.")
            if entry["intent"] and entry["intent"]["project"] != project:
                raise P.ProvisionRefused(f"Realm {realm} has an unfinished change by {entry['intent']['project']}. "
                                         f"Nothing was changed. Retry once its deploy has finished.")
            entry["members"][project]["pending"] = None
            entry["intent"] = {"op": "leave", "project": project, "block_digest": None,
                               "started": self.now(), "release": release, "created_clients": []}
            realms.save(self.paths, data)
        out = P.Outcome()
        out.lines.append(f"{project} will leave realm {realm} once this deploy is live; its gated routes and "
                         f"OIDC client go with it.")
        return out

    def _open_intent(self, data: dict, project: str):
        for realm, entry in data["realms"].items():
            if entry["intent"] and entry["intent"]["project"] == project:
                return realm, entry
        return None, None

    def commit(self, project: str):
        """pending -> deployed (or the leave), soft-retire undeclared roles, clear the intent."""
        P = _p()
        out = P.Outcome()
        data = self._load()
        realm, entry = self._open_intent(data, project)
        if realm is None:
            return out
        with P.realm_lock(self.paths, realm, project):
            data = self._load()
            entry = data["realms"][realm]
            if not entry["intent"] or entry["intent"]["project"] != project:
                return out
            status = P.read_status(self.idp, realm)
            problem = P.agreement_problem(entry, status)
            if problem:
                raise P.ProvisionRefused(str(P._reconcile(realm, problem)))
            member = entry["members"][project]
            if entry["intent"]["op"] == "leave":
                self._commit_leave(data, realm, project, status, out)
                return out
            member["deployed"], member["pending"] = member["pending"], None
            retire = sorted({r["name"] for r in status["roles"] if r["state"] == "active"}
                            - P.declared_roles(entry, status, pending=True))
            if retire:
                result = self._spec_apply(realm, entry, status, {"retire_roles": retire})
                entry["revision"] = result["revision"]
                for role in result["diff"]["roles_retired"]:
                    out.notices.append(f"Role {role['name']} retired in realm {realm} (no member project declares "
                                       f"it); its {role['assigned_users']} assignments are kept and come back if "
                                       f"it is declared again.")
            entry["intent"] = None
            realms.save(self.paths, data)
        return out

    def _spec_apply(self, realm: str, entry: dict, status: dict, extra: dict) -> dict:
        from boxmunge.identity.membership import display_name, realm_brand
        spec = {"auth_host": entry["auth_host"], "display_name": display_name(realm_brand(entry)[0], realm),
                **extra}
        try:
            return self.idp.call("realm.apply", {"realm": realm, "expected_revision": status["revision"],
                                                 "spec": spec})
        except IdentityRefusal as exc:
            raise _p().ProvisionRefused(str(exc)) from exc

    def _commit_leave(self, data, realm, project, status, out) -> None:
        P = _p()
        entry = data["realms"][realm]
        member = entry["members"][project]
        own = set((member["deployed"] or {}).get("roles", []))
        del entry["members"][project]
        keep = P.declared_roles(entry, status, pending=True)
        remove = [cid for cid in (member["client_id"], member["staging_client_id"]) if cid]
        extra = {"remove_clients": remove}
        if own - keep:
            extra["retire_roles"] = sorted(own - keep)
        if remove or own - keep:
            result = self._spec_apply(realm, entry, status, extra)
            entry["revision"] = result["revision"]
        entry["intent"] = None
        realms.save(self.paths, data)
        for staging in (False, True):
            if env_files.remove(self.paths, project, staging):
                out.lines.append(f"Removed {env_files.file_name(staging)} for {project}.")
        out.notices.append(f"{project} left realm {realm}.")

    def revert(self, project: str):
        """A failed deploy: drop `pending`, remove only clients this intent created."""
        P = _p()
        out = P.Outcome()
        data = self._load()
        realm, entry = self._open_intent(data, project)
        if realm is None:
            return out
        with P.realm_lock(self.paths, realm, project):
            data = self._load()
            entry = data["realms"][realm]
            intent = entry["intent"]
            if not intent or intent["project"] != project:
                return out
            member = entry["members"][project]
            status = P.read_status(self.idp, realm)
            created = [c for c in intent["created_clients"]
                       if status and any(x["client_id"] == c for x in status["clients"])]
            if created:
                result = self._spec_apply(realm, entry, status, {"remove_clients": created})
                entry["revision"] = result["revision"]
                for key in ("client_id", "staging_client_id"):
                    if member[key] in created:
                        member[key] = None
                if member["client_id"] is None:
                    env_files.remove(self.paths, project, False)
            if intent["op"] == "leave":
                member["pending"] = None
            elif member["deployed"] is None:
                del entry["members"][project]
            else:
                member["pending"] = None
            entry["intent"] = None
            if not entry["members"] and status is None:
                del data["realms"][realm]
            realms.save(self.paths, data)
            out.lines.append(f"Reverted {project}'s identity change in realm {realm}.")
        return out

    def revert_staging(self, project: str):
        """A failed stage: remove the `<project>-staging` client and identity-staging.env.
        Staging's client serves only the stage that minted it, and a failed stage is
        torn down, so nothing else uses it; the next stage mints a fresh one."""
        P = _p()
        out = P.Outcome()
        realm = realms.realm_of(self._load(), project)
        if realm is not None:
            with P.realm_lock(self.paths, realm, project):
                data = self._load()
                entry = data["realms"][realm]
                member = entry["members"].get(project)
                cid = member["staging_client_id"] if member else None
                status = P.read_status(self.idp, realm) if cid else None
                if cid and status and any(c["client_id"] == cid for c in status["clients"]):
                    result = self._spec_apply(realm, entry, status, {"remove_clients": [cid]})
                    entry["revision"] = result["revision"]
                    out.lines.append(f"Removed the staging sign-in client of {project} from realm {realm}.")
                if member:
                    member["staging_client_id"] = None
                    realms.save(self.paths, data)
        if env_files.remove(self.paths, project, True):
            out.lines.append(f"Removed {env_files.file_name(True)} for {project}.")
        return out

    def recover(self, project: str, active_and_healthy: bool):
        """Finish an intent a crash left open: commit if live and healthy, otherwise revert."""
        return self.commit(project) if active_and_healthy else self.revert(project)
