# SPDX-License-Identifier: Apache-2.0
"""What is in force: the access file and its tombstones, asked together."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from boxmunge.access.ids import AccessFileError, format_time, parse_time
from boxmunge.access.schema import AccessFile, Grant, Pairing, PresetGrant
from boxmunge.access.tombstones import Ledger, Tombstone

CLOCK_ALLOWANCE = timedelta(minutes=5)         # how far the clock may be behind an expiring row's own date


@dataclass(frozen=True)
class AccessView:
    """What is in force. Every *now* is an aware datetime."""
    access: AccessFile
    ledger: Ledger

    def revocation(self, id: str) -> Tombstone | None:
        return next((entry for entry in reversed(self.ledger.entries) if entry.id == id), None)

    def newest_for_key(self, fingerprint: str, public_key: str) -> Tombstone | None:
        """The tombstone a reinstated credential must name. Either value finds it: a later
        release may write one of them in another form."""
        return next((entry for entry in reversed(self.ledger.entries)
                     if entry.fingerprint == fingerprint or entry.public_key == public_key), None)

    def credential_for_key(self, fingerprint: str) -> str | None:
        """The credential id holding this key, active or not; credential_refusal says why not."""
        held = {row.fingerprint: key for key, row in self.access.credentials.items()}
        held |= {row.raw["fingerprint"]: row.key for row in self.access.inert_in("credentials")}
        return held.get(fingerprint)

    def project_name(self, project_id: str) -> str | None:
        return next((name for name, row in self.access.projects.items()
                     if row.id == project_id and not self.revocation(project_id)), None)

    def credential_refusal(self, credential_id: str, now: datetime) -> str | None:
        """Why this credential may not be used now, or None."""
        row = self.access.credentials.get(credential_id)
        if row is None:
            kept = next((row for row in self.access.inert_in("credentials") if row.key == credential_id), None)
            return (f"{credential_id} is enrolled but not in force: {kept.reason}." if kept
                    else f"{credential_id} is not an enrolled key.")
        owner = row.principal == self.access.owner
        if self.ledger.fault and not owner:
            return f"Project keys are refused: {self.ledger.fault}"
        for id in (credential_id, row.principal):
            if entry := self.revocation(id):
                return _revoked(id, entry)
        newest = self.newest_for_key(row.fingerprint, row.public_key)
        if row.reinstates is None:
            if newest:
                return _revoked("this key", newest)
        elif newest is None or newest.hash != row.reinstates:
            # Behind a fault the named entry may be in the part that did not
            # verify. The owner's key still works, to repair the file.
            hashes = {entry.hash for entry in self.ledger.entries}
            if not (self.ledger.fault and row.reinstates not in hashes):
                return f"{credential_id} was reinstated against a revocation that is not the newest for its key."
        return (None if owner else _clock_behind(credential_id, row.added_at, row.expires_at, now)) \
            or _expired(credential_id, row.expires_at, now)

    def grant_refusal(self, grant: Grant, now: datetime) -> str | None:
        """Why this grant is not in force now, or None."""
        refusal = self._refusal((grant.id, grant.principal, grant.project), getattr(grant, "expires_at", None), now)
        if refusal or not isinstance(grant, PresetGrant):
            return refusal
        return _clock_behind(grant.id, grant.granted_at, grant.expires_at, now)

    def grants_for(self, principal_id: str, now: datetime) -> tuple[Grant, ...]:
        """The grants in force; empty for the owner, whose authority is implicit."""
        if self.ledger.fault and principal_id != self.access.owner:
            raise AccessFileError(self.ledger.fault)
        return tuple(grant for grant in self.access.grants
                     if grant.principal == principal_id and self.grant_refusal(grant, now) is None)

    def pairing_refusal(self, pairing: Pairing, now: datetime) -> str | None:
        """Why this pairing is not in force now, or None."""
        consumer, provider = pairing.consumer, pairing.provider
        return self._refusal((pairing.id, consumer.principal, consumer.project, provider.project),
                             pairing.expires_at, now)

    def _refusal(self, ids: tuple[str, ...], expires_at: str | None, now: datetime) -> str | None:
        if self.ledger.fault:
            return self.ledger.fault
        for id in ids:
            if entry := self.revocation(id):
                return _revoked(id, entry)
        return _expired(ids[0], expires_at, now)

    def security_view(self, principal_id: str) -> bool:
        if self.ledger.fault:
            raise AccessFileError(self.ledger.fault)
        flags = self.access.flags.get(principal_id)
        return flags is not None and flags.security_view and not self.revocation(principal_id)


def _revoked(what: str, entry: Tombstone) -> str:
    return f"{what} was revoked at {entry.revoked_at}: {entry.reason}"


def _clock_behind(what: str, since: str, expires_at: str | None, now: datetime) -> str | None:
    """An expiry means nothing while the clock is before the day the row was made."""
    if expires_at is None or parse_time(since) - now <= CLOCK_ALLOWANCE:
        return None
    return (f"The box's clock is behind: it says {format_time(now)}, but {what} was added at {since}. Correct the "
            f"clock; if {what} was added while the clock was ahead, revoke it and add it again.")


def _expired(what: str, expires_at: str | None, now: datetime) -> str | None:
    if expires_at is None or now < parse_time(expires_at):
        return None
    return f"{what} expired at {expires_at}."
