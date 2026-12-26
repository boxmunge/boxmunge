# SPDX-License-Identifier: Apache-2.0
"""`identity restore <realm> <snapshot>|--pre-upgrade` (root only; contract v2 §9.2, brief §4.1).

A realm restore is a security event and a visible outage, so it is the
owner's explicit step and never runs unattended:
1. refused for a retired (tombstoned) realm; lists the member projects and
   says every realm on the box pauses while the identity service restarts;
2. with an off-box destination, the off-box head and journal copies are
   always read and checked against their signatures (restore_source); a
   record signed by a key this box doesn't trust is used only once the owner
   types the first 8 characters of its fingerprint;
3. the identity service writes every staged journal entry (restore_flush); entries
   it can't write, or can't vouch for, would be lost with the old store, so the
   owner types the realm name to go on, never with --yes;
   then, under the realm lock: end an upgrade's probation, as the project restore
   does (the stopped service must not count against the release); stop the three
   containers, place the snapshot, and the newest journal copies: on a rebuilt
   box (no journal for the realm), and over a rolled-back journal when the newer copy extends it;
   start; the realm is then `awaiting_finalise` and serves nothing. A place
   that fails starts the containers again only if the old store is intact;
4. `restore.finalise` with the newer of the box's and the off-box journal
   head, and of the instance journal's (which holds every retired realm). Each
   thing that may be lost (an instance journal, or a realm's, without the newest
   entry recorded; a journal gap) is accepted on its own, only when the owner
   types the realm name at a prompt that says what may be missing; never with
   --yes, never from a script (restore_finalise). `replay_until_seq` only with
   --incident-cut. A finalise an earlier run of the same restore left open goes on with
   that run's arguments (finalise_record);
5. spec, brand images and a new secret for every member client
   (restore_apply), with the realm lock held until the spec is whole; then
   the off-box records it checked become this box's own (offbox_adopt);
6. names the step that recreates each member's OIDC service, which reads
   its new secret only when its container is created (a redeploy).

Every question that doesn't depend on the work is asked first; only then is the
identity backup lock taken, for the work (the shipping tick skips meanwhile and
records since when). The questions of steps 3 and 4 depend on it, so they are
asked with the lock held.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial

from boxmunge.identity import maintenance, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup_state import LOCK_WAIT
from boxmunge.identity.backup_store import INSTANCE, BackupsBusy, Store
from boxmunge.identity.finalise_record import SentArgs, file_name, forget, mark_placed
from boxmunge.identity.idp_runtime import IdpRuntimeError, PlaceError, Runtime, wait_for_realm
from boxmunge.identity.idp_starting import StartUpStopped, StillStarting, wait_until_started
from boxmunge.identity.offbox import Offbox, OffboxError
from boxmunge.identity.offbox_adopt import baseline
from boxmunge.identity.journal_copies import JournalCopyError
from boxmunge.identity.offbox_seal import Sealer, SealRefused, fingerprint_prefix, untrusted_notice
from boxmunge.identity.provision import ProvisionRefused, realm_lock
from boxmunge.identity.restore_apply import AfterFinalise, RestoreError, members_of
from boxmunge.identity.restore_finalise import (
    INSTANCE_HEAD, JOURNAL_WORDS, SET_ASIDE, Refused, finalise, head_arg, loss_notice)
from boxmunge.identity.restore_flush import CopiesNotCleared, flush
from boxmunge.identity.restore_instance import INSTANCE_JOURNAL, START_OVER, head_to_check
from boxmunge.identity.restore_source import (
    SourceRefused, View, apply, candidates, checked_plain, extends, listing, newest_journal, pick_snapshot, survey)
from boxmunge.identity.root_dir import RootDirError
from boxmunge.lock_file import RootLockDirError
from boxmunge.probation import clear_probation_if_active
from boxmunge.state import StateError
from boxmunge.upgrade_state import UpgradeStateError

USAGE = ("sudo boxmunge-server identity restore <realm> (<snapshot> | --pre-upgrade) "
         "[--incident-cut <seq>] [--yes]")


STAYS_DOWN = ("The identity service is left stopped, so every realm on this box stays paused rather than serving a "
              "half-placed store.")


@dataclass(frozen=True)
class Args:
    realm: str
    snapshot: str | None
    pre_upgrade: bool
    incident_cut: int | None
    yes: bool


def parse(argv: list[str]) -> Args:
    from boxmunge.identity.manifest import realm_name_problem
    rest, flags, cut = [], set(), None
    it = iter(argv)
    for arg in it:
        if arg == "--incident-cut":
            value = next(it, "")
            if not value.isdigit() or int(value) < 1:
                raise Refused("--incident-cut takes the journal entry (a number, 1 or more) to cut after.", USAGE)
            cut = int(value)
        elif arg in ("--pre-upgrade", "--yes"):
            flags.add(arg)
        elif arg.startswith("-"):
            raise Refused(f"Unknown option {arg}.", USAGE)
        else:
            rest.append(arg)
    if not rest or len(rest) > 2:
        raise Refused("Name the realm, and the snapshot or --pre-upgrade.", USAGE)
    problem = realm_name_problem(rest[0])
    if problem:
        raise Refused(problem, USAGE)
    snapshot = rest[1] if len(rest) == 2 else None
    if snapshot is not None and "--pre-upgrade" in flags:
        raise Refused("Name a snapshot or --pre-upgrade, not both.", USAGE)
    return Args(rest[0], snapshot, "--pre-upgrade" in flags, cut, "--yes" in flags)


@dataclass
class Restore:
    paths: object
    idp: AdminClient
    runtime: Runtime
    store: Store
    offbox: Offbox
    sealer: Sealer
    ask: Callable[[str], str | None]
    notice: Callable[[str], None]                   # audited and sent as a priority-0 notice
    out: Callable[[str], None] = print
    # The store schema the identity service reads (`health`, or a failed restore's marker).
    readable: int | None = field(default=None, init=False)
    unit_left_failed: bool = field(default=False, init=False)   # this finished a restore left stopped

    def _check_realm(self, realm: str, stopped: dict | None) -> dict | None:
        entry = (realms.load(self.paths) or realms.empty())["realms"].get(realm)
        if entry and entry["state"] == "retired":
            raise Refused(f"Realm {realm} was retired; a retired realm is never restored.",
                          "Choose another realm name for a new realm.")
        if stopped is not None:
            return entry     # the service is down on purpose; realms.json has caught a retired realm
        try:
            self.idp.call("realm.status", {"realm": realm})
        except IdentityRefusal as exc:
            if exc.code == "realm_tombstoned":
                raise Refused(f"Realm {realm} was retired; a retired realm is never restored.",
                              "Choose another realm name for a new realm.") from exc
            if exc.code != "realm_not_found":
                raise
        return entry

    def _left_stopped(self, realm: str) -> dict | None:
        """A failed restore's marker, which only a restore of that realm may finish (it runs with
        the service down). A switch's marker is the unit restart's to clear, not a restore's."""
        stopped = maintenance.left_stopped(self.paths)
        if stopped is None:
            return None
        if stopped["by"] != "restore":
            raise Refused(f"The identity service was left stopped by a failed image switch: {stopped['why']}",
                          stopped["fix"])
        if stopped["realm"] != realm:
            raise Refused(f"A restore of realm {stopped['realm']} stopped half-way, so the identity service stays "
                          f"stopped until that restore finishes; realm {realm} can't be restored before then.",
                          stopped["fix"])
        self.out(f"Finishing the restore of realm {realm} that stopped half-way: the identity service stays "
                 f"stopped until the snapshot is placed.")
        return stopped

    def _confirm(self, args: Args, record: dict, members) -> None:
        names = ", ".join(m.project for m in members) or "none deployed"
        self.out(f"Restoring realm {args.realm} from {record['file']} (taken {record['taken_at']}).")
        self.out(f"Member projects: {names}.")
        self.out("Every realm on this box pauses while the identity service restarts (about a minute). Sessions "
                 "since the snapshot end, every member app's OIDC secret is replaced, and their OIDC services are "
                 "recreated. Revocations made since the snapshot are replayed from the journal.")
        if args.yes:
            return
        typed = self.ask(f"Type the realm name ({args.realm}) to restore it: ")
        if typed is None or typed.strip() != args.realm:
            raise Refused("The realm name wasn't typed, so nothing was restored.",
                          f"Run the restore again in an interactive SSH session and type {args.realm}.")

    def _check_instance_head(self, view: View) -> None:
        """The box's and the off-box instance-journal head never contradict each other; the
        newer one is kept (restore_source.apply), and finalise is checked against it."""
        local = self.store.head(INSTANCE)
        off = view.instance_head.record if view.instance_head is not None else None
        if off and self.store.loss_accepted(off["seq"], off["hash"]):
            return      # the box's head followed the journal since; the off-box one is next to
        if local and off and local["seq"] == off["seq"] and local["hash"] != off["hash"]:
            raise Refused(f"The instance journal head on this box and off-box are both at entry {local['seq']} but "
                          f"differ, so neither can be trusted to check the restore.",
                          f"If this box was rebuilt and a realm was created on it since, {START_OVER}. Otherwise "
                          f"find out which was changed (compare the box's backups with the off-box store) before "
                          f"restoring.")

    def _head(self, args: Args, view: View) -> tuple[dict | None, dict | None]:
        """(the head finalise is checked against: the newer of the box's and the off-box one;
        the box's own head when it is older than the off-box one, else None)."""
        local = self.store.head(args.realm)
        off = view.head.record if view.head is not None else None
        if local is None or off is None:
            return local or off, None
        if local["seq"] == off["seq"] and local["hash"] != off["hash"]:
            raise Refused(f"The journal head of realm {args.realm} on this box and off-box are both at entry "
                          f"{local['seq']} but differ, so neither can be trusted to check the restore.",
                          "Find out which was changed (compare the box's backups with the off-box store) "
                          "before restoring.")
        if local["seq"] < off["seq"]:
            self.out(f"This box's journal head of realm {args.realm} (entry {local['seq']}) is older than the "
                     f"off-box one (entry {off['seq']}): the box was rolled back or lost state. Finalise is "
                     f"checked against the off-box head.")
            return off, local
        return local, None

    def _accept(self, args: Args, message: str, prompt: str, stays: str) -> None:
        """The owner's typed realm name, at the terminal; never with --yes."""
        if args.yes:
            raise Refused(f"{message} Accepting it needs the owner at the terminal, so --yes stops here. {stays}",
                          f"Run the restore again without --yes: {USAGE}")
        typed = self.ask(f"Type the realm name ({args.realm}) {prompt}: ")
        if typed is None or typed.strip() != args.realm:
            raise Refused(f"It wasn't accepted. {stays}", f"Run the restore again and type {args.realm} at the "
                                                          f"prompt, or put back what is missing first.")

    def _flush(self, args: Args) -> None:
        """Nothing staged is left in the store the restore replaces, or the owner accepts it."""
        try:
            wait_until_started(self.idp)
        except StillStarting as exc:
            raise Refused(f"{exc.message} Nothing was restored.", exc.fix) from exc
        except StartUpStopped as exc:
            self.out(f"WARNING: {exc.message}")     # a service that is down: the flush says what that means
        try:
            flushed = flush(self.paths, self.idp, args.realm)
        except CopiesNotCleared as exc:
            raise Refused(f"The identity service's exported journal copies could not be cleared: {exc}. "
                          f"Nothing was restored.", "Fix what it names, then run the restore again.") from exc
        if flushed.nothing_lost:
            return
        why = ""
        if flushed.refused:
            why = f" The identity service refused to write them: {flushed.refused}"
        elif flushed.unwritten:
            why = f" The identity service says: {flushed.unwritten}"
        if not flushed.left:        # it can't tell, or says nothing waits but couldn't flush the realm
            message = (f"The identity service can't say whether every journal entry of realm {args.realm} is "
                       f"written, and replacing its store loses any that isn't.{why}")
        else:
            message = (f"{flushed.left} journal entries of realm {args.realm} are not written to its journal yet, and "
                       f"replacing its store loses them.{why}")
        self.out(f"{message} They can be revocations (disabled users, removed passkeys, ended sessions), "
                 f"which then can't be re-applied. Check free disk space and boxmunge health first.")
        self._accept(args, message, "to restore without them", "Nothing was restored.")

    def _finalise(self, args: Args, journal_placed: bool | None, instance: dict | None, head: dict | None,
                  behind: dict | None, snapshot: str, *, set_aside: bool) -> tuple[dict, set[str]]:
        """finalise's result and the fields accepted. `journal_placed` and `instance` are _place's,
        `snapshot` the name of the one placed."""
        call = {"realm": args.realm}
        if head is not None and journal_placed is False:
            self.out(f"No journal copy of realm {args.realm} could be placed, so there is no journal to check "
                     f"against the recorded head (entry {head['seq']}).")
        elif head is not None:
            call["expected_journal_head"] = head_arg(head)
        else:
            self.out(f"No off-box journal head is recorded for realm {args.realm}; finalise checks the journal "
                     f"against the snapshot only.")
        if instance is not None:
            call["expected_instance_head"] = head_arg(instance)
        if args.incident_cut is not None:
            call["replay_until_seq"] = args.incident_cut
        return finalise(self.idp, call, behind, partial(self._accept, args), self.out,
                        SentArgs(self.store, args.realm, snapshot, self.out), set_aside=set_aside)

    def _place(self, args: Args, view: View, record: dict) -> tuple[bool | None, dict | None]:
        """Place the snapshot, and the newest journal copies where the box has none (a rebuilt
        box) or where the box's journal is older and the copy extends it (a rolled-back box).
        (None when the box kept its journal, else whether a copy was placed; the instance
        journal head finalise is to check, None when there is none or the owner went on without it)."""
        realm_id = record["realm_id"]
        realm_journal = f"{realm_id}.jsonl"
        placed: bool | None = None
        plain = checked_plain(self.store, self.store.snapshots(args.realm), record)
        journals: list[tuple[str, int, bool]] = []
        try:
            rebuilt = not self.runtime.has_journal(realm_journal)
            for owner, name in ((args.realm, realm_journal), (INSTANCE, INSTANCE_JOURNAL)):
                if self.runtime.has_journal(name):
                    # On a rebuilt box too: a new service starts its own instance journal, and
                    # the newest copy replaces it when it extends it, so no tombstone is left out.
                    newer = self._newer_journal(owner, name)
                    if newer is not None:
                        journals.append((name, newer, True))
                else:
                    copy = newest_journal(self.store, owner)
                    if copy is not None:
                        journals.append((name, checked_plain(self.store, *copy), False))
            if rebuilt:
                self.out(f"This box has no journal for realm {args.realm}: placing the newest copies "
                         f"({', '.join(n for n, _, _ in journals) or 'none found'}).")
                placed = any(n == realm_journal for n, _, _ in journals)
            copy = {n: fd for n, fd, _ in journals}.get(INSTANCE_JOURNAL)
            instance = head_to_check(self.store, self.runtime, view, args.realm, realm_id, copy,
                                     partial(self._accept, args), self.out)
            self._swap(args, realm_id, plain, journals, record["file"])
        finally:
            for fd in [plain] + [fd for _, fd, _ in journals]:
                os.close(fd)
        return placed, instance

    def _settle_instance_loss(self, *, gone_on: bool) -> None:
        """Finalise succeeded without the newest instance-journal entry recorded, as the owner
        accepted: the kept head follows the journal from the next copy on."""
        head = self.store.head(INSTANCE)
        if not gone_on or head is None or head["seq"] == 0 or self.store.loss_accepted(head["seq"], head["hash"]):
            return
        self.store.accept_instance_loss([head])
        self.notice(loss_notice(head))

    def _newer_journal(self, owner: str, name: str) -> int | None:
        """The decrypted newest copy of a journal the box still has, when it is newer than the
        box's journal and extends it (holds the box's last line); else None and the box's
        journal stays (finalise's gap prompt then decides)."""
        copy = newest_journal(self.store, owner)
        if copy is None or not self.runtime.has_journal(name):
            return None
        try:
            own = self.runtime.read_journal(name)
        except JournalCopyError as exc:
            self.out(f"journal/{name} on this box can't be read as a journal ({exc}); it is left alone.")
            return None
        here = (own.last_seq, own.last_hash)
        if copy[1]["last_seq"] <= here[0]:
            return None
        fd = checked_plain(self.store, *copy)
        if extends(fd, here) is None:
            os.close(fd)
            self.out(f"journal/{name} on this box (to entry {here[0]}) is older than the newest copy (to entry "
                     f"{copy[1]['last_seq']}), but the copy doesn't extend it, so it is left alone.")
            return None
        self.out(f"journal/{name} on this box ends at entry {here[0]}: placing the newer copy (to entry "
                 f"{copy[1]['last_seq']}), which extends it.")
        return fd

    def _swap(self, args: Args, realm_id: str, plain: int, journals: list[tuple[str, int, bool]],
              snapshot: str) -> None:
        """Stop, place, start, holding the maintenance lock throughout (root's heal starts
        nothing meanwhile). When placing fails, the containers start again only if the
        realm's old store is intact; otherwise they stay stopped, marked so (maintenance),
        and the owner is told."""
        with maintenance.held(self.paths):
            self.unit_left_failed = self._swap_held(args, realm_id, plain, journals, snapshot)

    def _swap_held(self, args: Args, realm_id: str, plain: int, journals: list[tuple[str, int, bool]],
                   snapshot: str) -> bool:
        """True when this finished an earlier restore that had left the service stopped.

        The left-stopped mark is written before anything of the old store is removed, so after
        a power cut the boot starts nothing until the restore has run again; it goes once the
        service started on what was placed."""
        earlier = maintenance.left_stopped(self.paths)
        fix = (f"Run the restore again (it works with the service stopped and places everything again): "
               f"sudo boxmunge-server identity restore {args.realm} {snapshot}")

        def mark(why: str) -> None:
            maintenance.mark_left_stopped(self.paths, "restore", why, fix, realm=args.realm,
                                          store_schema=self.readable)

        intact = True

        def before_replace() -> None:
            nonlocal intact
            mark(f"The restore of realm {args.realm} stopped while it was replacing the realm's data (the box "
                 f"restarted, for example). {STAYS_DOWN}")
            intact = False
        clear_probation_if_active(self.paths, "identity restore")   # all is asked and checked; the steps below can still fail
        try:
            self.runtime.stop()
            try:
                self.runtime.place_snapshot(realm_id, plain, before_replace)
            except PlaceError as exc:
                intact = exc.intact
                raise
            for name, fd, replace in journals:
                self.runtime.place_journal(name, fd, replace=replace)
        except BaseException as exc:
            if intact and earlier is None:
                maintenance.clear_left_stopped(self.paths, "restore")   # the old store is whole
                self.runtime.start()
                raise
            why = (f"Placing the snapshot of realm {args.realm} failed once replacing its store had begun ({exc}). "
                   f"{STAYS_DOWN}" if not intact else
                   f"Placing the snapshot of realm {args.realm} failed ({exc}), and an earlier restore of it had "
                   f"stopped half-way. {STAYS_DOWN}")
            raise self._stays_down(mark, why, fix) from exc
        mark_placed(self.store, args.realm, self.out)
        try:
            self.runtime.start()
        except IdpRuntimeError as exc:
            raise self._stays_down(mark, f"The snapshot of realm {args.realm} is in place, but the identity service "
                                         f"did not start on it ({exc}). {STAYS_DOWN}", fix) from exc
        maintenance.clear_left_stopped(self.paths, "restore")
        return earlier is not None

    def _stays_down(self, mark: Callable[[str], None], why: str, fix: str) -> Refused:
        """What the owner is told, and health too: the mark that stands gets the reason."""
        try:
            mark(why)
        except (OSError, StateError) as exc:
            self.out(f"ERROR: the reason could not be recorded, so boxmunge health names only that the restore "
                     f"stopped: {exc}")
        return Refused(why, f"Clear the cause named above first. {fix}")

    def _accept_keys(self, args: Args, view: View) -> None:
        """Records signed by keys this box doesn't trust: each key's fingerprint is shown and
        the owner types its first 8 characters (never with --yes)."""
        signers = view.untrusted()
        self.out(untrusted_notice(signers))
        stays = "Nothing was restored."
        for fingerprint, _box in sorted(signers):
            if args.yes:
                raise Refused(f"Off-box records are signed by key {fingerprint}, which this box doesn't trust. "
                              f"Accepting it needs the owner at the terminal, so --yes stops here. {stays}",
                              f"Run the restore again without --yes: {USAGE}")
            typed = self.ask(f"Type the first 8 characters of {fingerprint} after SHA256: to use records signed "
                             f"by it: ")
            if typed is None or typed.strip() != fingerprint_prefix(fingerprint):
                raise Refused(f"Key {fingerprint} wasn't accepted. {stays}",
                              "Compare the fingerprint with your recovery notes, then run the restore again, or "
                              "put back the previous box's signing key and record first.")

    def run(self, args: Args) -> int:
        """Read and check everything, ask every question that doesn't depend on the work, then
        hold the store lock for the work (the shipping tick skips meanwhile and records it)."""
        stopped = self._left_stopped(args.realm)
        entry = self._check_realm(args.realm, stopped)
        view = survey(self.store, self.offbox, self.sealer, args.realm)
        for warning in view.warnings:
            self.out(f"WARNING: {warning}")
        if view.untrusted():
            self._accept_keys(args, view)
        records = candidates(self.store, view, args.realm)
        if args.snapshot is None and not args.pre_upgrade:
            self.out(f"Snapshots of realm {args.realm} (newest first):")
            for text in listing(records) or ["  none"]:
                self.out(text)
            raise Refused("Name the snapshot to restore, or --pre-upgrade.", USAGE)
        self.readable = (stopped["store_schema"] if stopped is not None
                         else self.idp.call("health", {})["store_schema"])
        record, passed = pick_snapshot(records, args.realm, args.snapshot, self.readable, args.incident_cut)
        for text in passed:
            self.out(text)
        members = members_of(self.paths, args.realm, entry)
        head, behind = self._head(args, view)
        self._check_instance_head(view)
        self._confirm(args, record, members)
        with self.store.lock(LOCK_WAIT, "identity restore"):
            for rel in apply(self.store, self.offbox, view, args.realm):
                self.out(f"Fetched {rel} from the off-box copy.")
            if stopped is None:
                self._flush(args)
            return self._restore(args, view, record, members, head, behind)

    def _restore(self, args: Args, view: View, record: dict, members, head: dict | None,
                 behind: dict | None) -> int:
        """The restore, then, once its realm lock is let go, the unit a boot left failed while
        the restore was unfinished (its start may recreate containers: never mid-finalise)."""
        try:
            code = self._restore_locked(args, view, record, members, head, behind)
        except BaseException:
            if self.unit_left_failed:
                try:
                    self._resume_unit()
                except IdpRuntimeError as exc:
                    self.out(f"ERROR: {exc}")
            raise
        if self.unit_left_failed:
            self._resume_unit()
        return code

    def _resume_unit(self) -> None:
        line = self.runtime.resume_unit()
        if line:
            self.out(line)

    def _restore_locked(self, args: Args, view: View, record: dict, members, head: dict | None,
                        behind: dict | None) -> int:
        with realm_lock(self.paths, args.realm, "identity restore"):
            journal_placed, instance = self._place(args, view, record)
            status = wait_for_realm(self.idp, args.realm, self.runtime.revive)
            if status["state"] not in ("awaiting_finalise", SET_ASIDE):
                raise Refused(f"Realm {args.realm} is {status['state']} after the snapshot was placed, not "
                              f"awaiting finalise.", "Check boxmunge health; report it if the realm is ready.")
            result, accepted = self._finalise(args, journal_placed, instance, head, behind, record["file"],
                                              set_aside=status["state"] == SET_ASIDE)
            self.notice(f"Realm {args.realm} was restored from snapshot {record['file']} by the owner.")
            self.out(f"Finalised realm {args.realm}: {JOURNAL_WORDS[result['journal']]}, "
                     f"{result['journal_entries_replayed']} entries replayed, {result['sessions_ended']} sessions ended, "
                     f"{result['secrets_invalidated']} secrets invalidated.")
            self._settle_instance_loss(gone_on=instance is None or INSTANCE_HEAD in accepted)
            for text in baseline(self.store, view, args.realm):
                self.out(text)
            after = AfterFinalise(self.paths, self.idp, args.realm, result["revision"], _read_image(self.paths))
            try:
                if not members:
                    self.out(f"No project is deployed with realm {args.realm}; its clients come back with "
                             f"their next deploy.")
                else:
                    if result["configuration"] == "journal" and result["brand_assets_missing"]:
                        after.put_images(members, only=result["brand_assets_missing"])
                    after.reapply(members, result["configuration"] == "requires_apply")
                after.rebuild_entry()
            except (RestoreError, IdentityRefusal, realms.RealmsFileError) as exc:
                for text in after.lines:
                    self.out(text)
                raise Refused(f"Realm {args.realm} was finalised and serves again, but restoring its "
                              f"configuration stopped: {exc}",
                              f"Run: sudo boxmunge-server identity reconcile {args.realm}. Then sign in to the "
                              f"app of each member project ({', '.join(m.project for m in members)}), and where that "
                              f"fails run boxmunge identity rotate-secret <project> and the redeploy it prints, or "
                              f"only a deploy where it finds no client. boxmunge health names this restore as possibly unfinished until you then remove "
                              f"{self.store.root.path / file_name(args.realm)} as root.") from exc
        for text in after.lines:
            self.out(text)
        failures = list(after.failures)
        self._next_steps(members, after.minted)
        self._summary(args.realm, result)
        for problem in failures:
            self.out(f"ERROR: {problem}")
        # Last: until here a stop could leave an app without its new secret, or its owner untold.
        for text in forget(self.store, args.realm):
            self.out(text)
        return 1 if failures else 0

    def _next_steps(self, members, minted: list[tuple[str, bool]]) -> None:
        """Containers read identity.env when they are created, so each member's OIDC service
        needs recreating. Starting project containers is deploy's job (with its start checks),
        so the restore names the step rather than doing it."""
        for member in members:
            oidc = member.block["oidc"]
            if oidc is None:
                continue
            if (member.project, False) in minted:
                self.out(f"Next: recreate {member.project}'s {oidc['service']} so it reads its new secret; its "
                         f"OIDC login fails until then. Run: boxmunge prod-deploy {member.project} --redeploy")
            if (member.project, True) in minted:
                self.out(f"Next: stage {member.project} again so staging reads its new secret.")

    def _summary(self, realm: str, result: dict) -> None:
        joined, added = result["users_joined_after_snapshot"], result["passkeys_added_after_snapshot"]
        if joined:
            self.out(f"{joined} people joined after this snapshot and must be invited again.")
        if added:
            self.out(f"{added} passkeys were added after this snapshot and must be added again.")
        if result["realm_admins_signable"] == 0:
            self.out(f"Realm {realm} has no admin who can sign in. Invite one: boxmunge identity invite {realm} "
                     f"--realm-admin")


def _read_image(paths) -> Callable[[str, str], bytes]:
    from boxmunge.identity.release_source import load_release
    return lambda project, rel: load_release(paths, project, False).read_image(project, rel)


def _ask_tty(prompt: str) -> str | None:
    from boxmunge.commands.confirm import ask
    return ask("identity restore", prompt.removesuffix(": "), retry=f"run it in an interactive SSH session: {USAGE}")


def main(argv: list[str] | None = None) -> int:
    from boxmunge.commands.identity_ensure import admin_client
    from boxmunge.config import ConfigError
    from boxmunge.identity.backup_store import AgeCipher
    from boxmunge.identity.idp_runtime import HostRuntime
    from boxmunge.identity.notices import deliver
    from boxmunge.identity.offbox import from_config
    from boxmunge.paths import BoxPaths
    try:
        args = parse(sys.argv[1:] if argv is None else argv)
        if os.geteuid() != 0 or os.environ.get("SUDO_USER") == "deploy":
            raise Refused("identity restore is the owner's step and runs as root.", USAGE)
        paths = BoxPaths()
        who = "operator:ssh" if os.environ.get("SUDO_USER") else "operator:supervisor"
        restore = Restore(paths, admin_client(who), HostRuntime(paths), Store(paths, AgeCipher(paths)),
                          from_config(paths), Sealer(paths), _ask_tty,
                          lambda text: deliver(paths, who, None, [text]))
        return restore.run(args)
    except (Refused, SourceRefused, RestoreError, IdpRuntimeError, IdentityRefusal, ProvisionRefused,
            OffboxError, SealRefused, BackupsBusy, RootDirError, ConfigError, realms.RealmsFileError,
            StateError, RootLockDirError, UpgradeStateError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 65


if __name__ == "__main__":
    sys.exit(main())
