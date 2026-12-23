# SPDX-License-Identifier: Apache-2.0
"""Re-baselining the off-box identity records: what this box last wrote.

The shipping tick overwrites `latest.jsonl` and `head.json` off-box only
while they are the ones this box last wrote (state.json's offbox_latest and
offbox_head). A rebuilt box, or one restored from an older image, has lost
or rolled back that record, so every ship would go under its own name with
an error. Two steps adopt the checked off-box records as this box's own:
the end of a successful `identity restore` (the records it validated), and
the owner's `identity offbox-adopt <realm>`, which asks for the typed realm
name. The upload ledger is never touched: a rebuilt box still deletes only
what it uploaded itself.
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity.backup_state import LOCK_WAIT, STATE, empty_state
from boxmunge.identity.backup_store import INSTANCE, Store
from boxmunge.identity.restore_source import View


def baseline(store: Store, view: View, realm: str) -> list[str]:
    """Adopt `view`'s checked records as this box's last write. The caller holds store.lock."""
    state = store.read_json(STATE, empty_state())
    lines = []
    for owner, opened in sorted(view.journals.items()):
        record = opened.record
        state["offbox_latest"][owner] = {"last_seq": record["last_seq"], "last_hash": record["last_hash"],
                                         **opened.payload}
        lines.append(f"Adopted the off-box {'instance' if owner == INSTANCE else owner} journal copy "
                     f"(to entry {record['last_seq']}) as this box's own.")
    if view.head is not None:
        state["offbox_head"][realm] = {"seq": view.head.record["seq"], "hash": view.head.record["hash"]}
        lines.append(f"Adopted the off-box journal head of realm {realm} (entry {view.head.record['seq']}) as "
                     f"this box's own.")
    if view.instance_head is not None:
        off = view.instance_head.record
        store.raise_instance_head(off["seq"], off["hash"], off["at"])
        state["offbox_head"][INSTANCE] = {"seq": off["seq"], "hash": off["hash"]}
        lines.append(f"Adopted the off-box instance journal head (entry {off['seq']}) as this box's own.")
    store.write_json(STATE, state)
    return lines


def _describe(state: dict, view: View, realm: str) -> list[str]:
    out = []
    for owner, opened in sorted(view.journals.items()):
        mine = state["offbox_latest"].get(owner)
        out.append(f"  {'instance' if owner == INSTANCE else owner} journal: off-box to entry "
                   f"{opened.record['last_seq']}; this box last wrote "
                   f"{'entry ' + str(mine['last_seq']) if mine else 'none'}.")
    for owner, label, head in ((realm, "journal head", view.head), (INSTANCE, "instance journal head",
                                                                    view.instance_head)):
        if head is not None:
            mine = state["offbox_head"].get(owner)
            out.append(f"  {label}: off-box entry {head.record['seq']}; this box last wrote "
                       f"{'entry ' + str(mine['seq']) if mine else 'none'}.")
    return out


def adopt(store: Store, offbox, sealer, realm: str, ask: Callable[[str], str],
          out: Callable[[str], None] = print) -> list[str]:
    """`identity offbox-adopt <realm>`: check the realm's (and the instance journal's)
    off-box records, show them against this box's, and adopt them once the owner
    types the realm name. Raises AdoptRefused, SealRefused, OffboxError, BackupsBusy."""
    from boxmunge.identity.offbox_seal import fingerprint_prefix, untrusted_notice
    from boxmunge.identity.restore_source import survey
    if not offbox.configured:
        raise AdoptRefused("No off-box destination is configured (backup_remote), so there is nothing to adopt.",
                           "Set backup_remote in boxmunge.yml first.")
    view = survey(store, offbox, sealer, realm, snapshots=False)          # read-only: no lock while asking
    if view.head is None and view.instance_head is None and not view.journals:
        raise AdoptRefused(f"The off-box store holds no journal head or journal copy for realm {realm}.",
                           "Nothing to adopt; the next shipping tick writes them.")
    out(f"Off-box identity records of realm {realm}, checked against their signatures:")
    for text in _describe(store.read_json(STATE, empty_state()), view, realm):
        out(text)
    if view.untrusted():
        out(untrusted_notice(view.untrusted()))
        for fingerprint, _box in sorted(view.untrusted()):
            typed = ask(f"Type the first 8 characters of {fingerprint} after SHA256: to accept that key: ")
            if typed.strip() != fingerprint_prefix(fingerprint):
                raise AdoptRefused(f"Key {fingerprint} wasn't accepted. Nothing was adopted.",
                                   "Compare the fingerprint with your recovery notes, then run offbox-adopt again.")
    out("Adopting them makes this box overwrite them from now on, as its own.")
    typed = ask(f"Type the realm name ({realm}) to adopt these off-box records: ")
    if typed.strip() != realm:
        raise AdoptRefused(f"The typed name {typed.strip()!r} is not {realm}. Nothing was adopted.",
                           f"Run offbox-adopt again and type {realm} exactly.")
    with store.lock(LOCK_WAIT, "identity offbox-adopt"):
        again = survey(store, offbox, sealer, realm, snapshots=False)
        if _shown(again) != _shown(view):
            raise AdoptRefused(f"The off-box records of realm {realm} changed while you were confirming. "
                               f"Nothing was adopted.", "Run offbox-adopt again and check what it shows.")
        return baseline(store, again, realm)


def _shown(view: View) -> tuple:
    return (view.head and view.head.record, view.instance_head and view.instance_head.record,
            sorted((o, j.record, j.payload) for o, j in view.journals.items()))


class AdoptRefused(Exception):
    def __init__(self, message: str, fix: str):
        self.message, self.fix = message, fix
        super().__init__(f"{message} Fix: {fix}")
