# SPDX-License-Identifier: Apache-2.0
"""access approve | verify | import-keys | render: the supervisor's steps. They run as root
and are not in deploy's sudo rule."""
from __future__ import annotations

from boxmunge.access import approving, granting, keys_file, migration, repair, store
from boxmunge.commands.argv import parse_args
from boxmunge.commands.confirm import ask
from boxmunge.fs_walk import running_as_root

COMMAND = "access"
WORD = "approve"
_VIA = approving.Approver("supervisor")


def _root_only(verb: str) -> None:
    if not running_as_root():
        raise PermissionError(f"access {verb} is the supervisor account's step. Run there: "
                              f"sudo boxmunge-server access {verb}")


def approve(args: list[str], paths) -> str | None:
    parsed = parse_args(COMMAND, args, flags={"--deny"}, min_positional=1, max_positional=1)
    _root_only("approve")
    approving.settle(paths)
    shown = approving.show(paths, parsed.positional[0])
    print(f"Request {shown.request.id}")
    for name, value in shown.lines:
        print(f"  {name + ':':<17}{value}")
    if parsed.has("--deny"):
        approving.deny(paths, shown.request.id, _VIA)
        print("Denied. Nothing was changed.")
        return None
    if shown.refusal:
        return f"This cannot be approved now. {shown.refusal}"
    print("Text in quotation marks was chosen by a key holder.")
    if ask("access approve", f"Type {WORD} to make this change",
           retry=f"run it at a terminal: {approving.APPROVE_COMMAND} {shown.request.id}") != WORD:
        return "Not approved. Nothing was changed, and the request still waits."
    _, problem = approving.approve(paths, shown.request.id, _VIA, hash=shown.hash, revision=shown.revision)
    print("Approved. The change is made.")
    return problem


def verify(args: list[str], paths) -> str | None:
    parsed = parse_args(COMMAND, args, flags={"--repair"})
    _root_only("verify")
    if parsed.has("--repair"):
        return None if repair.run(paths) else "The file still needs the repair."
    if problem := store.problem(paths):
        return problem
    print("The access file and its record of revocations are sound.")
    return None


def import_keys(args: list[str], paths) -> str | None:
    parse_args(COMMAND, args, max_positional=0)
    _root_only("import-keys")
    if not store.migrated(paths):
        return "this box has not moved to the access file yet. The next upgrade imports these keys itself."
    print("\n".join(granting.recorded_import(paths, migration.import_owner_keys)))
    return None


def render(args: list[str], paths) -> str | None:
    parse_args(COMMAND, args, max_positional=0)
    _root_only("render")
    keys_file.refresh(paths)
    print("The SSH keys of deploy are written from the access file.")
    return None


VERBS = {"approve": approve, "verify": verify, "import-keys": import_keys, "render": render}
