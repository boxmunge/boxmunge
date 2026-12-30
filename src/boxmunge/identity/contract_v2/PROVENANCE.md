# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.12` (not made yet: re-pin this line, the tag object and the commit once it is)
- tag object: none yet
- commit: `788ea72929f4cc8fb27be327eb8c9b2d57854034`
- `CONTRACT.md` sha256: `be5117030b6878ca69c3cd0348cb4646709a767e033c4c1b922886a120f4ab60`

The copy is byte-identical to that commit, and every file was checked against the identity
repository's `contract/FROZEN.sha256` before copying.

Contract 2.4 adds `taken_seq` to `export.snapshot`'s result (where the copy sits in the journal),
`instance_journal_head` to `realm.tombstone`'s, and the optional `expected_instance_head` to
`restore.finalise`. A cut needs a snapshot taken at or before it. While `admin` finishes its
start-up work after binding its socket, every realm is `starting`, `health` has the instance
warning `admin_starting`, and ops that need the stores are refused with the code `admin_starting`.
Contract 2.5 adds the realm warning `store_unsettled`: `admin` could not check that one realm's
store, so the realm is `starting` by itself and its ops are refused with `admin_starting` until a
check succeeds.
Contracts 2.6 to 2.8 add the realm state `start_up_failed` and the op `realm.retry_start_up`,
`starting_reason` in `realm.status` and `realm.list`, the error codes `snapshot_changed`,
`store_settling`, `store_too_large` and `export_too_slow`, and warnings for a store that can't be
read or exported well and for a refused `admin` run directory.
Contract 2.9 changes no schema: it says when an interrupted `restore.finalise` goes on, asks again
or is ended, and changes `front`'s limits and the enrolment page.
Contract 2.10 changes no schema either: a store's `-wal` and `-shm` files stay in place and belong to
`admin`, `front` answers 503 for a realm until `admin` has opened its store, and `admin` folds changes
into the main file when it stops.
Contract 2.11 changes no schema: it changes how many gate checks `front` works on at once per address,
so that a page with many gated files loads in one go.
Contract 2.12 adds the realm warning `intent_unreadable` (a realm's record of an operation in
progress can't be read, so `front` refuses the whole realm), names the operation in `intent_open`,
reports both while a realm is `starting`, and has `realm.tombstone` stop serving the realm before
it is recorded.
The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
