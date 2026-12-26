# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.9` (also the `m10` milestone tag)
- tag object: `67aa9af77890d54ea030653255dff881e2f96353`
- commit: `109e40b79c67e9027c2985354236d47798718f33`
- `CONTRACT.md` sha256: `606c1717368caba09213e5052b340708cab1ff84e37a98a23f70808f5900a6b7`

The copy is byte-identical to the tag, and every file was checked against the identity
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
The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
