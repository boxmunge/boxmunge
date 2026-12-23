# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.4` (also the `m6` milestone tag)
- tag object: `02531a9a5c77f9bccb1f7d46b0ac1b5d52e31dbb`
- commit: `a2ccc12d4601f4e8b701e6884603998868a2d538`
- `CONTRACT.md` sha256: `afdbac292d760a4d70447166c589bb9ec887ac280014d337948583d495acc2bc`

The copy is byte-identical to the tag, and every file was checked against the identity
repository's `contract/FROZEN.sha256` before copying.

Contract 2.4 adds `taken_seq` to `export.snapshot`'s result (where the copy sits in the journal),
`instance_journal_head` to `realm.tombstone`'s, and the optional `expected_instance_head` to
`restore.finalise`. A cut needs a snapshot taken at or before it. While `admin` finishes its
start-up work after binding its socket, every realm is `starting`, `health` has the instance
warning `admin_starting`, and ops that need the stores are refused with the code `admin_starting`.
The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
