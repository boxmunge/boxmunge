# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.5` (also the `m6.1` milestone tag)
- tag object: `f2e1a90f8666008b13b13c66b0485461f392cdb5`
- commit: `ea1695bc76e6b26e95bf443f751440f6823dc952`
- `CONTRACT.md` sha256: `a9899e2c99da39bc2e58c331e04c73d09b5f2f1ecca0b689584f1df3ac6b195f`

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
The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
