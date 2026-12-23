# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: contract-v2.4 (provisional, not tagged yet)
- commit: `52f061a89b167934a72a90ef84c6bfab285b6ff6`
- `CONTRACT.md` sha256: `0a8570d5d634456d92de55d82849b4a1a80e66a6b2c2454447a4a932087a112c`

This copy is provisional: it is replaced by the tagged one, with its tag object named here, once
contract 2.4 is tagged. It is byte-identical to the commit, and every file was checked against
that commit's `contract/FROZEN.sha256` before copying.

Contract 2.4 adds `taken_seq` to `export.snapshot`'s result (where the copy sits in the journal),
`instance_journal_head` to `realm.tombstone`'s, and the optional `expected_instance_head` to
`restore.finalise`. A cut needs a snapshot taken at or before it. The image label
`niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
