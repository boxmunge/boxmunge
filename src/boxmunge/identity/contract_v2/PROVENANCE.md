# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: contract-v2.4 (provisional, not tagged yet)
- commit: `b0558ee6411387805c6fc9f732d4211ea61fae6f`
- `CONTRACT.md` sha256: `e54b94d427b6f7115fe93f454f09eb65aa17f9e29a04f703b03c7b21859216c0`

This copy is provisional: it is replaced by the tagged one, with its tag object named here, once
contract 2.4 is tagged. It is byte-identical to the commit, and every file was checked against
that commit's `contract/FROZEN.sha256` before copying.

Contract 2.4 adds `taken_seq` to `export.snapshot`'s result (where the copy sits in the journal),
`instance_journal_head` to `realm.tombstone`'s, and the optional `expected_instance_head` to
`restore.finalise`. A cut needs a snapshot taken at or before it. While `admin` finishes its
start-up work after binding its socket, every realm is `starting`, `health` has the instance
warning `admin_starting`, and ops that need the stores are refused with the code `admin_starting`.
The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
