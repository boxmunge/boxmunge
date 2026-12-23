# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.3` (also the `m5` milestone tag)
- tag object: `d9fbed247836cabf54cb79deeb12920f31c5af30`
- commit: `f27fa935f7a0c2fd1a94fb56dd05461758ac15ee`
- `CONTRACT.md` sha256: `89d73a86ee2a8c9ebed2bd2dfd8807362f078ef952f42a2d438238458382767e`

The copy is byte-identical to the tag, and every file was checked against the identity
repository's `contract/FROZEN.sha256` before copying.

Contract 2.3 adds a journal quota per realm (`spec.limits.journal_quota_mib`), four health
warnings, what `journal.export` reports about each realm's flush, and a wider rule for text with
nothing visible. The image label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
