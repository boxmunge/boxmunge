# Provenance of this vendored contract

`CONTRACT.md`, `resource-budget.json`, `resource-budget.schema.json`, `schemas/` and `vectors/` are a
copy of `contract/v2/` from the identity service repository (niobiumm), taken at:

- tag: `contract-v2.2` (also the `m4` milestone tag)
- tag object: `67610731f81d4e1a573deca381734709baa7756c`
- commit: `e80f84b1113d609f095a9fc64de4449886dbcd21`
- `CONTRACT.md` sha256: `3d840c7745f7f1860be0c50e6e4768023861adf379e7e8264d98e56b1d317cad`

The copy is byte-identical to the tag, and every file was checked against the identity
repository's `contract/FROZEN.sha256` before copying.

Contract 2.2 is the niobiumm rename plus the per-role resource budget
(`resource-budget.json`, CONTRACT.md section 2.5), with no semantic change from 2.1. The image
label `niobiumm.contract` and `health.contract` stay `2`.

Do not edit these files here: a change to the contract is a new tagged version, vendored the
same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
