# Provenance of this vendored contract

`CONTRACT.md` and `schemas/` are a byte-identical copy of `contract/v1/` from the
identity service repository (tungstenn-ng), taken with `git archive` at:

- tag: `contract-v1`
- tag object: `d321509449654f78e8c4ed9f2cdfdb4a37279ac6`
- commit: `fafa52446e88542004efcd34f72579a32bd827de`

The tag was checked to resolve to that commit before copying. Do not edit these
files here: a change to the contract is a new tagged version, vendored the same
way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
