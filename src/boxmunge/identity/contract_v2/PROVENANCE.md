# Provenance of this vendored contract

`CONTRACT.md`, `schemas/` and `vectors/` are a byte-identical copy of `contract/v2/` from the
identity service repository (tungstenn-ng), taken with `git archive` at:

- tag: `contract-v2.1`
- tag object: `4e88024592a532655328955b8df88d54197c1397`
- commit: `d6395348de644ca44fadd86b5b8034c93272b00e`
- `CONTRACT.md` sha256: `ebd52be55fd184549a03ed22536687690621cee425c113217a6b5cfd9792443c`

Contract 2.1 is an erratum to contract 2: it changes no schema, and `health.contract` and the
image label `tungstenn.contract` are `2`. The tag was checked to resolve to that commit before
copying. Do not edit these files here: a change to the contract is a new tagged version,
vendored the same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
