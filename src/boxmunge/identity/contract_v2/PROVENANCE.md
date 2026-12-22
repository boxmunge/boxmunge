# Provenance of this vendored contract

`CONTRACT.md`, `schemas/` and `vectors/` are a copy of `contract/v2/` from the identity service
repository (niobiumm), taken with `git archive` at:

- tag: `contract-v2.1`
- tag object: `4e88024592a532655328955b8df88d54197c1397`
- commit: `d6395348de644ca44fadd86b5b8034c93272b00e`
- `CONTRACT.md` sha256: `ebd52be55fd184549a03ed22536687690621cee425c113217a6b5cfd9792443c`

**Renamed in place, pending re-vendoring.** The identity service was renamed to niobiumm
before boxmunge 0.14.0. Until the identity repository tags its rename-only contract version
(for example `contract-v2.2`), this copy has the rename map applied by hand: the product name, the schema
`$id` host `niobiumm.example`, the `niobiumm.contract` image label and the `nbmiv_` invite fragment.
Nothing else changed. `CONTRACT.md` is now sha256 `6c41e0f470ea09615bcd0b5bae55a1e4677f5778e23aeec7b228ab4b729c2405`. Replace the
whole tree with the rename-only tag's `contract/v2/`, then update this file and
`tests/identity/contract_v2_tag_manifest.json` from that tag.

Contract 2.1 is an erratum to contract 2: it changes no schema, and `health.contract` and the
image label `niobiumm.contract` are `2`. The tag was checked to resolve to that commit before
copying. Do not edit these files here: a change to the contract is a new tagged version,
vendored the same way. `tests/identity/test_contract_vendored.py` pins every file's sha256.
