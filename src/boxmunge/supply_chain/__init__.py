# SPDX-License-Identifier: Apache-2.0
"""Supply chain trust: every registry image a box runs is identified by an
approved digest.

The package holds image references in canonical form (refs), the registry
probe that reads a tag's current digest without pulling (registry_probe),
and, built on those, the per-target ledger of approved and seen digests,
the cooldown, the operator's decisions and the start check. The design is
docs/superpowers/specs/2026-05-17-supply-chain-trust-design.md (its
2026-11-29 decisions block is binding).
"""
