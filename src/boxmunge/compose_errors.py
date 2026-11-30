# SPDX-License-Identifier: Apache-2.0
"""The overlay generator's error, apart so its helpers can raise it."""
from __future__ import annotations


class ComposeError(ValueError):
    """Raised when a compose document is structurally invalid for boxmunge use."""


class LedgerMismatch(ComposeError):
    """The supply-chain ledger's digests are not this release's: a deploy of
    the release records its own (compose.render_compose_override names it)."""
