# SPDX-License-Identifier: Apache-2.0
"""Writing files CrowdSec reads: atomically, only when they would change."""
from __future__ import annotations

import os
from pathlib import Path


def sync_file(path: Path, text: str | None) -> bool:
    """Make `path` hold `text` (mode 0644, via a temp file in the same
    directory and os.replace, so a reader never sees half a file; a symlink
    there is replaced, not followed), or remove it when `text` is None.
    True when the file changed. The parent directory must exist."""
    if text is None:
        if not path.exists() and not path.is_symlink():
            return False
        path.unlink()
        return True
    if not path.is_symlink() and path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True
