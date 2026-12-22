# SPDX-License-Identifier: Apache-2.0
"""Whether bootstrap/journald-caps.sh may cap the journal at 64 MB.

    <venv>/bin/python -I -m boxmunge.journal_cap_gate [<boxmunge root>]

Prints one line and exits 0 when the cap must NOT apply: `logging.max_age`
is set (the retention drop-in and its daily run own the journal's age, and a
cap would cut history below it) or a preservation hold is open (a hold keeps
what it covers). Prints nothing and exits 0 when the cap may apply. A
config or holds record that cannot be read exits 1 with the reason: the cap
is then not applied, never applied on a guess.
"""
from __future__ import annotations

import sys
from pathlib import Path

from boxmunge.config import ConfigError
from boxmunge.holds.api import HoldSet, HoldStateError
from boxmunge.log_bounds.apply import setting
from boxmunge.paths import DEFAULT_ROOT, BoxPaths


def reason(paths: BoxPaths) -> str | None:
    """Why the cap does not apply, or None. Raises ConfigError, HoldStateError, OSError."""
    if setting(paths, alert=False) is not None:
        return "logging.max_age is set in boxmunge.yml"
    holds = HoldSet.load(paths).holds
    if holds:
        return f"a preservation hold is open ({', '.join(h.id for h in holds)})"
    return None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print("Usage: python -I -m boxmunge.journal_cap_gate [<boxmunge root>]", file=sys.stderr)
        return 2
    paths = BoxPaths(Path(args[0]) if args else DEFAULT_ROOT)
    try:
        why = reason(paths)
    except (ConfigError, HoldStateError, OSError) as e:
        print(f"ERROR: cannot tell whether journald may be capped ({e}); left as it is",
              file=sys.stderr)
        return 1
    if why:
        print(why)
    return 0


if __name__ == "__main__":
    sys.exit(main())
