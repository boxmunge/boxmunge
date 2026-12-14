#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"
new_root a
mkdir -p "$BOXMUNGE_ROOT/env-b/bin"
export TRACE="$BOXMUNGE_ROOT/migration-trace"
cat > "$BOXMUNGE_ROOT/env-b/bin/python" <<'MOCK'
#!/bin/sh
printf '%s\n' "$*" >> "$TRACE"
exit "${MIGRATION_RC:-0}"
MOCK
chmod +x "$BOXMUNGE_ROOT/env-b/bin/python"
if BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 bash "$REPO_DIR/bootstrap/plugin-access.sh"; then
    pass 'standby migration runs before the swap'
else fail 'standby migration runs before the swap'; fi
if [[ -f "$TRACE" ]] && grep -q -- '-I -m boxmunge.plugin_grant_migration' "$TRACE"; then
    pass 'migration uses isolated release Python'
else fail 'migration uses isolated release Python'; fi
if BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 MIGRATION_RC=19 bash "$REPO_DIR/bootstrap/plugin-access.sh"; then
    fail 'migration failure aborts installation'
else pass 'migration failure aborts installation'; fi
if python3 - "$REPO_DIR/install.sh" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
assert text.index('bootstrap/audit-seal.sh"') < text.index('bootstrap/plugin-access.sh"') < text.index('bootstrap/systemd-units.sh"')
PY
then pass 'migration follows audit setup and precedes unit activation'
else fail 'migration follows audit setup and precedes unit activation'; fi
drop_root
finish
