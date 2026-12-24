#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"
new_root a
export TRACE="$BOXMUNGE_ROOT/migration-trace"
for slot in a b; do
    cat > "$BOXMUNGE_ROOT/env-$slot/bin/python" <<'MOCK'
#!/bin/sh
printf '%s\n' "$0 $*" >> "$TRACE"
exit "${MIGRATION_RC:-0}"
MOCK
    chmod +x "$BOXMUNGE_ROOT/env-$slot/bin/python"
done
if FROM_UPGRADE_SHIM=1 MIGRATION_RC=19 bash "$REPO_DIR/bootstrap/plugin-access.sh" && [[ ! -e "$TRACE" ]]; then
    pass 'an upgrade leaves the access file to upgrade --apply'
else fail 'an upgrade leaves the access file to upgrade --apply'; fi
if bash "$REPO_DIR/bootstrap/plugin-access.sh"; then
    pass 'a fresh install makes the access file'
else fail 'a fresh install makes the access file'; fi
if grep -qF -- "env-active/bin/python -I -m boxmunge.access.migration $BOXMUNGE_ROOT" "$TRACE"; then
    pass 'it uses the installed release and isolated Python'
else fail 'it uses the installed release and isolated Python'; fi
if MIGRATION_RC=19 bash "$REPO_DIR/bootstrap/plugin-access.sh"; then
    fail 'a failure aborts the installation'
else pass 'a failure aborts the installation'; fi
if python3 - "$REPO_DIR/install.sh" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
assert text.index('bootstrap/audit-seal.sh"') < text.index('bootstrap/plugin-access.sh"') < text.index('bootstrap/systemd-units.sh"')
PY
then pass 'it follows audit setup and precedes unit activation'
else fail 'it follows audit setup and precedes unit activation'; fi
drop_root
finish
