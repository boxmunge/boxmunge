# SPDX-License-Identifier: Apache-2.0
"""Usage text for `retention-apply`, kept beside the usage table."""

RETENTION_APPLY_USAGE = {"retention-apply": """\
Usage: boxmunge retention-apply [--dry-run] [--purge-now [--yes]]

Operator only (as root): bound the box's logs by logging.max_age (OPERATIONS.md,
"Retention settings"). A log file goes once its newest line is past the limit;
one spanning it is kept and listed with the day it becomes removable. Caddy's
and the containers' json-file logs are bounded line by line: lines past the
limit are blanked in place (spaces, same size), a rotated segment entirely past
it is removed. Writes and restarts only what changed; unset, reverts. --dry-run
shows what a run would do and changes nothing. --purge-now removes, once, every
file holding a line past the limit, younger lines included (json-file logs
excepted): it lists them, asks Proceed? [y/N] (--yes answers) and is audited;
with --dry-run it only lists them. The daily timer and upgrade --apply never
purge. Exit 1 if a source was not bounded."""}
