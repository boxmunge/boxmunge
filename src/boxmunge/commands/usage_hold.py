# SPDX-License-Identifier: Apache-2.0
"""Usage text for `hold` (preservation holds), kept beside the usage table."""

HOLD_USAGE = {"hold": """\
Usage: boxmunge hold start <reason...> [--project <name>] [--sources <list>]
       boxmunge hold list [--json]
       boxmunge hold renew <id>
       boxmunge hold end <id> [--yes]

Operator only (as root: sudo boxmunge-server hold ...; never the deploy shell).
A preservation hold keeps logs from boxmunge's age-based pruning while it is
open (OPERATIONS.md, "Preservation holds"); size and count caps still apply.
start: the reason is plain text (at most 300 characters; no personal data).
Box-wide unless --project. --sources is a comma-separated list of journal,
crowdsec, fail2ban, audit, boxlogs, containers, caddy, offsite (default: all a
hold can keep; a project hold keeps only containers (its container log lines,
from age-based scrubbing), caddy (its domains' lines) and offsite; recreating
or removing a container deletes its log, held or not). renew restarts its 90-day clock. end asks Proceed?
[y/N] (--yes answers): pruning resumes at the next retention run. Each start,
renewal and end is recorded in the audit log."""}
