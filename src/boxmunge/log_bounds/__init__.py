# SPDX-License-Identifier: Apache-2.0
"""Age bounds on the box's own logs, from `logging.max_age` (retention_config).

`retention-apply` (root, the daily boxmunge-log-retention timer and every
`upgrade --apply`) runs apply.run: for each source it compares what is
installed with what the setting asks for, writes only what differs, restarts
or reloads a service only when its configuration changed, then rotates and
prunes. Unset, it removes what an earlier run wrote and touches nothing else.

Each daily run judges logs against max_age minus one day (horizon.py). Logs are kept in whole files: by default a file goes
once its NEWEST record passes that point, so a file spanning it is kept and
its older lines linger (listed as kept, removable on a date) until it ages
out; `--purge-now`, one-shot and confirmed, removes such files too. Each run
first rotates any active file whose oldest record is over a day old, so in
steady state a file spans about a day and lines linger about a day.

Sources: journald (journald.py), CrowdSec's database and its own log files
(crowdsec_db.py, text_logs.py), fail2ban's log (text_logs.py), auditd
(auditd.py), boxmunge.log's archives (boxmunge_logs.py), and Caddy's and the
containers' json-file logs (docker_json.py), whose lines past the limit are
blanked in place (scrub.py), since dockerd cannot be made to rotate by time.

A source kept by a preservation hold (boxmunge.holds) is neither pruned nor
rotated, and its service's own age deletion is switched off (holding.py,
hold_apply.py); a holds record that cannot be read refuses the whole run.
"""
