# SPDX-License-Identifier: Apache-2.0
"""Age bounds on the box's own logs, from `logging.max_age` (retention_config).

`_retention-apply` (root, the daily boxmunge-log-retention timer and every
`upgrade --apply`) runs apply.run: for each source it compares what is
installed with what the setting asks for, writes only what differs, restarts
or reloads a service only when its configuration changed, then rotates and
prunes. Unset, it removes what an earlier run wrote and touches nothing else.

The guarantee (horizon.Horizon) is a hard ceiling: at each daily run every
record older than max_age minus one day is removed, so none lives past
max_age. Sources kept in whole files lose a file once its oldest record
passes that point; each run first rotates any active file whose oldest record
is over a day old, so a file spans about a day and at most a day of younger
records goes with it.

Sources: journald (journald.py), CrowdSec's database and its own log files
(crowdsec_db.py, text_logs.py), fail2ban's log (text_logs.py), auditd
(auditd.py) and boxmunge.log's archives (boxmunge_logs.py). Caddy's and the
containers' json-file logs are a later step.
"""
