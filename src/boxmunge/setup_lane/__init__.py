# SPDX-License-Identifier: Apache-2.0
"""The setup lane: recommended setup actions without sudo.

The dashboard asks; root does. boxmunge-setupd (root, socket-activated,
systemd/boxmunge-setupd.{socket,service}) serves a CLOSED set of typed
operations (operations.OPERATIONS), each a named handler with a strict
request schema: no generic file write, no command passthrough. Its socket
is root:root 0600 in a root 0700 directory, and the helper also refuses a
peer that is not the apid worker's own systemd unit (peer.py), so only the
apid worker reaches it. The worker sends a change only after a single-use
passkey approval (api/settings_operations). Every request carries that
approval's binding (binding.py): the digest the approval was granted for,
and the settings version it was granted against, which the helper re-checks
under the settings lock before it writes anything.

What the binding is and is not: re-deriving the digest catches a worker bug
or swapped parameters, and the version check catches a change made since the
approval. It does NOT authenticate the passkey: the helper trusts the worker
to have verified it, and a compromised worker could compute a matching
binding. What narrows the lane is that it is closed: the fixed operations,
their strict schemas, and the checks and caps inside each handler. Having
apid sign approvals for the helper to verify is a possible later hardening.

Root's own CLI (`backup-remote set`) runs the same handlers' code in
process (offsite_settings, alerts_settings); sudo stays for non-recommended
reconfiguration only.
"""

SOCKET = "/run/boxmunge-setup/setup.sock"
WORKER_UNIT = "boxmunge-apid-worker.service"
MAX_MESSAGE = 64 * 1024
# The plugin's request reaches the worker with a 20 s budget (local_rpc):
# the worker waits CALL_TIMEOUT for the helper, whose probe gets PROBE_BUDGET.
CALL_TIMEOUT = 18
PROBE_BUDGET = 10
