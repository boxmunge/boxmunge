# SPDX-License-Identifier: Apache-2.0
"""Preservation holds: an operator keeps chosen logs from age-based pruning.

A hold names the sources it keeps (model.SOURCES), box-wide or for one
project, with a reason. It lives in root's own record (store.py,
upgrade-root/holds.json); the deploy user can neither read nor change it.
The `hold` command (commands/hold_cmd.py, root only) starts, lists, renews
and ends holds (actions.py, each audited). The log retention run asks api.py
which sources are held and keeps their files; a record it cannot read makes
it prune nothing. Size caps are never lifted by a hold.
"""
