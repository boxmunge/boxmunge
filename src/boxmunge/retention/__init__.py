# SPDX-License-Identifier: Apache-2.0
"""What the box keeps about visitors, measured: one collector per source.

Each collector returns typed rows (rows.Row); render.py formats them. The
`retention` command, and later the hold and scrub jobs, share the rows.
Nothing here writes, and nothing contacts the network.
"""
