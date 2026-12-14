# SPDX-License-Identifier: Apache-2.0
"""Default plugin routes beneath the configured box hostname."""
from boxmunge.config import load_config


def default_host(paths, route):
    return route + "." + load_config(paths, reads=("hostname",))["hostname"]
