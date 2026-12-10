# SPDX-License-Identifier: Apache-2.0
"""Docker-free entrypoint shared by the plugin and admin contract checkers."""
import argparse
import os
import stat
import sys
from pathlib import Path

import yaml


# The same limit plugin install applies to the manifest in a signed image.
MAX_MANIFEST_BYTES = 65536


def _read(path):
    """Read a regular file of at most 64 KiB; a FIFO or device is refused unopened."""
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError("Manifest must be a regular file.")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Manifest must be a regular file.")
        raw = handle.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest is larger than 64 KiB, the limit plugin install applies.")
    return raw


def main(check, label):
    parser = argparse.ArgumentParser(description=f"Check a {label} without Docker or host changes.")
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        value = yaml.safe_load(_read(args.manifest).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Manifest must be a mapping.")
        check(value)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        print(f"ERROR: {args.manifest}: {exc}", file=sys.stderr)
        return 1
    print(f"Valid {label}: {args.manifest}")
    return 0
