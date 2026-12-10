# SPDX-License-Identifier: Apache-2.0
"""Docker-free entrypoint shared by the plugin and admin contract checkers."""
import argparse
import sys
from pathlib import Path

import yaml


def main(check, label):
    parser = argparse.ArgumentParser(description=f"Check a {label} without Docker or host changes.")
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        value = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Manifest must be a mapping.")
        check(value)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        print(f"ERROR: {args.manifest}: {exc}", file=sys.stderr)
        return 1
    print(f"Valid {label}: {args.manifest}")
    return 0
