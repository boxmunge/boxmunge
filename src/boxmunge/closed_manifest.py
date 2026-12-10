# SPDX-License-Identifier: Apache-2.0
"""Closed manifest mappings report the exact fields needing correction."""


def check_fields(value, path, required, optional=()):
    allowed = set(required) | set(optional)
    if not isinstance(value, dict):
        raise ValueError(f"{path or 'Manifest'} must be a mapping.")
    prefix = path + "." if path else ""
    errors = [f"Unknown field `{prefix}{key}`" for key in sorted(set(value) - allowed, key=str)]
    errors += [f"Missing required field `{prefix}{key}`" for key in sorted(set(required) - set(value))]
    if errors:
        raise ValueError("; ".join(errors) + f". Allowed {path or 'manifest'} fields: " + ", ".join(sorted(allowed)) + ".")
