# SPDX-License-Identifier: Apache-2.0
"""Closed manifest mappings report the exact fields needing correction.

Key names come from a publisher's manifest and reach the operator's terminal
and API error text, so each is shown escaped and capped, and only the first
few unknown ones are listed.
"""

MAX_NAME_CHARS = 64
MAX_LISTED = 10


def shown(name) -> str:
    """A field name made safe to print: non-printables escaped, length capped."""
    text = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in str(name))
    return text if len(text) <= MAX_NAME_CHARS else text[:MAX_NAME_CHARS - 3] + "..."


def check_fields(value, path, required, optional=()):
    allowed = set(required) | set(optional)
    if not isinstance(value, dict):
        raise ValueError(f"{path or 'Manifest'} must be a mapping.")
    prefix = path + "." if path else ""
    unknown = sorted(set(value) - allowed, key=str)
    errors = [f"Unknown field `{shown(prefix + str(key))}`" for key in unknown[:MAX_LISTED]]
    if len(unknown) > MAX_LISTED:
        errors.append(f"{len(unknown) - MAX_LISTED} more unknown fields")
    errors += [f"Missing required field `{prefix}{key}`" for key in sorted(set(required) - set(value))]
    if errors:
        raise ValueError("; ".join(errors) + f". Allowed {path or 'manifest'} fields: " + ", ".join(sorted(allowed)) + ".")
