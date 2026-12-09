# SPDX-License-Identifier: Apache-2.0
"""Public remote sources for builds, including literal Dockerfile ADD sources."""
import ipaddress
import json
import re
import shlex
from urllib.parse import urlsplit


def remote_problem(value: str) -> str | None:
    try:
        url = urlsplit(value)
        # hostname lowercases Unicode (for example the Kelvin sign becomes k).
        # Reject the original host authority before that normalization.
        if not url.netloc.rsplit("@", 1)[-1].isascii():
            raise ValueError("non-ASCII host")
        host = (url.hostname or "").lower().rstrip(".")
        _ = url.port
        if not host or url.scheme not in ("http", "https", "git") or "%" in host or not host.isascii():
            raise ValueError("invalid URL")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            # Numeric legacy IPv4 forms are also interpreted as addresses by fetchers.
            allowed = ("." in host and host != "localhost" and not host.endswith(".localhost")
                       and not re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*", host))
        else:
            allowed = address.is_global and not address.is_multicast
        if allowed:
            return None
    except ValueError:
        pass
    return ("must name a public, qualified remote host. Localhost, short names and non-public "
            "IP addresses are refused. Vendor the input into the project or use a public URL.")


def _instructions(text: str):
    """Fold Dockerfile continuations, respecting parser directives and comments."""
    escape, pending, directives = "\\", "", True
    for line in text.splitlines():
        stripped = line.strip()
        if directives:
            match = re.fullmatch(r"#\s*escape\s*=\s*([\\`])", stripped, re.I)
            if match:
                escape = match[1]
                continue
            # Other parser directives may precede escape; ordinary comments end them.
            if not re.fullmatch(r"#\s*(?:syntax|check)\s*=.*", stripped, re.I):
                directives = False
        if stripped.startswith("#"):
            continue
        if not stripped and pending:
            continue
        trimmed = line.rstrip(" \t")
        if trimmed.endswith(escape):
            pending += trimmed[:-1] + " "
            continue
        yield pending + line
        pending = ""
    if pending:
        yield pending


def add_problems(what: str, text: str) -> list[str]:
    lines = _instructions(text)
    problems = []
    for line in lines:
        match = re.match(r"^\s*(?:ONBUILD\s+)?ADD\s+(.+)", line, re.I)
        if not match:
            continue
        body = re.sub(r"^(?:--\S+\s+)+", "", match[1]).strip()
        try:
            fields = json.loads(body) if body.startswith("[") else shlex.split(body)
        except (ValueError, TypeError):
            problems.append(f"{what}: ADD sources could not be checked. Use literal local paths or public URLs.")
            continue
        for source in fields[:-1] if isinstance(fields, list) else ():
            if isinstance(source, str) and source.lower().startswith(("http://", "https://", "git://")):
                problem = remote_problem(source)
                if problem:
                    problems.append(f"{what}: ADD {source!r} {problem}")
    return problems
