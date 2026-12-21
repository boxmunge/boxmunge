# SPDX-License-Identifier: Apache-2.0
"""The off-site remote `backup-remote set` writes, and how it is shown.

A remote is one rclone section in config/rclone/rclone.conf plus
backup_remote (``<name>:<bucket>/<path>``) and one retention setting in
boxmunge.yml. Only static-key backends are offered, as OPERATIONS.md
advises: B2 and S3. With backup_remote_max_age on B2 the section sets
``hard_delete = true``, without which a delete only hides the file.

Every value is checked here before it reaches a file: a section is an ini
fragment, so a newline or a leading ``#`` in a value would change what
rclone reads. A secret is never in a message, a repr or a log: `mask`
shows its last four characters at most.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

BACKENDS = ("b2", "s3")
DEFAULT_NAME = "offsite"
# OPERATIONS.md's example and offsite-retention's suggested value.
DEFAULT_MAX_AGE = "35d"
DEFAULT_S3_PROVIDER = "AWS"

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_BUCKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,62}")
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_SECRET = re.compile(r"[A-Za-z0-9+/=_.-]{8,256}")
_REGION = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")
_PROVIDER = re.compile(r"[A-Za-z0-9]{1,32}")
_ENDPOINT = re.compile(r"(https://)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}(:[0-9]{1,5})?/?")
_HEADER = re.compile(r"^\s*\[([^\]]*)\]\s*$")
# The fields a section holds its credentials in, by backend.
CREDENTIALS = {"b2": ("account", "key"), "s3": ("access_key_id", "secret_access_key")}


class RemoteError(ValueError):
    """A value for the remote is not one boxmunge can write. Never holds a secret."""


def check_name(value: str) -> str:
    if not _NAME.fullmatch(value):
        raise RemoteError("the remote name must be letters, digits, '-' or '_', up to 32, "
                          "starting with a letter or digit (for example offsite)")
    return value


def check_bucket(value: str) -> str:
    if not _BUCKET.fullmatch(value):
        raise RemoteError("the bucket name must be 2 to 63 letters, digits, '.', '-' or '_', "
                          "starting with a letter or digit, with no '/' or ':'")
    return value


def check_path(value: str) -> str:
    """The path inside the bucket: one or more segments joined by '/'."""
    path = value.strip("/")
    segments = path.split("/")
    if not path or len(path) > 200 or not all(_SEGMENT.fullmatch(s) for s in segments):
        raise RemoteError("the path inside the bucket must be segments of letters, digits, "
                          "'.', '-' or '_' joined by '/', each starting with a letter or digit "
                          "(for example box1 or backups/box1)")
    return path


def check_secret(value: str, what: str) -> str:
    if not _SECRET.fullmatch(value):
        raise RemoteError(f"the {what} must be 8 to 256 characters of letters, digits and "
                          f"+ / = _ . - with no spaces or line breaks (check it was copied "
                          f"whole; it is not shown here)")
    return value


def check_region(value: str) -> str:
    if not _REGION.fullmatch(value):
        raise RemoteError("the S3 region must be lowercase letters, digits and '-' "
                          "(for example eu-west-1)")
    return value


def check_provider(value: str) -> str:
    if not _PROVIDER.fullmatch(value):
        raise RemoteError("the S3 provider must be one rclone provider name, letters and "
                          "digits only (for example AWS, Wasabi, Cloudflare, Other)")
    return value


def check_endpoint(value: str) -> str:
    if not _ENDPOINT.fullmatch(value):
        raise RemoteError("the S3 endpoint must be a host name, optionally with https:// "
                          "and a port (for example s3.eu-central-1.wasabisys.com)")
    return value


@dataclass(frozen=True)
class RemoteSpec:
    """What `backup-remote set` writes. Exactly one of max_age and
    lifecycle_external bounds the archive."""

    name: str
    backend: str
    bucket: str
    path: str
    key_id: str = field(repr=False)
    key: str = field(repr=False)
    max_age: str | None = None
    lifecycle_external: bool = False
    region: str | None = None
    provider: str = DEFAULT_S3_PROVIDER
    endpoint: str | None = None

    def __post_init__(self) -> None:
        if self.backend not in BACKENDS:
            raise RemoteError(f"the backend must be one of {', '.join(BACKENDS)}")
        if (self.max_age is None) == (not self.lifecycle_external):
            raise RemoteError("set exactly one of a max age and the bucket's own lifecycle rule")
        if self.backend == "s3" and not self.region:
            raise RemoteError("an S3 remote needs its region")

    @property
    def backup_remote(self) -> str:
        return f"{self.name}:{self.bucket}/{self.path}"

    @property
    def secrets(self) -> tuple[str, str]:
        return self.key_id, self.key

    def section(self) -> str:
        """The rclone.conf section, ending in a newline. Holds the secrets."""
        lines = [f"[{self.name}]", f"type = {self.backend}"]
        if self.backend == "b2":
            lines += [f"account = {self.key_id}", f"key = {self.key}"]
            if self.max_age is not None:
                lines.append("hard_delete = true")
        else:
            lines += [f"provider = {self.provider}", f"access_key_id = {self.key_id}",
                      f"secret_access_key = {self.key}", f"region = {self.region}"]
            if self.endpoint:
                lines.append(f"endpoint = {self.endpoint}")
        return "\n".join(lines) + "\n"


def mask(secret: str) -> str:
    """The last four characters of a secret, and only when it is long
    enough that four give nothing useful away."""
    return f"****{secret[-4:]}" if len(secret) >= 12 else "**** (short; hidden)"


def split_remote(backup_remote: str) -> tuple[str, str]:
    """(remote name, bucket/path) of a backup_remote value."""
    name, sep, rest = backup_remote.partition(":")
    if not sep:
        return "", backup_remote
    return name, rest


def is_inline(remote: str) -> bool:
    """An rclone connection string (`:b2,account=...:bucket`) rather than a
    named remote. It can carry keys, so it is never shown."""
    name, _ = split_remote(remote)
    return not name or any(c in name for c in ",=")


def sections(text: str) -> dict[str, dict[str, str]]:
    """rclone.conf's sections: name -> {field: value}. Comments are skipped."""
    found: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for raw in text.splitlines():
        header = _HEADER.match(raw)
        if header:
            current = found.setdefault(header[1].strip(), {})
            continue
        stripped = raw.strip()
        if current is None or not stripped or stripped[0] in "#;":
            continue
        key, sep, value = stripped.partition("=")
        if sep:
            current[key.strip()] = value.strip()
    return found


def replace_section(text: str, name: str, section: str) -> str:
    """rclone.conf with every `[name]` section replaced by `section`, in
    the first one's place, or appended. Everything else is kept as written."""
    out: list[str] = []
    placed = skipping = False
    for raw in text.splitlines(keepends=True):
        header = _HEADER.match(raw)
        if header:
            skipping = header[1].strip() == name
            if skipping and not placed:
                out.append(section + "\n")   # the blank line the old one's end had
                placed = True
        if not skipping:
            out.append(raw)
    if not placed:
        if out and not out[-1].endswith("\n"):
            out.append("\n")
        if out and out[-1].strip():
            out.append("\n")
        out.append(section)
    return "".join(out)


def remove_section(text: str, name: str) -> str:
    """rclone.conf without any `[name]` section (and the blank lines it
    ended with). Everything else is kept as written."""
    out: list[str] = []
    skipping = False
    for raw in text.splitlines(keepends=True):
        header = _HEADER.match(raw)
        if header:
            skipping = header[1].strip() == name
        if not skipping:
            out.append(raw)
    kept = "".join(out)
    # The blank line that separated a last section from the one before it.
    return kept.rstrip("\n") + "\n" if kept.strip() else ""
