# SPDX-License-Identifier: Apache-2.0
"""What root's health record (root_health) removes from every detail before
deploy can read it.

Two layers. Shapes: text that looks like a secret wherever it comes from (an
age identity, a PEM or PGP private key, a JWT, a bearer token, a URL's
user:password@, a `key = value` pair under a credential-like name). Values:
this box's own secrets, read from host secrets.env, rclone.conf and the
credential-named keys of boxmunge.yml, each also in its URL-encoded and
shell-quoted forms. A source that cannot be read or parsed raises
ScrubSourceError naming only the file, the error type and the line, never a
line's text: the record is then not written at all.
"""
from __future__ import annotations

import configparser
import re
import shlex
from typing import Any
from urllib.parse import quote, quote_plus

import yaml

from boxmunge.fs_nofollow import read_bytes_nofollow
from boxmunge.paths import BoxPaths

REDACTED = "[redacted]"
MAX_DETAIL = 600
# A known secret value shorter than this is not scrubbed by value: a short
# value ("admin", "s3", "true") also occurs in ordinary words and paths, and
# replacing it everywhere would garble details without protecting much. The
# shapes below still apply to it.
MIN_VALUE = 6

_CRED_NAME = (r"(?:token|secret|topic|passw(?:or)?d|passphrase|credentials?|"
              r"key(?:_?id)?)")
_SHAPES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"AGE-SECRET-KEY-[0-9A-Za-z]+"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)", re.S), REDACTED),
    (re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"), REDACTED),
    (re.compile(r"://[^/\s:@]+:[^@\s]+@"), f"://{REDACTED}@"),
    (re.compile(r"(?i)(bearer\s+)[^\s'\",;]{6,}"), rf"\g<1>{REDACTED}"),
    # No \b before the name: `_` is a word character, so api_token=, client_secret=,
    # aws_secret_access_key= and B2_APPLICATION_KEY= would slip past one.
    (re.compile(rf"(?i)({_CRED_NAME}['\"]?\s*(?:=>|[=:])\s*['\"]?)[^\s'\",;]{{6,}}"),
     rf"\g<1>{REDACTED}"),
)
# Every value under such a key in boxmunge.yml, at any depth (webhooks: their
# URLs are secrets too). Case-insensitive, so apiKey, user_key, access_key_id
# and keyId all count.
_CREDENTIAL_KEY = re.compile(rf"(?i)({_CRED_NAME}$|token|secret|passw|pass$|credential|webhook)")
_CONTROL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]|[\x00-\x08\x0b-\x1f\x7f]")


class ScrubSourceError(Exception):
    """A secret source cannot be read or parsed; no record may be written."""


def redact(detail: str, secrets: frozenset[str]) -> str:
    """`detail` as one line of plain text, with every known secret value and
    every secret-shaped run replaced."""
    detail = _CONTROL.sub(" ", detail)
    for value in sorted(secrets, key=len, reverse=True):
        detail = detail.replace(value, REDACTED)
    for shape, replacement in _SHAPES:
        detail = shape.sub(replacement, detail)
    return " ".join(detail.split())


def scrub(detail: str, secrets: frozenset[str]) -> str:
    """`redact`, cut to at most MAX_DETAIL characters."""
    detail = redact(detail, secrets)
    return detail if len(detail) <= MAX_DETAIL else detail[:MAX_DETAIL - 1] + "…"


def secret_values(paths: BoxPaths) -> frozenset[str]:
    """This box's secret values, each with its encoded forms. A missing
    source holds none; one that cannot be read or parsed raises."""
    return with_encoded(_env_values(paths) | _rclone_values(paths) | _config_values(paths))


def with_encoded(found: set[str]) -> frozenset[str]:
    """The values long enough to look for, each with its URL-encoded and
    shell-quoted forms."""
    out: set[str] = set()
    for value in found:
        if len(value) >= MIN_VALUE:
            out.update({value, quote(value, safe=""), quote_plus(value), shlex.quote(value)})
    return frozenset(out)


def _read(path) -> str | None:
    try:
        return read_bytes_nofollow(path).decode("utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as e:
        raise ScrubSourceError(f"{path} cannot be read ({type(e).__name__})") from None


def _env_values(paths: BoxPaths) -> set[str]:
    """secrets.env's values as Compose reads them (secrets.values), and as
    written: a value boxmunge's parser leaves unread still counts."""
    from boxmunge.secrets import SecretsFile, SecretsFileError, values
    if _read(paths.host_secrets) is None:
        return set()
    try:
        return set(values(SecretsFile.host(paths)))
    except SecretsFileError as e:
        line = re.search(r"line (\d+)", str(e))
        raise ScrubSourceError(f"{paths.host_secrets} does not parse ({type(e).__name__}"
                               f"{', line ' + line[1] if line else ''})") from None


def _rclone_values(paths: BoxPaths) -> set[str]:
    """rclone.conf's credential fields: those boxmunge writes for each backend
    (offsite_remote.CREDENTIALS), and any other credential-named field a
    hand-written remote has (pass, token, client_secret...). Not user,
    endpoint, region or provider: those are not secrets, and scrubbing them
    would garble every detail that names them."""
    from boxmunge.offsite_remote import CREDENTIALS
    known = {field for fields in CREDENTIALS.values() for field in fields}
    text = _read(paths.rclone_config)
    if text is None:
        return set()
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        parser.read_string(text)
    except configparser.Error as e:
        lineno = getattr(e, "lineno", None)
        raise ScrubSourceError(f"{paths.rclone_config} does not parse ({type(e).__name__}"
                               f"{', line ' + str(lineno) if lineno else ''})") from None
    return {value.strip() for section in parser.sections()
            for field, value in parser[section].items()
            if field in known or _CREDENTIAL_KEY.search(field)}


def _config_values(paths: BoxPaths) -> set[str]:
    text = _read(paths.config_file)
    if text is None:
        return set()
    try:
        config = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        raise ScrubSourceError(f"{paths.config_file} does not parse ({type(e).__name__}"
                               f"{', line ' + str(mark.line + 1) if mark else ''})") from None
    found: set[str] = set()
    _credentials(config, found, credential=False)
    return found


def _credentials(node: Any, found: set[str], *, credential: bool) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            _credentials(value, found,
                         credential=credential or bool(_CREDENTIAL_KEY.search(str(key))))
    elif isinstance(node, list):
        for item in node:
            _credentials(item, found, credential=credential)
    elif credential and isinstance(node, (str, int)) and not isinstance(node, bool):
        found.add(str(node))
