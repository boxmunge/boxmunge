# SPDX-License-Identifier: Apache-2.0
"""Validate theme directories into immutable, checked installation bytes."""

import json
import os
import re
import stat
import struct
import unicodedata
from dataclasses import dataclass
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

from boxmunge.fs_walk import open_dir_path
from boxmunge.theme_compile import token_css
from boxmunge.theme_contrast import check_contrast
from boxmunge.theme_css_check import check_css
from boxmunge.theme_values import SOURCE, FONT_NAME, validate_tokens

MAX_PACKAGE = 4 * 1024 * 1024
MAX_ENTRIES = 128
ID = re.compile(r"[a-z][a-z0-9-]{1,31}")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
SPDX = frozenset(
    json.loads((Path(__file__).parent / "theme_spdx.json").read_text())["ids"]
)
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class ThemeValidationError(ValueError):
    def __init__(self, reasons):
        self.reasons = tuple(reasons)
        super().__init__("Theme refused:\n" + "\n".join(f"- {r}" for r in self.reasons))


@dataclass(frozen=True)
class ValidatedPackage:
    metadata: Mapping[str, str]
    assets: Mapping[str, bytes]


def valid_id(value):
    return (
        isinstance(value, str) and ID.fullmatch(value) and value not in SOURCE["themes"]
    )


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key}")
        result[key] = value
    return result


def parse_json(data):
    def constant(value):
        raise ValueError(f"invalid JSON constant {value}")

    return json.loads(
        data.decode("utf-8"), object_pairs_hook=json_object, parse_constant=constant
    )


def _owned(info, owner):
    """With `owner` set, refuse anything that account does not own: root
    reading a caller's package must not copy files only root can read."""
    if owner is not None and info.st_uid != owner:
        raise ValueError(f"owned by uid {info.st_uid}, not by uid {owner} (the account installing it)")


def snapshot(root, owner=None):
    files, reasons, total, entries = {}, [], 0, 0

    def read(fd, name, relative):
        nonlocal total
        cap = (
            256 * 1024
            if relative == "theme.json"
            else 128 * 1024
            if relative == "theme.css"
            else 1024 * 1024
            if relative.startswith("fonts/") and name.endswith(".woff2")
            else 512 * 1024
            if relative.startswith("tex/")
            else 128 * 1024
        )
        child = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd
        )
        with os.fdopen(child, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("regular files only")
            _owned(info, owner)
            total += info.st_size
            if info.st_size > cap:
                raise ValueError(f"file size limit {cap} bytes exceeded")
            if total > MAX_PACKAGE:
                raise ValueError("package size limit 4194304 bytes exceeded")
            data = stream.read(cap + 1)
            after = os.fstat(stream.fileno())
            if len(data) > cap:
                raise ValueError(f"file size limit {cap} bytes exceeded")
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ):
                raise ValueError("file changed while being read")
            files[relative] = data

    def walk(fd, prefix=""):
        nonlocal entries
        # scandir is consumed incrementally so entry limits also bound enumeration.
        with os.scandir(fd) as directory:
            for entry in directory:
                entries += 1
                if entries > MAX_ENTRIES:
                    reasons.append("package entry count limit 128 exceeded")
                    return
                name = entry.name
                relative = prefix + name
                try:
                    if not FILE.fullmatch(name):
                        raise ValueError("invalid package path component")
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        raise ValueError("symlinks are forbidden")
                    if stat.S_ISDIR(info.st_mode):
                        if prefix or name not in {"fonts", "tex"}:
                            raise ValueError("extra directory is forbidden")
                        child = os.open(name, DIR_FLAGS, dir_fd=fd)
                        try:
                            _owned(os.fstat(child), owner)
                            walk(child, name + "/")
                        finally:
                            os.close(child)
                    else:
                        if not prefix and name not in {"theme.json", "theme.css"}:
                            raise ValueError("extra file is forbidden")
                        read(fd, name, relative)
                except (OSError, ValueError) as exc:
                    reasons.append(f"{relative}: {exc}")

    try:
        root = Path(os.path.abspath(root))
        parent = open_dir_path(root.parent)
        try:
            fd = os.open(root.name, DIR_FLAGS, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            _owned(os.fstat(fd), owner)
            walk(fd)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        reasons.append(f"package directory: {exc}")
    return files, reasons


def font_header(data):
    if len(data) < 48 or data[:4] != b"wOF2":
        return "expected a WOFF2 signature and 48-byte header"
    (
        _,
        flavor,
        length,
        tables,
        reserved,
        sfnt,
        compressed,
        major,
        minor,
        meta,
        meta_len,
        meta_orig,
        private,
        private_len,
    ) = struct.unpack(">4sIIHHIIHHIIIII", data[:48])
    if length != len(data):
        return "WOFF2 header length does not match file length"
    if (
        reserved
        or not 1 <= tables <= 4096
        or sfnt < 12 + 16 * tables
        or sfnt > 16 * 1024 * 1024
    ):
        return "inconsistent WOFF2 header fields"
    if compressed == 0 or compressed > length - 48:
        return "inconsistent WOFF2 compressed length"
    if flavor not in {0x00010000, 0x4F54544F, 0x74746366}:
        return "unknown WOFF2 font flavor"
    for offset, size in ((meta, meta_len), (private, private_len)):
        if bool(offset) != bool(size) or (
            offset and (offset < 48 or offset + size > length)
        ):
            return "inconsistent WOFF2 ancillary block length"
    if bool(meta) != bool(meta_orig):
        return "inconsistent WOFF2 metadata length"
    return None


def local_path(value, folder, suffix=None):
    if not isinstance(value, str) or not value.startswith(folder + "/"):
        return False
    name = value[len(folder) + 1 :]
    return bool(FILE.fullmatch(name) and (suffix is None or name.endswith(suffix)))


def check_fonts(fonts, files, reasons):
    if not isinstance(fonts, list):
        reasons.append("fonts: expected an array")
        return [], set(), []
    if len(fonts) > 8:
        reasons.append("fonts: count limit 8 exceeded")
    families, allowed, seen, faces = [], set(), set(), []
    for i, entry in enumerate(fonts[:8]):
        label = f"fonts[{i}]"
        if not isinstance(entry, dict) or set(entry) != {
            "family",
            "file",
            "weight",
            "style",
            "licence",
        }:
            reasons.append(f"{label}: expected family, file, weight, style, licence")
            continue
        family, file, weight, style, licence = (
            entry[k] for k in ("family", "file", "weight", "style", "licence")
        )
        good = True
        if not isinstance(family, str) or not FONT_NAME.fullmatch(family):
            reasons.append(f"{label}/family: invalid plain font name")
            good = False
        else:
            families.append(family)
        if not local_path(file, "fonts", ".woff2"):
            reasons.append(f"{label}/file: expected fonts/<name>.woff2")
            good = False
        else:
            allowed.add(file)
            if file in seen:
                reasons.append(f"{label}: duplicate font file")
                good = False
            seen.add(file)
            if file not in files:
                reasons.append(f"{file}: missing font")
                good = False
            else:
                problem = font_header(files[file])
                if problem:
                    reasons.append(f"{file}: {problem}")
                    good = False
        if not local_path(licence, "fonts") or (
            isinstance(licence, str) and licence.endswith(".woff2")
        ):
            reasons.append(f"{label}/licence: expected local fonts/ licence file")
            good = False
        else:
            allowed.add(licence)
            if licence not in files or not files[licence].strip():
                reasons.append(f"{licence}: missing or empty font licence")
                good = False
            else:
                try:
                    files[licence].decode("utf-8")
                except UnicodeDecodeError:
                    reasons.append(f"{licence}: licence must be UTF-8 text")
                    good = False
        if (
            not isinstance(weight, (int, str))
            or isinstance(weight, bool)
            or not re.fullmatch(r"[1-9]00(?: [1-9]00)?", str(weight))
        ):
            reasons.append(f"{label}/weight: expected 100..900 or a range")
            good = False
        elif " " in str(weight) and int(str(weight).split()[0]) > int(
            str(weight).split()[1]
        ):
            reasons.append(f"{label}/weight: range must be ascending")
            good = False
        if not isinstance(style, str) or style not in {"normal", "italic"}:
            reasons.append(f"{label}/style: expected normal or italic")
            good = False
        if good:
            faces.append(
                "@font-face { "
                + f'font-family: "{family}"; font-weight: {weight}; font-style: {style}; '
                + f'font-display: swap; src: url("{file}") format("woff2");'
                + " }"
            )
    return families, allowed, faces


def validate_package(root, owner=None):
    """`owner`: a uid that must own the package directory and everything
    in it (see snapshot); None reads whatever this account can open."""
    files, reasons = snapshot(root, owner)
    try:
        if "theme.json" not in files:
            raise ValueError("missing theme.json")
        document = parse_json(files["theme.json"])
        if not isinstance(document, dict):
            raise ValueError("expected JSON object")
    except json.JSONDecodeError as exc:
        reasons.append(
            f"theme.json: Invalid JSON at line {exc.lineno}, column {exc.colno}. Fix the JSON syntax and try again."
        )
        raise ThemeValidationError(reasons) from exc
    except UnicodeDecodeError as exc:
        reasons.append("theme.json: Expected UTF-8 text. Save the manifest as UTF-8 and try again.")
        raise ThemeValidationError(reasons) from exc
    except RecursionError as exc:
        reasons.append("theme.json: JSON nesting is too deep. Simplify the manifest and try again.")
        raise ThemeValidationError(reasons) from exc
    except ValueError as exc:
        reasons.append(f"theme.json: {exc}")
        raise ThemeValidationError(reasons) from exc
    required = {"format", "id", "name", "version", "licence", "fonts", "tokens"}
    for key in sorted(required - set(document)):
        reasons.append(f"theme.json/{key}: Missing field. Add {key} using the package format in docs/plugins/THEMES.md#9-theme-package-and-installation.")
    for key in sorted(set(document) - required):
        reasons.append(f"theme.json/{key}: unknown field")
    if "format" in document and document["format"] != "boxmunge.theme/1":
        reasons.append("theme.json/format: expected boxmunge.theme/1")
    identity = document.get("id")
    if "id" in document and not valid_id(identity):
        reasons.append(
            "theme.json/id: expected ^[a-z][a-z0-9-]{1,31}$ and not a built-in ID"
        )
    name = document.get("name")
    if "name" in document and (
        not isinstance(name, str)
        or not 1 <= len(name) <= 64
        or not name.strip()
        or any(c in "<>&" or unicodedata.category(c).startswith("C") for c in name)
    ):
        reasons.append(
            "theme.json/name: expected 1..64 characters of plain text without markup or controls"
        )
    version = document.get("version")
    if "version" in document and (
        not isinstance(version, str)
        or len(version) > 128
        or not SEMVER.fullmatch(version)
    ):
        reasons.append("theme.json/version: expected semver string")
    licence = document.get("licence")
    if "licence" in document and (not isinstance(licence, str) or licence not in SPDX):
        reasons.append(
            "theme.json/licence: expected a recognised SPDX licence identifier"
        )
    families, allowed, faces = (
        check_fonts(document["fonts"], files, reasons)
        if "fonts" in document else ([], set(), [])
    )
    for file, data in files.items():
        if file.startswith("fonts/") and file not in allowed:
            reasons.append(f"{file}: extra unlisted font or licence file")
        elif file.startswith("tex/"):
            if file.endswith(".png") and data.startswith(b"\x89PNG\r\n\x1a\n"):
                continue
            if (
                file.endswith(".webp")
                and len(data) >= 12
                and data[:4] == b"RIFF"
                and data[8:12] == b"WEBP"
                and struct.unpack("<I", data[4:8])[0] + 8 == len(data)
            ):
                continue
            reasons.append(f"{file}: expected PNG or WebP extension and signature")
    tokens = document.get("tokens")
    token_reasons = validate_tokens(tokens, families) if "tokens" in document else []
    for reason in token_reasons:
        if reason.endswith(": missing token"):
            reason += ". Add this token to the variant using docs/plugins/THEMES.md#3-token-reference."
        reasons.append(reason)
    if isinstance(tokens, dict):
        for reason in check_contrast(tokens):
            if ": cannot measure contrast:" in reason:
                mode = reason.split(":", 1)[0]
                # Token errors already explain why this variant cannot be measured.
                if any(r.startswith((mode + "/", mode + ":")) for r in token_reasons):
                    continue
                reason = f"{mode}: Contrast could not be measured. Use the colour and gradient forms in docs/plugins/THEMES.md#5-how-the-gate-uses-a-theme."
            reasons.append(reason)
    try:
        css = files.get("theme.css", b"").decode("utf-8")
        reasons.extend(f"theme.css: {reason}" for reason in check_css(css, set(files)))
    except UnicodeDecodeError:
        reasons.append("theme.css: Line 1: Expected UTF-8 text. Save theme.css as UTF-8; see docs/plugins/THEMES.md#6-dashboard-css-rules for allowed properties and syntax.")
    if reasons:
        raise ThemeValidationError(reasons)
    compiled = token_css(
        dict(
            format=SOURCE["format"],
            groups=SOURCE["groups"],
            derived=SOURCE["derived"],
            themes={identity: tokens},
        ),
        require_default=False,
    )
    assets = dict(files)
    assets.update(
        {
            "tokens.css": compiled,
            "fonts.css": ("\n".join(faces) + "\n" if faces else "").encode(),
            "theme.css": files.get("theme.css", b""),
        }
    )
    metadata = {key: document[key] for key in ("id", "name", "version", "licence")}
    return ValidatedPackage(MappingProxyType(metadata), MappingProxyType(assets))
