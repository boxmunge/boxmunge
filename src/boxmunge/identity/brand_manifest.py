# SPDX-License-Identifier: Apache-2.0
"""Parse and check the manifest's `identity.brand:` block (contract brand, one per realm).

`parse_brand` is pure and reads no file; `brand_problems` looks at the image
files' metadata where the bundle is on disk. Validation catches mistakes only:
the image type is the identity service's call. Upper-case hex colours are
lower-cased and text is NFC-normalised, both lossless.
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

from boxmunge.identity.model import (
    BRAND_COLOR_KEYS, BRAND_FONTS, BRAND_IMAGE_MAX_BYTES, BRAND_RADII, BRAND_TEXT_LIMITS,
    BrandImage, BrandSpec,
)
from boxmunge.identity.text_rule import normalise, refused_character

_BRAND_KEYS = ("colors", "colors_dark", "font", "radius", "logo", "favicon", "text")
_HEX_RE = re.compile(r"#[0-9A-Fa-f]{6}")
_LANG_RE = re.compile(r"[a-z]{2,3}(-[A-Za-z0-9]{1,8})*")
_PATH_RE = re.compile(r"[A-Za-z0-9._/-]+")
_ALT_MAX = 120


def _colors(block: object, field: str) -> tuple[dict[str, str] | None, list[str]]:
    keys = ", ".join(BRAND_COLOR_KEYS)
    if not isinstance(block, dict):
        return None, [f"{field} must be a mapping with all six colours ({keys}), each like "
                      f"#0b6e4f."]
    errs = [f"{field}.{k} is not a known colour. Use exactly: {keys}." for k in block
            if k not in BRAND_COLOR_KEYS]
    errs += [f"{field}.{k} is missing. A palette needs all six colours ({keys})."
             for k in BRAND_COLOR_KEYS if k not in block]
    errs += [f"{field}.{k} {v!r} is not a colour. Write # and six hex digits, like #0b6e4f."
             for k, v in block.items()
             if k in BRAND_COLOR_KEYS and not (isinstance(v, str) and _HEX_RE.fullmatch(v))]
    if errs:
        return None, errs
    return {k: block[k].lower() for k in BRAND_COLOR_KEYS}, []


def _text(block: object) -> tuple[dict[str, dict[str, str]] | None, list[str]]:
    slots = ", ".join(BRAND_TEXT_LIMITS)
    if not isinstance(block, dict) or not block:
        return None, [f"identity.brand.text must map one language tag to its slots, for "
                      f"example text: {{en: {{tab_title: Shop}}}}. Slots: {slots}."]
    if len(block) > 1:
        return None, [f"identity.brand.text names {len(block)} languages "
                      f"({', '.join(map(str, block))}); one language is supported. "
                      f"Keep one."]
    (lang, body), = block.items()
    errs = []
    if not isinstance(lang, str) or not _LANG_RE.fullmatch(lang):
        errs.append(f"identity.brand.text language tag {lang!r} is not valid. Use a tag "
                    f"such as en or pt-BR.")
    if not isinstance(body, dict) or not body:
        return None, errs + [f"identity.brand.text.{lang} must map slots to text. Slots: {slots}."]
    out: dict[str, str] = {}
    for slot, value in body.items():
        field = f"identity.brand.text.{lang}.{slot}"
        if slot not in BRAND_TEXT_LIMITS:
            errs.append(f"{field} is not a known slot. Slots: {slots}.")
            continue
        text = normalise(value) if isinstance(value, str) else None
        limit = BRAND_TEXT_LIMITS[slot]
        if text is None or not 1 <= len(text) <= limit:
            errs.append(f"{field} must be text of 1 to {limit} characters.")
        elif (refused := refused_character(text)) is not None:
            errs.append(f"{field} contains {refused}. Remove it or retype the text.")
        else:
            out[slot] = text
    return (None, errs) if errs else ({lang: out}, [])


def image_path_problem(path: object) -> str | None:
    """Why `path` cannot name an image inside the bundle, or None. Shape only."""
    if not isinstance(path, str) or not path or len(path) > 256 or not _PATH_RE.fullmatch(path):
        return ("must be a relative path using letters, digits, '.', '_', '-' and '/', "
                "for example identity/logo.svg")
    parts = PurePosixPath(path).parts
    if path.startswith("/") or ".." in parts or "." in parts or "" in path.split("/"):
        return "must stay inside the project bundle: relative, with no '..' or empty parts"
    return None


def _image(block: object, field: str, *, logo: bool) -> tuple[BrandImage | None, list[str]]:
    if logo:
        keys, shape = ("path", "alt"), f"{field} must be a mapping: {{path: identity/logo.svg, alt: Shop}}."
        if not isinstance(block, dict):
            return None, [shape]
        path, alt = block.get("path"), block.get("alt")
        errs = [f"{field}.{k} is not a known field. Use path and alt." for k in block if k not in keys]
    else:
        path, alt, errs = block, None, []
    if (problem := image_path_problem(path)) is not None:
        errs.append(f"{field}{'.path' if logo else ''} {path!r} {problem}.")
    if logo and "alt" in block:
        alt = normalise(alt) if isinstance(alt, str) else None
        if alt is None or not 1 <= len(alt) <= _ALT_MAX:
            errs.append(f"{field}.alt must be plain text of 1 to {_ALT_MAX} characters.")
        elif (refused := refused_character(alt)) is not None:
            errs.append(f"{field}.alt contains {refused}. Remove it or retype the text.")
    return (None, errs) if errs else (BrandImage(path, alt), [])


def parse_brand(block: Any) -> tuple[BrandSpec | None, list[str]]:
    """(BrandSpec, errors) for an `identity.brand` value. Reads no file."""
    if not isinstance(block, dict):
        return None, ["identity.brand must be a mapping, for example brand: {colors: {...}}."]
    if not block:
        return None, ["identity.brand is empty. Remove it to keep the realm's current look; "
                      "to reset the look, run `identity brand clear <realm>`."]
    errs = [f"identity.brand.{k} is not a known field. Known fields: {', '.join(_BRAND_KEYS)}."
            for k in block if k not in _BRAND_KEYS]
    parts: dict[str, Any] = {}
    for key in ("colors", "colors_dark"):
        if key in block:
            parts[key], e = _colors(block[key], f"identity.brand.{key}")
            errs += e
    for key, allowed in (("font", BRAND_FONTS), ("radius", BRAND_RADII)):
        if key in block:
            if block[key] not in allowed:
                errs.append(f"identity.brand.{key} {block[key]!r} is not valid. "
                            f"Use one of: {', '.join(allowed)}.")
            parts[key] = block[key]
    for key in ("logo", "favicon"):
        if key in block:
            parts[key], e = _image(block[key], f"identity.brand.{key}", logo=key == "logo")
            errs += e
    if "text" in block:
        parts["text"], e = _text(block["text"])
        errs += e
    return (None, errs) if errs else (BrandSpec(**parts), [])


def brand_problems(brand: BrandSpec, bundle_dir: Path) -> list[str]:
    """Image file checks: the file exists, is a regular file (not a link, nor
    reached through one), stays in the bundle and is at most 64 KiB."""
    errs = []
    root = bundle_dir.resolve()
    for rel in brand.image_paths():
        path = bundle_dir / rel
        fix = f"Fix identity.brand image {rel!r}"
        steps = [bundle_dir.joinpath(*PurePosixPath(rel).parts[:n + 1])
                 for n in range(len(PurePosixPath(rel).parts))]
        links = [p for p in steps if p.is_symlink()]
        if links:
            errs.append(f"{fix}: it is, or sits under, a symlink. Use a regular file in the bundle.")
        elif not path.is_file():
            errs.append(f"{fix}: no such file in the bundle. Add it or correct the path.")
        elif not path.resolve().is_relative_to(root):
            errs.append(f"{fix}: it resolves outside the bundle. Keep it inside.")
        elif path.stat().st_size == 0:
            errs.append(f"{fix}: the file is empty. Use a real image.")
        elif path.stat().st_size > BRAND_IMAGE_MAX_BYTES:
            errs.append(f"{fix}: it is {path.stat().st_size} bytes; the limit is "
                        f"{BRAND_IMAGE_MAX_BYTES // 1024} KiB. Use a smaller image.")
    return errs
