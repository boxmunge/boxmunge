# SPDX-License-Identifier: Apache-2.0
"""Read-only layout files. Invalid overrides remain visible and are never rewritten."""
import errno
import json
import math
import os
from pathlib import Path
import re
import stat

IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,62}")
NAME = re.compile(r"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*")
PROJECT = re.compile(r"(?:@scope|[a-z0-9][a-z0-9-]{0,62})")
UNSAFE = re.compile(r"[<>]|://|javascript:|vbscript:|data:\s*(?:[;,]|[\w.+-]+/[\w.+-]+\s*[;,])|url\s*\(|@import", re.I)


def _object(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise ValueError("Layout fields do not match boxmunge.layout/1.")


def _text(value, pattern=None):
    if not isinstance(value, str) or not value or len(value) > 256 or UNSAFE.search(value):
        raise ValueError("Layouts contain plain text and names, never markup, URLs, CSS or scripts.")
    if pattern and not pattern.fullmatch(value):
        raise ValueError("Invalid layout, panel, source or project name.")


def _metadata(value, depth=0):
    if depth > 12:
        raise ValueError("Layout metadata is too deeply nested.")
    if isinstance(value, str):
        if len(value) > 16384 or UNSAFE.search(value):
            raise ValueError("Layout metadata cannot contain markup, URLs, CSS or scripts.")
    elif isinstance(value, dict):
        for key, child in value.items():
            if UNSAFE.search(key) or key.lower() in {"html", "css", "script", "url", "href", "style"}:
                raise ValueError("Layout metadata cannot contain markup, URLs, CSS or scripts.")
            _metadata(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _metadata(child, depth + 1)
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Layout numbers must be finite.")
    elif value is not None and type(value) not in (bool, int, float):
        raise ValueError("Layout metadata must be JSON data.")


def overlap_reasons(layout):
    reasons = []
    for index, panel in enumerate(layout['panels']):
        a = panel['at']
        for other in layout['panels'][index + 1:]:
            b = other['at']
            if a['x'] < b['x'] + b['w'] and a['x'] + a['w'] > b['x'] and a['y'] < b['y'] + b['h'] and a['y'] + a['h'] > b['y']:
                reasons.append(f"Panels {panel['title']} ('{panel['id']}') and {other['title']} ('{other['id']}') overlap. Edit layout to move or Remove one of them.")
    return reasons


def validate_layout(layout, *, allow_overlap=False):
    _object(layout, ("format", "id", "title", "grid", "panels"), ("scope", "ext"))
    if layout["format"] != "boxmunge.layout/1" or "scope" in layout and layout["scope"] != "project":
        raise ValueError("Choose boxmunge.layout/1 and an optional project scope.")
    _text(layout["id"], IDENTIFIER)
    _text(layout["title"])
    grid = layout["grid"]
    _object(grid, ("columns", "density"))
    if type(grid["columns"]) is not int or not 1 <= grid["columns"] <= 12 or grid["density"] not in ("compact", "regular"):
        raise ValueError("Grid columns must be 1–12; density is compact or regular.")
    panels = layout["panels"]
    if not isinstance(panels, list) or len(panels) > 64:
        raise ValueError("Layouts contain at most 64 panels.")
    seen = set()
    for panel in panels:
        _object(panel, ("id", "type", "title", "at"), ("source", "action", "params", "show", "format", "kind", "y", "live", "ext"))
        for key in ("id", "type"):
            _text(panel[key], IDENTIFIER)
        _text(panel["title"])
        if panel["id"] in seen:
            raise ValueError("Panel ids must be unique within a layout.")
        seen.add(panel["id"])
        at = panel["at"]
        _object(at, ("x", "y", "w", "h"))
        if any(type(at[key]) is not int for key in at) or not (0 <= at["x"] < grid["columns"] and 0 <= at["y"] <= 255 and 1 <= at["w"] <= grid["columns"] - at["x"] and 1 <= at["h"] <= 64):
            raise ValueError("Panel positions must fit the bounded grid.")
        if ("source" in panel) + ("action" in panel) != 1:
            raise ValueError("Each data panel needs exactly one source or action.")
        if "source" in panel:
            source = panel["source"]
            if not isinstance(source, dict):
                raise ValueError("A source must be an object.")
            if "box" in source:
                _object(source, ("box",), ("project",))
                _text(source["box"], NAME)
            else:
                _object(source, ("app", "data"))
                _text(source["app"], PROJECT)
                _text(source["data"], IDENTIFIER)
            if "project" in source:
                _text(source["project"], PROJECT)
        if "action" in panel:
            action = panel["action"]
            if isinstance(action, dict):
                _object(action, ("app", "name"))
                _text(action["app"], PROJECT)
                _text(action["name"], IDENTIFIER)
            else:
                _text(action, NAME)
            if not isinstance(panel.get("params", {}), dict):
                raise ValueError("Action params must be an object.")
        if not isinstance(panel.get("params", {}), dict):
            raise ValueError("Panel params must be an object.")
        if "show" in panel:
            _text(panel["show"], re.compile(r"[a-zA-Z0-9_.-]{1,128}"))
        if "format" in panel and panel["format"] not in ("number", "bytes", "duration", "percent", "time", "text"):
            raise ValueError("Unknown value format.")
        if any(key in panel for key in ("kind", "y")) and panel["type"] != "chart":
            raise ValueError("Only chart panels accept kind and y options.")
        if "kind" in panel and panel["kind"] not in ("line", "area", "bar"):
            raise ValueError("Chart kind must be line, area or bar.")
        if "y" in panel and panel["y"] not in ("zero", "auto"):
            raise ValueError("Chart y minimum must be zero or auto.")
        if "live" in panel:
            _text(panel["live"], re.compile(r"[a-zA-Z0-9_.-]{1,128}"))
        if "ext" in panel and not isinstance(panel["ext"], dict):
            raise ValueError("Panel ext must be an object.")
    if "ext" in layout and not isinstance(layout["ext"], dict):
        raise ValueError("Layout ext must be an object.")
    _metadata(layout)
    if not allow_overlap and (reasons := overlap_reasons(layout)):
        raise ValueError(' '.join(reasons))
    return layout


def _read(directory, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "r") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("Layout must be a plain file with one link.")
        if st.st_size > 256 * 1024:
            raise ValueError("Layout exceeds 256 KiB.")
        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("Layout contains duplicate fields.")
                result[key] = value
            return result
        raw = stream.read(256 * 1024 + 1)
        if len(raw.encode("utf-8")) > 256 * 1024:
            raise ValueError("Layout exceeds 256 KiB.")
        return json.loads(raw, object_pairs_hook=pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid JSON number.")))


def load_layouts(assets, overrides=Path("/data/layouts")):
    records = {}
    for path, override in ((Path(assets) / "layouts", False), (Path(overrides), True)):
        try:
            directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        try:
            names = sorted(name for name in os.listdir(directory) if name.endswith(".json"))
            if len(names) > 64:
                raise ValueError("A layout directory contains more than 64 JSON files.")
            for name in names:
                identifier = name[:-5]
                record = {"id": identifier, "override": override, "document": None, "error": None}
                try:
                    _text(identifier, IDENTIFIER)
                    document = validate_layout(_read(directory, name), allow_overlap=True)
                    if document["id"] != identifier:
                        raise ValueError("Layout id must match its filename.")
                    record["document"] = document
                    if warnings := overlap_reasons(document):
                        record['warnings'] = warnings
                except (OSError, ValueError, UnicodeError, RecursionError) as exc:
                    if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
                        record["error"] = "This layout is a symbolic link. Download is unavailable. Use Delete for a local layout or Revert to restore the shipped layout."
                    elif isinstance(exc, OSError):
                        record["error"] = "This layout file cannot be read safely. Download is unavailable. Use Delete for a local layout or Revert to restore the shipped layout."
                    elif str(exc) == "Layout must be a plain file with one link.":
                        record["error"] = "This layout must be a plain file with one link. Download is unavailable. Ask the box owner to replace it, or use Delete for a local layout or Revert to restore the shipped layout."
                    elif str(exc) == "Layout exceeds 256 KiB.":
                        record["error"] = "This layout exceeds 256 KiB. Download is unavailable. Use Delete for a local layout or Revert to restore the shipped layout."
                    else:
                        record["error"] = "This layout file is damaged. Download it to keep a copy, then Delete a local layout or Revert to restore the shipped layout."
                records[identifier] = record
        finally:
            os.close(directory)
    return {"layouts": list(records.values())}
