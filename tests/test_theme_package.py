# SPDX-License-Identifier: Apache-2.0
import os
import struct
import pytest
from tests.theme_helpers import SOURCE, package, save, font
from boxmunge.theme_package import ThemeValidationError, validate_package


@pytest.mark.parametrize("theme", SOURCE["themes"])
def test_builtin_export_passes(tmp_path, theme):
    root, document = package(tmp_path, theme)
    result = validate_package(root)
    assert result.metadata["id"] == "custom-theme"
    assert b"--bm-dark-bg:" in result.assets["tokens.css"]
    assert b'data-theme="custom-theme"' in result.assets["tokens.css"]
    assert b'data-theme="graphite"' not in result.assets["tokens.css"]


@pytest.mark.parametrize(
    "key,value,reason",
    [
        ("format", "wrong", "format"),
        ("id", "graphite", "built-in"),
        ("id", "../bad", "id"),
        ("name", "<b>Lie</b>", "name"),
        ("name", "x\u202ey", "name"),
        ("name", "x" * 65, "name"),
        ("version", "01.2.3", "semver"),
        ("version", "1.2.3-01", "semver"),
        ("licence", "Made-Up-License", "SPDX"),
        ("fonts", {}, "fonts"),
        ("tokens", {"dark": {}}, "light"),
        ("unknown", True, "unknown"),
    ],
)
def test_metadata_refusals(tmp_path, key, value, reason):
    root, doc = package(tmp_path)
    doc[key] = value
    save(root, doc)
    with pytest.raises(ThemeValidationError, match=reason):
        validate_package(root)


@pytest.mark.parametrize(
    "data", [b"{", b"[]", b'{"format":1,"format":2}', b"\xff", b'{"x":NaN}']
)
def test_invalid_json(tmp_path, data):
    root, _ = package(tmp_path)
    (root / "theme.json").write_bytes(data)
    with pytest.raises(ThemeValidationError):
        validate_package(root)


def test_aggregate_token_css_and_contrast_failures(tmp_path):
    root, doc = package(tmp_path)
    doc["name"] = "<x>"
    doc["tokens"]["dark"]["text"] = doc["tokens"]["dark"]["surface-solid"]
    doc["tokens"]["light"].pop("size-1")
    save(root, doc)
    (root / "theme.css").write_text('*{display:none;content:"lie"}')
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    for text in ("name", "size-1", "contrast", "display", "content"):
        assert any(text in reason for reason in exc.value.reasons)


@pytest.mark.parametrize(
    "kind", ["symlink", "dirlink", "fifo", "extra", "nested", "rootlink"]
)
def test_unsafe_files(tmp_path, kind):
    root, _ = package(tmp_path)
    if kind == "symlink":
        (root / "theme.css").symlink_to(root / "theme.json")
    if kind == "dirlink":
        (root / "fonts").symlink_to(tmp_path)
    if kind == "fifo":
        os.mkfifo(root / "theme.css")
    if kind == "extra":
        (root / "evil.js").write_text("x")
    if kind == "nested":
        (root / "tex" / "nested").mkdir(parents=True)
    if kind == "rootlink":
        link = tmp_path / "link"
        link.symlink_to(root)
        root = link
    with pytest.raises(ThemeValidationError):
        validate_package(root)


@pytest.mark.parametrize(
    "name,size",
    [
        ("theme.css", 128 * 1024 + 1),
        ("theme.json", 256 * 1024 + 1),
        ("fonts/x.woff2", 1024 * 1024 + 1),
        ("tex/x.png", 512 * 1024 + 1),
    ],
)
def test_file_caps(tmp_path, name, size):
    root, _ = package(tmp_path)
    target = root / name
    target.parent.mkdir(exist_ok=True)
    target.write_bytes(b"x" * size)
    with pytest.raises(ThemeValidationError, match="size|limit"):
        validate_package(root)


def test_real_font_and_licensed_assets(tmp_path):
    root, doc = package(tmp_path)
    font(root, doc)
    assert b"Custom Font" in validate_package(root).assets["fonts.css"]


@pytest.mark.parametrize(
    "mutation",
    [
        "signature",
        "length",
        "short",
        "reserved",
        "licence",
        "escape",
        "family",
        "weight",
        "style",
        "count",
    ],
)
def test_font_refusals(tmp_path, mutation):
    root, doc = package(tmp_path)
    font(root, doc)
    data = bytearray((root / "fonts/x.woff2").read_bytes())
    if mutation == "signature":
        data[:4] = b"nope"
    if mutation == "length":
        data[8:12] = struct.pack(">I", len(data) + 1)
    if mutation == "short":
        data = data[:12]
    if mutation == "reserved":
        data[14:16] = b"xx"
    (root / "fonts/x.woff2").write_bytes(data)
    if mutation == "licence":
        (root / "fonts/OFL.txt").unlink()
    if mutation == "escape":
        doc["fonts"][0]["file"] = "../x.woff2"
    if mutation == "family":
        doc["fonts"][0]["family"] = 'X";color:red'
    if mutation == "weight":
        doc["fonts"][0]["weight"] = "400;display:none"
    if mutation == "style":
        doc["fonts"][0]["style"] = "oblique;"
    if mutation == "count":
        doc["fonts"] *= 9
    save(root, doc)
    with pytest.raises(ThemeValidationError):
        validate_package(root)


@pytest.mark.parametrize(
    "name,data,valid",
    [
        ("a.png", b"\x89PNG\r\n\x1a\nrest", True),
        ("a.webp", b"RIFF\x04\x00\x00\x00WEBP", True),
        ("a.png", b"<svg/>", False),
        ("a.webp", b"RIFFxxxxEVIL", False),
        ("a.svg", b"<svg/>", False),
    ],
)
def test_texture_signatures(tmp_path, name, data, valid):
    root, _ = package(tmp_path)
    (root / "tex").mkdir()
    (root / "tex" / name).write_bytes(data)
    if valid:
        assert validate_package(root)
    else:
        with pytest.raises(ThemeValidationError):
            validate_package(root)


def test_package_total_cap_and_entry_cap(tmp_path):
    root, _ = package(tmp_path)
    (root / "tex").mkdir()
    for i in range(9):
        (root / f"tex/{i}.png").write_bytes(
            b"\x89PNG\r\n\x1a\n" + b"x" * (512 * 1024 - 8)
        )
    with pytest.raises(ThemeValidationError, match="package.*limit"):
        validate_package(root)


@pytest.mark.parametrize(
    "field,value",
    [("style", []), ("weight", []), ("file", []), ("licence", []), ("family", [])],
)
def test_malformed_font_fields_collect_reasons(tmp_path, field, value):
    root, doc = package(tmp_path)
    font(root, doc)
    doc["fonts"][0][field] = value
    save(root, doc)
    with pytest.raises(ThemeValidationError):
        validate_package(root)


def test_entry_limit(tmp_path):
    root, _ = package(tmp_path)
    (root / "tex").mkdir()
    for i in range(130):
        (root / f"tex/{i}.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    with pytest.raises(ThemeValidationError, match="entry count"):
        validate_package(root)


def test_missing_manifest(tmp_path):
    root, _ = package(tmp_path)
    (root / "theme.json").unlink()
    with pytest.raises(ThemeValidationError, match="missing theme.json"):
        validate_package(root)


def test_css_utf8(tmp_path):
    root, _ = package(tmp_path)
    (root / "theme.css").write_bytes(b"\xff")
    with pytest.raises(ThemeValidationError, match="UTF-8"):
        validate_package(root)


@pytest.mark.parametrize("mode", ["dark", "light"])
@pytest.mark.parametrize(
    "name", ["text", "danger", "risk-passkey", "focus", "on-accent"]
)
def test_each_contrast_refusal(tmp_path, mode, name):
    root, doc = package(tmp_path)
    doc["tokens"][mode][name] = doc["tokens"][mode][
        "accent" if name == "on-accent" else "surface-solid"
    ]
    save(root, doc)
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    assert any(
        mode + "/" + name in reason and "contrast" in reason
        for reason in exc.value.reasons
    )


def test_literal_gradient_colours_are_part_of_contrast_floor(tmp_path):
    from boxmunge.theme_contrast import check_contrast

    root, doc = package(tmp_path)
    doc["tokens"]["dark"]["bg-image"] = "linear-gradient(#ffffff, #ffffff)"
    save(root, doc)
    assert any("dark/" in r and "contrast" in r for r in check_contrast(doc["tokens"]))
    with pytest.raises(ThemeValidationError, match="contrast"):
        validate_package(root)


@pytest.mark.parametrize("key", ["format", "id", "name", "version", "licence", "fonts", "tokens"])
def test_missing_manifest_field_is_reported_once(tmp_path, key):
    root, doc = package(tmp_path)
    del doc[key]
    save(root, doc)
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    assert len(exc.value.reasons) == 1
    assert f"theme.json/{key}:" in exc.value.reasons[0]
    assert "Add" in exc.value.reasons[0]


@pytest.mark.parametrize("mode", ["dark", "light"])
def test_missing_token_has_no_follow_on_contrast_error(tmp_path, mode):
    root, doc = package(tmp_path)
    del doc["tokens"][mode]["accent"]
    save(root, doc)
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    assert len(exc.value.reasons) == 1
    assert f"{mode}/accent: missing token" in exc.value.reasons[0]
    assert "Add" in exc.value.reasons[0]
    assert "cannot measure contrast" not in str(exc.value)


def test_bad_token_does_not_hide_other_variant_contrast_or_css_errors(tmp_path):
    root, doc = package(tmp_path)
    doc["tokens"]["dark"]["accent"] = []
    doc["tokens"]["light"]["text"] = doc["tokens"]["light"]["surface-solid"]
    save(root, doc)
    (root / "theme.css").write_text(".card{width:100px}")
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    assert any("dark/accent:" in r for r in exc.value.reasons)
    assert any("light/text: contrast" in r for r in exc.value.reasons)
    assert any("theme.css: Line 1" in r and "width" in r for r in exc.value.reasons)
    assert not any("cannot measure contrast" in r for r in exc.value.reasons)


def test_json_syntax_error_has_location_and_no_parser_text(tmp_path):
    root, _ = package(tmp_path)
    (root / "theme.json").write_text('{\n "id":\n}')
    with pytest.raises(ThemeValidationError) as exc:
        validate_package(root)
    assert len(exc.value.reasons) == 1
    reason = exc.value.reasons[0]
    assert "line 3" in reason and "Fix" in reason
    assert "Expecting" not in reason and "char " not in reason
