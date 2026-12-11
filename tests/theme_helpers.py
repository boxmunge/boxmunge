# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

SOURCE = json.loads(Path("src/boxmunge/theme_tokens.json").read_text())
SOURCE["themes"] = {
    key: {mode: value[mode] for mode in ("dark", "light")}
    for key, value in SOURCE["themes"].items()
}


def package(tmp_path, theme="graphite"):
    root = tmp_path / "package"
    root.mkdir(exist_ok=True)
    document = dict(
        format="boxmunge.theme/1",
        id="custom-theme",
        name="Custom theme",
        version="1.2.3",
        licence="MIT",
        fonts=[],
        tokens=json.loads(json.dumps(SOURCE["themes"][theme])),
    )
    save(root, document)
    return root, document


def save(root, document):
    (root / "theme.json").write_text(json.dumps(document))


def font(root, doc):
    (root / "fonts").mkdir()
    source = next(Path("ui-assets/fonts").glob("*.woff2"))
    (root / "fonts/x.woff2").write_bytes(source.read_bytes())
    (root / "fonts/OFL.txt").write_text("Font licence text")
    doc["fonts"] = [
        dict(
            family="Custom Font",
            file="fonts/x.woff2",
            weight="400",
            style="normal",
            licence="fonts/OFL.txt",
        )
    ]
    save(root, doc)
