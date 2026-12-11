# SPDX-License-Identifier: Apache-2.0
"""Dashboard manifest examples stay valid against the installed contracts."""
import re
from pathlib import Path

import pytest
import yaml

from boxmunge.admin_manifest import contract
from boxmunge.plugin_manifest import problems, release_manifest


DOC = (Path(__file__).resolve().parents[1] / "docs/plugins/CUSTOM_DASHBOARDS.md").read_text()
SNIPPETS = re.findall(r"^```ya?ml\n(.*?)^```", DOC, re.M | re.S)


def test_manifest_examples_are_present():
    assert SNIPPETS
    assert any("plugin" in yaml.safe_load(snippet) for snippet in SNIPPETS)
    assert any("admin" in yaml.safe_load(snippet) for snippet in SNIPPETS)


@pytest.mark.parametrize("snippet", SNIPPETS)
def test_manifest_example_validates(snippet):
    manifest = yaml.safe_load(snippet)
    assert isinstance(manifest, dict)
    assert problems(manifest) == []
    if "plugin" in manifest:
        release_manifest(manifest)
    else:
        assert set(manifest) == {"admin"}
        # The guide merges this fragment into a project declaring web.
        contract({"project": "shop", "services": {"web": {}}, **manifest})
