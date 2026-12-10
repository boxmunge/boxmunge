# SPDX-License-Identifier: Apache-2.0
"""Setup and migration documentation keeps the required removal order."""
import pytest


@pytest.mark.parametrize('document,section', [
    ('docs/on-server/OPERATIONS.md', '### User-namespace remapping'),
    ('docs/PLUGIN_API.md', '### Passkeys and plugin lifecycle'),
])
def test_setup_docs_explain_remapping_and_removal_order(document, section):
    from pathlib import Path
    content = Path(document).read_text().split(section, 1)[1].split('\n### ', 1)[0]
    assert 'Plugins, the UI and app keys need a remapped box.' in content
    assert 'Migration and rollback refuse while' in content
    for command in ('userns-migrate', 'plugin remove', 'ui app-keys remove', 'ui teardown'):
        assert command in content

