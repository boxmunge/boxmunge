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
    assert 'The migration that 0.12.8 runs, and' in content and 'refuse while' in content
    for command in ('userns-migrate', 'plugin remove', 'ui app-keys remove', 'ui teardown'):
        assert command in content
    # 0.12.8 has no removal commands, and 0.13 always leaves an empty ui-state.
    assert '`config/ui-state`' in content and 'does not count' in content
    assert '`ui teardown` on 0.13 or later first'
    assert 'sudo rm -r <path>' in content in content



def test_operations_and_upgrading_explain_required_remapping_and_automatic_commit():
    from pathlib import Path
    operations = Path('docs/on-server/OPERATIONS.md').read_text().split(
        '### User-namespace remapping', 1)[1].split('\n### ', 1)[0]
    upgrading = Path('docs/on-server/UPGRADING.md').read_text().split(
        '# Upgrading from 0.9 or 0.10', 1)[0]
    for text in (operations, upgrading):
        for phrase in ('required from 0.13.0', '0.12.8', '2-3 minutes',
                       'usual restart', '48-hour', '--accept-no-offsite-backup',
                       '`YES`', 'rollback'):
            assert phrase in text
    assert 'boxmunge-userns-commit.timer' in operations
    assert 'userns-soak.json' in operations
    assert 'wait until the migration is committed' in operations


def test_upgrade_note_and_typed_prompt_share_the_outage_sentence():
    import json
    from pathlib import Path
    from boxmunge.userns.upgrade_notice import OUTAGE
    note = json.loads(Path('upgrade-notes/0.13.0/0.13.0-required-userns.json').read_text())
    assert OUTAGE in note['change']
    assert OUTAGE in Path('scripts/boxmunge-upgrade.d/usernsbridge.sh').read_text()
