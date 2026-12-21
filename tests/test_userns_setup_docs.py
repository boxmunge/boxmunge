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
    assert 'The migration that 0.12.10 runs, and' in content and 'refuse while' in content
    for command in ('userns-migrate', 'plugin remove', 'ui app-keys remove', 'ui teardown'):
        assert command in content
    # 0.12.10 has no removal commands, and 0.13 always leaves an empty ui-state.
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
        text = ' '.join(text.split())
        for phrase in ('required from 0.13.0', '0.12.10', 'one to two minutes',
                       'usual restart', '48-hour', '--accept-no-offsite-backup',
                       '`YES`', 'rollback'):
            assert phrase in text
    assert 'boxmunge-userns-commit.timer' in operations
    assert 'userns-soak.json' in operations
    assert 'wait until the migration is committed' in operations


def test_upgrade_docs_explain_outage_and_recovery():
    import json
    from pathlib import Path
    note = json.loads(Path('upgrade-notes/0.13.0/0.13.0-required-userns.json').read_text())
    for text in (note['change'], Path('docs/on-server/UPGRADING.md').read_text(),
                 Path('docs/on-server/OPERATIONS.md').read_text()):
        text = ' '.join(text.split())
        for phrase in ('one to two minutes', '70-80 s', 'empty 502', 'then no answer',
                       '503 maintenance page appears only near the end', 'later 0.12.x bridge'):
            assert phrase in text
    recovery = json.loads(Path(
        'upgrade-notes/0.13.0/0.13.0-interrupted-upgrade-recovery.json').read_text())
    rollback = json.loads(Path(
        'upgrade-notes/0.13.0/0.13.0-rollback-ui-stops.json').read_text())
    for text in (recovery['change'], Path('docs/on-server/UPGRADING.md').read_text(),
                 Path('docs/on-server/OPERATIONS.md').read_text()):
        text = ' '.join(text.split())
        for phrase in ('sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate',
                       'sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback',
                       'Re-running the upgrade alone refuses',
                       'sudo systemctl restart boxmunge-health.timer', 'within minutes'):
            assert phrase in text
    for text in (rollback['change'], Path('docs/on-server/UPGRADING.md').read_text(),
                 Path('docs/on-server/OPERATIONS.md').read_text()):
        text = ' '.join(text.split()).replace('`', '')
        for phrase in ('0.13 to 0.12.10', 'stops the UI and plugins',
                       'Their config and data are kept', 'REFUSED', 'expected'):
            assert phrase in text
