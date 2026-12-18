# SPDX-License-Identifier: Apache-2.0
"""Explain source plugin compatibility before preparing an older release."""
from boxmunge.paths import BoxPaths


def source_plugin_refusal(paths: BoxPaths, target: str) -> str:
    """0.13.0's registry reader cannot load source plugin registrations."""
    if target.split('+', 1)[0].split('-', 1)[0] != '0.13.0':
        return ''
    from boxmunge.plugin_store import installed
    names = sorted(name for name, grant in installed(paths).items()
                   if grant.release and grant.release.get('kind') == 'source')
    if not names:
        return ''
    plugins = '; '.join(f'source plugin {name}: sudo boxmunge-server plugin remove {name}'
                        for name in names)
    return (f'Refusing {target}: this release cannot read source plugin registrations. '
            f'Remove each source plugin before downgrading: {plugins}. '
            f'No downgrade was started. No blocklist entry was made by this refusal. '
            f'If an earlier failed attempt blocklisted {target}, clear that entry after '
            f'removing the plugins: sudo /opt/boxmunge/bin/boxmunge-upgrade '
            f'clear-blocklist {target}. Then retry force-target {target}.')
