# SPDX-License-Identifier: Apache-2.0
"""Root-held cosmetic preferences; the gate trusts only this box state."""
import hashlib
import json
import os
from contextlib import ExitStack
from pathlib import Path

from boxmunge import theme_store
from boxmunge.api import root_state
from boxmunge.api.admission import canonical
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.state import StateError

DEFAULT_THEME = 'graphite'
DEFAULT_MODE = 'dark'
MODES = ('auto', 'light', 'dark')


class AppearanceUnreadable(ActionError):
    """Only this state failure permits default cosmetics on the gate pages."""

    def __init__(self, file, reason):
        super().__init__(ErrorCode.FAILED,
            f'Cannot read box appearance at {file}: {reason}. As supervisor, repair '
            f'the JSON and ensure {file} is a plain root-owned 0600 file in '
            f'the root-owned 0700 directory {file.parent}, or move only this '
            'appearance file aside to reset the preference.',
            {'reason': 'appearance_unreadable'})


def theme_ids():
    source = Path(__file__).resolve().parents[1] / 'theme_tokens.json'
    return tuple(json.loads(read_text_nofollow(source, limit=256 * 1024))['themes'])


def problem(params):
    if params['theme'] not in theme_ids() and not theme_store.valid_id(params['theme']):
        return 'Unknown theme. Valid themes: ' + ', '.join(theme_ids()) + '.'
    if params['mode'] not in MODES:
        return 'Unknown mode. Valid modes: ' + ', '.join(MODES) + '.'
    return None


def require_ui(grant):
    if (grant.release or {}).get('role', 'ui') != 'ui':
        raise ActionError(ErrorCode.FORBIDDEN, 'Only a UI-role plugin can change the box appearance.')


def stored(paths):
    file = paths.config / 'ui-state' / 'appearance.json'
    try:
        text = root_state.read(file, limit=4096)
        if text is None:
            return {}
        value = json.loads(text)
        if (not isinstance(value, dict) or set(value) - {'theme', 'mode'}
                or any(not isinstance(item, str) for item in value.values())):
            raise ValueError('expected theme and mode strings')
        return value
    except FileNotFoundError:
        return {}
    except (OSError, StateError, ValueError, TypeError) as exc:
        if isinstance(exc, PermissionError) and os.geteuid() != 0:
            raise
        raise AppearanceUnreadable(file, exc) from exc


def read(paths):
    value = stored(paths)
    theme = value.get('theme', DEFAULT_THEME)
    # Preserve a custom selection so consumers can report an explicit fallback.
    if theme not in theme_ids() and not theme_store.valid_id(theme):
        theme = DEFAULT_THEME
    return {'theme': theme,
            'mode': value.get('mode') if value.get('mode') in MODES else DEFAULT_MODE}


def warning(paths):
    value = stored(paths)
    warnings = []
    if 'theme' in value and value['theme'] not in theme_ids():
        try:
            records = theme_store.listing(paths)
        except (OSError, ValueError) as exc:
            if isinstance(exc, PermissionError) and os.geteuid() != 0:
                raise
            raise CustomThemeUnreadable(value['theme'], str(exc)) from exc
        record = next((r for r in records if r['id'] == value['theme']), None)
        if record is not None:
            if 'error' in record:
                raise CustomThemeUnreadable(value['theme'], record['error'])
        elif theme_store.valid_id(value['theme']):
            raise CustomThemeUnreadable(value['theme'], 'theme is not installed')
        else:
            warnings.append(f"Unknown stored theme {value['theme']!r}; using {DEFAULT_THEME}. Valid themes: {', '.join(theme_ids())}.")
    if 'mode' in value and value['mode'] not in MODES:
        warnings.append(f"Unknown stored mode {value['mode']!r}; using {DEFAULT_MODE}. Valid modes: {', '.join(MODES)}.")
    return ' '.join(warnings)


def write(paths, params):
    reason = problem(params)
    if reason:
        raise ActionError(ErrorCode.INVALID_PARAMS, reason)
    if params['theme'] in theme_ids():
        _write_locked(paths, params)
    else:
        with ExitStack() as stack:
            try:
                parent = stack.enter_context(theme_store.locked(paths))
                theme_store.valid_installed(parent, params['theme'])
            except (OSError, ValueError) as exc:
                why = 'theme is not installed' if isinstance(exc, FileNotFoundError) else str(exc)
                raise ActionError(ErrorCode.INVALID_PARAMS,
                    f"Cannot select theme {params['theme']!r}: {why}. Valid built-ins: "
                    + ', '.join(theme_ids()) + '. Run sudo boxmunge-server ui theme list for installed themes.') from exc
            _write_locked(paths, params)
    return dict(params)


def plan(params, paths):
    return {'version': 1, 'state': hashlib.sha256(canonical(params).encode()).hexdigest(), 'targets': dict(params)}


def _write_locked(paths, params):
    # The removal command takes this same config/ui-state/appearance.lock.
    file = root_state.path(paths, 'appearance.json')
    with root_state.lock(file.with_suffix('.lock')):
        root_state.write(file, canonical(params))


class CustomThemeUnreadable(ValueError):
    def __init__(self, identity, reason):
        super().__init__(f"Selected theme {identity!r} cannot be read: {reason}. "
            "Run sudo boxmunge-server ui theme list for the reason, then reinstall it "
            "or select a built-in theme. The gate and starter show the default meanwhile.")
