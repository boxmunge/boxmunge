# SPDX-License-Identifier: Apache-2.0
from boxmunge.health_checks.app_admin import check_app_admin
from boxmunge.health_checks.jobs_runner import ShowFailed


def test_failed_unit_is_an_error_with_the_fix(paths):
    check = check_app_admin(paths, show=lambda: {'ActiveState': 'failed', 'Result': 'exit-code'})
    assert check.status == 'error' and 'boxmunge-app-admin.service failed (exit-code)' in check.detail
    assert 'reset-failed' in check.detail and 'ui app-keys heal' in check.detail


def test_active_or_absent_unit_is_ok(paths):
    assert check_app_admin(paths, show=lambda: {'ActiveState': 'active'}).status == 'ok'
    assert check_app_admin(paths, show=lambda: {}).status == 'ok'


def test_unreadable_state_warns(paths):
    def show():
        raise ShowFailed('no systemd')
    assert check_app_admin(paths, show=show).status == 'warn'
