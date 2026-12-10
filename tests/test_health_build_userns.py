# SPDX-License-Identifier: Apache-2.0
import pytest

from boxmunge.health_checks import build_worker
from boxmunge.health_checks.build_worker import check_build_account, check_build_userns


def _proc(tmp_path, **values):
    for setting, value in values.items():
        path = tmp_path / setting.replace('.', '/')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'{value}\n')
    return tmp_path


@pytest.mark.parametrize('values', [{}, {'kernel.apparmor_restrict_unprivileged_userns': 0,
                                         'kernel.unprivileged_userns_clone': 1,
                                         'user.max_user_namespaces': 63000}])
def test_a_debian_like_kernel_is_fine(tmp_path, values):
    assert check_build_userns(_proc(tmp_path, **values)).status == 'ok'


@pytest.mark.parametrize('setting, value', [('kernel.apparmor_restrict_unprivileged_userns', 1),
                                            ('kernel.unprivileged_userns_clone', 0),
                                            ('user.max_user_namespaces', 0)])
def test_a_refusing_kernel_warns_and_names_the_setting(tmp_path, setting, value):
    check = check_build_userns(_proc(tmp_path, **{setting: value}))
    assert check.status == 'warn' and f'{setting} = {value}' in check.detail
    assert 'Debian 13' in check.detail and 'sysctl --system' in check.detail


def test_a_usable_build_account_is_fine(monkeypatch):
    monkeypatch.setattr(build_worker, 'account_problem', lambda: None)
    monkeypatch.setattr(build_worker, 'step_ids_problem', lambda: None)
    assert check_build_account().status == 'ok'


def test_another_account_over_the_build_steps_ids_warns(monkeypatch):
    monkeypatch.setattr(build_worker, 'account_problem', lambda: None)
    monkeypatch.setattr(build_worker, 'step_ids_problem', lambda: '/etc/subuid gives deploy ids')
    check = check_build_account()
    assert check.status == 'warn' and 'deploy' in check.detail


def test_a_missing_build_account_warns_never_errors(monkeypatch):
    monkeypatch.setattr(build_worker, 'account_problem',
                        lambda: "the build workers' account boxmunge-build does not exist; run install.sh")
    check = check_build_account()
    assert check.status == 'warn' and 'every project build will fail' in check.detail
    assert 'boxmunge-build does not exist' in check.detail
