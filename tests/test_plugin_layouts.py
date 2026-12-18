# SPDX-License-Identifier: Apache-2.0
"""Layout fetches validate the complete bounded helper result before emitting bytes."""
import hashlib
import io
import json
import re
import shlex
import subprocess
import tarfile
from types import SimpleNamespace

import pytest

from boxmunge.bounded_run import OutputBudgetExceeded
from boxmunge.docker_run import docker_env


def document(identifier='ops'):
    return json.dumps({'format': 'boxmunge.layout/1', 'id': identifier}).encode() + b'\n'


def member(name='layouts/ops.json', raw=None, kind=tarfile.REGTYPE):
    return name, document() if raw is None else raw, kind


def archive(*members):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as output:
        for name, raw, kind in members:
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.uid, info.gid, info.mtime = kind, 0o600, 123, 456, 123456
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = 'layouts/other.json'
            info.size = len(raw) if kind == tarfile.REGTYPE else 0
            output.addfile(info, io.BytesIO(raw) if info.size else None)
    return stream.getvalue()


@pytest.fixture
def fetcher(paths, monkeypatch):
    from boxmunge import plugin_layouts as layouts
    from boxmunge.commands import plugin_layouts_cmd as command
    release = {'kind': 'source', 'source': 'dash.tar.gz', 'path': '.', 'ref': '',
               'commit_or_sha256': 'a' * 64, 'image_id': 'sha256:' + 'b' * 64,
               'version': '1.0.0', 'role': 'ui', 'previous': None}
    entries = {'dash': SimpleNamespace(release=release)}
    fake = SimpleNamespace(blob=archive(member()), rc=0, stderr=b'', calls=[], inspections=[], cleanups=[])
    monkeypatch.setattr(command, 'BoxPaths', lambda: paths)
    monkeypatch.setattr(command, 'installed', lambda p: entries)
    monkeypatch.setattr(command.os, 'geteuid', lambda: 1000)
    paths.audit_log.touch()

    def inspect(name, publisher):
        fake.inspections.append((name, publisher))
        return 'boxmunge-plugin-' + name + '-data'

    def bounded(argv, **kwargs):
        fake.calls.append((argv, kwargs))
        if len(fake.blob) > kwargs['budget']:
            raise OutputBudgetExceeded(argv, 'stdout', kwargs['budget'])
        return subprocess.CompletedProcess(argv, fake.rc, fake.blob, fake.stderr)

    monkeypatch.setattr(layouts.plugin_storage, 'inspect', inspect)
    monkeypatch.setattr(layouts, 'run_bounded', bounded)
    monkeypatch.setattr(layouts, 'run', lambda *a, **kw: fake.cleanups.append((a, kw)))
    return command, layouts, fake, entries


def test_normalized_tar_and_counts_only_log(fetcher, paths, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member('layouts/zebra.json', document('zebra')), member())
    command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    with tarfile.open(fileobj=io.BytesIO(captured.out), mode='r:') as result:
        assert result.getnames() == ['layouts/ops.json', 'layouts/zebra.json']
        for info in result:
            assert info.isfile() and (info.uid, info.gid, info.mode, info.mtime) == (0, 0, 0o644, 0)
            assert info.uname == info.gname == ''
            assert result.extractfile(info).read() == document(info.name[8:-5])
    assert b'2 layouts' in captured.err
    assert hashlib.sha256(document()).hexdigest().encode() in captured.err
    record = json.loads(paths.audit_log.read_text().splitlines()[-1])
    assert record['action'] == 'plugin.layouts_fetch' and record['outcome'] == 'succeeded'
    assert record['params'] == {'plugin': 'dash', 'files': 2, 'bytes': len(document()) + len(document('zebra'))}
    assert fake.inspections == [('dash', {'kind': 'source', 'source': 'dash.tar.gz', 'path': '.'})]
    argv, options = fake.calls[0]
    assert argv[argv.index('--mount') + 1] == 'type=volume,src=boxmunge-plugin-dash-data,dst=/data,readonly'
    assert '--read-only' in argv and argv[argv.index('--network') + 1] == 'none'
    assert options['env'] == docker_env() and options['capture_output'] is True
    assert options['keep'] == options['budget'] == 17 * 1024 * 1024
    assert options['timeout'] <= 60
    assert fake.cleanups[0][0][0] == ['docker', 'rm', '-f', argv[argv.index('--name') + 1]]


def test_unfinished_save_leftovers_are_skipped_and_named(fetcher, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member(), member('layouts/.layout-abcd', raw=b'half'))
    command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    with tarfile.open(fileobj=io.BytesIO(captured.out), mode='r:') as result:
        assert result.getnames() == ['layouts/ops.json']
    assert b'Skipped layouts/.layout-abcd: an unfinished save left it behind' in captured.err


def test_the_audit_record_names_the_plugin_and_the_id_when_given(fetcher, paths, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member())
    command.cmd_plugin_layouts(['dash', '--id', 'ops'])
    record = json.loads(paths.audit_log.read_text().splitlines()[-1])
    assert record['params'] == {'plugin': 'dash', 'id': 'ops', 'files': 1, 'bytes': len(document())}


def test_single_layout_bytes_and_selection(fetcher, capsysbinary):
    command, _, fake, _ = fetcher
    command.cmd_plugin_layouts(['dash', '--id', 'ops'])
    assert capsysbinary.readouterr().out == document()
    script = fake.calls[0][0][-1]
    assert 'layouts/ops.json' in script and 'layouts/*' not in script


@pytest.mark.parametrize('identifier', ['../ops', 'OPS', 'a/b', '', 'a' * 64, 'a.json', 'ops;id', '-x'])
def test_bad_id_before_registry_or_helper(fetcher, monkeypatch, identifier, capsysbinary):
    command, _, fake, _ = fetcher
    monkeypatch.setattr(command, 'installed', lambda p: pytest.fail('invalid id reached registry'))
    with pytest.raises(SystemExit) as exc:
        command.cmd_plugin_layouts(['dash', '--id', identifier])
    assert exc.value.code == 1
    assert capsysbinary.readouterr().out == b''
    assert not fake.calls and not fake.inspections


@pytest.mark.parametrize('bad', [
    member(kind=tarfile.SYMTYPE), member(kind=tarfile.LNKTYPE),
    member(kind=tarfile.CHRTYPE), member(kind=tarfile.BLKTYPE), member(kind=tarfile.FIFOTYPE),
    member('layouts/nested', kind=tarfile.DIRTYPE), member('layouts', kind=tarfile.DIRTYPE),
    member('layouts/odd.txt'), member('layouts/../ops.json'), member('/layouts/ops.json'),
    member('other/ops.json'), member('layouts/.layout-abcd', kind=tarfile.SYMTYPE), member('layouts/UPPER.json'),
    member('layouts/nested/ops.json'), member('layouts//ops.json'),
])
def test_refuses_entire_fetch_naming_bad_entry(fetcher, bad, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member('layouts/valid.json', document('valid')), bad)
    with pytest.raises(SystemExit) as exc:
        command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    assert exc.value.code == 1 and captured.out == b''
    assert bad[0].encode() in captured.err


@pytest.mark.parametrize('raw', [b'[]', b'{', b'\xff', b'{"id":"other","format":"boxmunge.layout/1"}',
                                     b'{"id":"ops","format":"future"}', b'{"id":"ops","id":"ops","format":"boxmunge.layout/1"}'])
def test_refuses_invalid_document(fetcher, raw, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member(raw=raw))
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    assert captured.out == b'' and b'layouts/ops.json' in captured.err


def test_refuses_duplicate_member(fetcher, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(member(), member())
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['dash'])
    assert capsysbinary.readouterr().out == b''


@pytest.mark.parametrize('count,extra,success', [(64, 0, True), (65, 0, False), (1, 1, False)])
def test_file_count_and_size_limits(fetcher, count, extra, success, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = archive(*(member(f'layouts/a{i}.json', document(f'a{i}').ljust(256 * 1024 + extra)) for i in range(count)))
    if success:
        command.cmd_plugin_layouts(['dash'])
        assert capsysbinary.readouterr().out
    else:
        with pytest.raises(SystemExit):
            command.cmd_plugin_layouts(['dash'])
        assert capsysbinary.readouterr().out == b''


def test_total_cap_still_uses_run_bounded_and_cleans_up(fetcher, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob = b'x' * (17 * 1024 * 1024 + 1)
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['dash'])
    assert capsysbinary.readouterr().out == b'' and fake.cleanups


@pytest.mark.parametrize('root', [False, True])
def test_registry_plugin_only_root(fetcher, monkeypatch, root, capsysbinary):
    command, _, fake, entries = fetcher
    entries['dash'].release = {'publisher': {'issuer': 'issuer', 'subject': 'subject'}}
    monkeypatch.setattr(command.os, 'geteuid', lambda: 0 if root else 1000)
    if root:
        command.cmd_plugin_layouts(['dash'])
        assert capsysbinary.readouterr().out
        assert fake.inspections == [('dash', entries['dash'].release['publisher'])]
    else:
        with pytest.raises(SystemExit):
            command.cmd_plugin_layouts(['dash'])
        captured = capsysbinary.readouterr()
        assert captured.out == b'' and b'sudo boxmunge-server plugin-layouts dash' in captured.err
        assert not fake.inspections and not fake.calls


def test_unknown_plugin_before_volume_access(fetcher, capsysbinary):
    command, _, fake, _ = fetcher
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['missing'])
    captured = capsysbinary.readouterr()
    assert captured.out == b'' and b'Unknown plugin missing' in captured.err
    assert not fake.inspections and not fake.calls


@pytest.mark.parametrize('release', [None, {}])
def test_root_legacy_plugin_without_data_identity_is_explained(fetcher, monkeypatch, release, capsysbinary):
    command, _, fake, entries = fetcher
    entries['dash'].release = release
    monkeypatch.setattr(command.os, 'geteuid', lambda: 0)
    with pytest.raises(SystemExit) as exc:
        command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    assert exc.value.code == 1 and captured.out == b'' and b'data storage identity' in captured.err
    assert not fake.calls


@pytest.mark.parametrize('blob,rc', [(archive(), 0), (b'', 3)])
def test_no_edited_layouts_is_empty_tar(fetcher, blob, rc, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob, fake.rc = blob, rc
    command.cmd_plugin_layouts(['dash'])
    captured = capsysbinary.readouterr()
    assert b'no edited layouts' in captured.err
    with tarfile.open(fileobj=io.BytesIO(captured.out)) as result:
        assert result.getnames() == []


@pytest.mark.parametrize('blob,rc', [(b'garbage', 0), (archive(member()), 2), (b'', 3)])
def test_failed_or_missing_single_fetch_emits_nothing(fetcher, blob, rc, capsysbinary):
    command, _, fake, _ = fetcher
    fake.blob, fake.rc = blob, rc
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['dash', '--id', 'ops'])
    assert capsysbinary.readouterr().out == b''


def test_failed_audit_emits_nothing(fetcher, paths, capsysbinary):
    command, _, _, _ = fetcher
    paths.audit_log.unlink()
    with pytest.raises(SystemExit):
        command.cmd_plugin_layouts(['dash'])
    assert capsysbinary.readouterr().out == b''


def test_identifier_matches_editor():
    from boxmunge.plugin_layouts import IDENTIFIER
    from plugins.dashboard_layouts import IDENTIFIER as editor_identifier
    assert IDENTIFIER.pattern == editor_identifier.pattern


def test_registered_command_surface():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.help import HELP_TEXT
    from boxmunge.commands.usage import USAGE
    from boxmunge.shell import ALLOWED_COMMANDS, operator_only_reason
    assert 'plugin-layouts' in COMMANDS and 'plugin-layouts' in ALLOWED_COMMANDS
    assert '--id' in USAGE['plugin-layouts'] and 'plugin-layouts' in HELP_TEXT
    assert operator_only_reason('plugin-layouts', ['dash']) is None


def test_termination_unwinds_helper_cleanup(fetcher, monkeypatch, capsysbinary):
    import signal
    from boxmunge import cli
    from boxmunge.termination import Terminated
    command, layouts, fake, _ = fetcher

    def terminated(*args, **kwargs):
        raise Terminated(signal.SIGTERM)

    monkeypatch.setattr(layouts, 'run_bounded', terminated)
    with pytest.raises(SystemExit) as exc:
        cli._run('plugin-layouts', command.cmd_plugin_layouts, ['dash'])
    assert exc.value.code == 128 + signal.SIGTERM
    assert fake.cleanups and capsysbinary.readouterr().out == b''


@pytest.mark.parametrize('case', ['files', 'empty', 'absent', 'symlink', 'subdirectory', 'hidden', 'single'])
def test_helper_script_uses_documented_tar_flags(fetcher, tmp_path, case):
    command, _, fake, _ = fetcher
    command.cmd_plugin_layouts(['dash', '--id', 'ops'] if case == 'single' else ['dash'])
    script = fake.calls[0][0][-1]
    assert set(re.findall(r'tar (-\w+)', script)) == {'-cf'}
    data = tmp_path / 'data'
    data.mkdir()
    layouts = data / 'layouts'
    if case != 'absent':
        layouts.mkdir()
    if case in ('files', 'single'):
        (layouts / 'ops.json').write_bytes(document())
    if case == 'single':
        (layouts / 'other').mkdir()
    if case == 'subdirectory':
        (layouts / 'other').mkdir()
    if case == 'hidden':
        (layouts / '.layout-abcd').write_bytes(b'unfinished')
    if case == 'symlink':
        layouts.rmdir()
        layouts.symlink_to(tmp_path, target_is_directory=True)
    result = subprocess.run(['sh', '-c', script.replace('cd /data', 'cd ' + shlex.quote(str(data)))], capture_output=True)
    if case in ('empty', 'absent'):
        assert result.returncode == 3 and result.stdout == b''
    else:
        assert result.returncode == 0
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as stream:
            items = list(stream)
            if case in ('files', 'single'):
                assert [m.name for m in items] == ['layouts/ops.json']
            elif case == 'symlink':
                assert items[0].issym() and items[0].name == 'layouts'
            elif case == 'subdirectory':
                assert items[0].isdir() and items[0].name == 'layouts/other'
            else:
                assert items[0].name == 'layouts/.layout-abcd'
