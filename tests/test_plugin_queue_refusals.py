# SPDX-License-Identifier: Apache-2.0
"""Unusable queue entries leave an outcome and a bounded rejected record."""
import json
import os
import stat

import pytest

from tests.test_plugin_redeploy import REQUEST


@pytest.mark.parametrize('kind', ['fifo', 'symlink', 'hardlink'])
@pytest.mark.parametrize('valid_name', [False, True])
def test_queue_oddity_has_result_and_rejected_entry(paths, tmp_path, kind, valid_name):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    outside = tmp_path / 'untouched'
    outside.write_text(json.dumps(REQUEST))
    name = REQUEST['id'] + '.json' if valid_name else kind
    queued = spool.queue / name
    if kind == 'fifo':
        os.mkfifo(queued)
    elif kind == 'symlink':
        queued.symlink_to(outside)
    else:
        os.link(outside, queued)
    mode = queued.lstat().st_mode
    assert list(spool.claims()) == []
    results = list(spool.results.glob('*.result.json'))
    assert len(results) == 1
    outcome = json.loads(results[0].read_text())
    assert outcome['status'] == 'refused'
    assert 'rejected/' in outcome['reason']
    rejected = list(spool.rejected.iterdir())
    assert len(rejected) == 1
    assert stat.S_IFMT(rejected[0].lstat().st_mode) == stat.S_IFMT(mode)
    assert outside.read_text() == json.dumps(REQUEST)
    assert not os.path.lexists(queued)
    assert not list(spool.processing.iterdir())


@pytest.mark.parametrize('kind', ['fifo', 'symlink', 'hardlink'])
def test_rejected_oddities_are_bounded(paths, tmp_path, monkeypatch, kind):
    from boxmunge.plugin_spool import Spool
    from boxmunge import plugin_spool_retention as retention
    monkeypatch.setattr(retention, 'MAX_REJECTED', 2)
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    outside = tmp_path / 'untouched'
    outside.write_text('kept')
    for number in range(4):
        queued = spool.queue / f'{number:016x}.json'
        if kind == 'fifo':
            os.mkfifo(queued)
        elif kind == 'symlink':
            queued.symlink_to(outside)
        else:
            os.link(outside, queued)
    assert list(spool.claims()) == []
    assert len(list(spool.rejected.iterdir())) == 2
    assert outside.read_text() == 'kept'
