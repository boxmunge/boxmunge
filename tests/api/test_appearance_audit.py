# SPDX-License-Identifier: Apache-2.0
import json

from boxmunge.api.sessions import make_proof
from tests.api.test_appearance import PLUGIN, observe_only, shared

system = shared.system

def test_inline_appearance_audit_identifies_the_ui_session(system, paths):
    import hashlib
    invoker, _, session = observe_only(system, paths)
    params = {'theme': 'fathom', 'mode': 'auto'}
    invoker.invoke('appearance.set', params, PLUGIN,
                   session_proof=make_proof(shared.KEY, session, 'dashboard'))
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines()
               if json.loads(line)['action'] == 'appearance.set']
    assert [record['outcome'] for record in records] == ['accepted', 'succeeded']
    expected = {**params, '_ui_session': hashlib.sha256(session.encode()).hexdigest()}
    assert [record['params'] for record in records] == [expected, expected]
    assert session not in paths.audit_log.read_text()

