# SPDX-License-Identifier: Apache-2.0
"""Identifiers are checked before constructing or reading record paths."""
from unittest.mock import Mock

import pytest

from boxmunge.api.jobs import JobStore
from boxmunge.api.invoke import Invoker
from boxmunge.api.result import ActionError, ErrorCode


@pytest.mark.parametrize("identifier", [None, 12, "", "not-a-job", "A" * 25, "A" * 27, "/"])
def test_record_paths_require_ulids(paths, identifier):
    store = JobStore(paths, result_schemas=lambda _: None)
    store._load = Mock(side_effect=AssertionError("Record reader must not be called"))
    assert store.get(identifier) is None
    assert store.events(identifier) == []
    store._load.assert_not_called()
    with pytest.raises(ValueError, match="ULID"):
        paths.job_lock(identifier)
    with pytest.raises(ActionError) as exc:
        Invoker._existing_plugin_job(None, None, {}, None, {"approval_id": identifier})
    assert exc.value.code is ErrorCode.APPROVAL_INVALID


def test_frontend_unit_has_no_host_privileges():
    from pathlib import Path
    unit = Path("systemd/boxmunge-apid@.service").read_text()
    # The mapped UID has no account, so systemd cannot resolve it for User=;
    # setpriv drops to it with nothing kept (tests/integration/
    # test_apid_units_systemd.py proves this under a real systemd).
    assert "\nUser=" not in unit and "\nGroup=" not in unit
    assert ("ExecStart=/usr/bin/setpriv --reuid=%i --regid=%i --clear-groups --inh-caps=-all "
            "--bounding-set=-all -- /opt/boxmunge/bin/boxmunge-apid --installed-uid %i\n") in unit
    assert "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP\n" in unit
    assert "NoNewPrivileges=yes\n" in unit
    assert "ReadWritePaths=" not in unit
