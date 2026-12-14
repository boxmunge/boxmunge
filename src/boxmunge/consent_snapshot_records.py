# SPDX-License-Identifier: Apache-2.0
"""Root snapshot publication records, with sudo's caller identity."""
import json
import os
from contextlib import contextmanager

from boxmunge.api.audit import audit_record
from boxmunge.api.audit_seal import SealError, seal
from boxmunge.fs_nofollow import open_regular_nofollow


@contextmanager
def record_operation(paths, operation, project):
    """Pin a writable audit log before changing consent; record the outcome after."""
    try:
        fd = open_regular_nofollow(paths.audit_log, os.O_WRONLY | os.O_APPEND)
    except FileNotFoundError:
        try:
            seal(paths)
        except SealError as exc:
            raise OSError(str(exc)) from exc
        fd = open_regular_nofollow(paths.audit_log, os.O_WRONLY | os.O_APPEND)
    params = {'project': project, 'sudo_uid': os.environ.get('SUDO_UID'),
              'sudo_user': os.environ.get('SUDO_USER'), 'old_hash': None, 'new_hash': None}
    def append(outcome, message=None):
        record = audit_record('uid:' + os.environ.get('SUDO_UID', str(os.geteuid())),
                              'plugin-consent.' + operation, outcome, params=params, message=message)
        body = (json.dumps(record, sort_keys=True) + '\n').encode()
        if os.write(fd, body) != len(body):
            raise OSError('Short write to the consent snapshot audit log.')
        os.fsync(fd)
    try:
        try:
            yield params
        except (OSError, ValueError, RecursionError) as exc:
            append('refused', str(exc))
            raise
        else:
            append('succeeded')
    finally:
        os.close(fd)
