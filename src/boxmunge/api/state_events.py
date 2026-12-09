# SPDX-License-Identifier: Apache-2.0
"""Kernel notifications for changes in the host's private UI state."""
import ctypes
import errno
import os
import select
import struct
import sys
import time

from boxmunge.api import root_state
from boxmunge.fs_walk import open_dir_path
from boxmunge.state import StateError


class StateEvents:
    def __init__(self, paths, name='ui-ceremonies.json'):
        self.directory = None
        self.fd, self.queue = None, None
        self.directory = open_dir_path(root_state.directory(paths))
        self.name = os.fsencode(name)
        try:
            root_state._check(self.directory, root_state.OWNER, directory=True)
            if sys.platform == 'linux':
                libc = ctypes.CDLL(None, use_errno=True)
                libc.inotify_init1.argtypes = [ctypes.c_int]
                libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
                self.fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
                if self.fd < 0:
                    raise OSError(ctypes.get_errno(), 'Cannot open UI change notifications')
                # The procfs path refers to our checked descriptor, never a mutable name.
                mask = 0x8 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800
                if libc.inotify_add_watch(self.fd, os.fsencode(f'/proc/self/fd/{self.directory}'), mask) < 0:
                    raise OSError(ctypes.get_errno(), 'Cannot watch private UI state')
            elif hasattr(select, 'kqueue'):
                self.queue = select.kqueue()
                self.fd = self.queue.fileno()
                event = select.kevent(self.directory, filter=select.KQ_FILTER_VNODE,
                    flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                    fflags=select.KQ_NOTE_WRITE | select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_REVOKE)
                self.queue.control([event], 0, 0)
            else:
                raise StateError('This host lacks UI change notifications. Run apid on a supported Linux host.')
        except BaseException:
            self.close()
            raise

    def changed(self, timeout):
        deadline = time.monotonic() + max(0, timeout)
        while self.fd is not None:
            remaining = max(0, deadline - time.monotonic())
            if not select.select([self.fd], [], [], remaining)[0]:
                return False
            root_state._check(self.directory, root_state.OWNER, directory=True)
            if self.queue is not None:
                events = self.queue.control(None, 8, 0)
                invalid = select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_REVOKE
                if any(event.fflags & invalid for event in events):
                    raise StateError('The private UI directory changed. Reconnect after inspecting UI services over SSH.')
                return bool(events)
            try:
                raw = os.read(self.fd, 64 * 1024)
            except BlockingIOError:
                continue
            offset, changed = 0, False
            while offset + 16 <= len(raw):
                _, mask, _, length = struct.unpack_from('iIII', raw, offset)
                name = raw[offset + 16:offset + 16 + length].rstrip(b'\0')
                offset += 16 + length
                if mask & (0x400 | 0x800 | 0x8000):
                    raise StateError('The private UI directory changed. Reconnect after inspecting UI services over SSH.')
                changed |= bool(mask & 0x4000) or name == self.name
            if changed:
                return True
            if time.monotonic() >= deadline:
                return False
        raise OSError(errno.EBADF, 'UI change notifications are closed')

    def close(self):
        if self.queue is not None:
            self.queue.close()
            self.queue = None
        elif self.fd is not None and self.fd >= 0:
            os.close(self.fd)
        self.fd = None
        if self.directory is not None:
            os.close(self.directory)
            self.directory = None

    def __del__(self):
        self.close()
