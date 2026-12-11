# SPDX-License-Identifier: Apache-2.0
"""Kernel notifications for changes in the host's private UI state."""
import ctypes
import errno
import os
import select
import struct
import sys
import time
import threading

from boxmunge.api import root_state
from boxmunge.fs_walk import open_dir_path
from boxmunge.state import StateError


class _KernelEvents:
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
            if self.queue is not None:
                events = self.queue.control(None, 8, remaining)
                root_state._check(self.directory, root_state.OWNER, directory=True)
                invalid = select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_REVOKE
                if any(event.fflags & invalid for event in events):
                    raise StateError('The private UI directory changed. Reconnect after inspecting UI services over SSH.')
                return bool(events)
            poller = select.poll()
            poller.register(self.fd, select.POLLIN | select.POLLHUP | select.POLLERR)
            if not poller.poll(max(0, int(remaining * 1000))):
                return False
            root_state._check(self.directory, root_state.OWNER, directory=True)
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


_WATCHERS = {}
_WATCHERS_LOCK = threading.Lock()


class _SharedEvents:
    def __init__(self, paths, name, key):
        self.key = key
        self.watch = _KernelEvents(paths, name)
        self.condition = threading.Condition()
        self.generation, self.subscribers, self.error = 0, 0, None
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True, name="ui-state-events")

    def run(self):
        try:
            while not self.stopping.is_set():
                if self.watch.changed(0.2):
                    with self.condition:
                        self.generation += 1
                        self.condition.notify_all()
        except Exception as exc:
            with self.condition:
                self.error = exc
                self.condition.notify_all()
            with _WATCHERS_LOCK:
                if _WATCHERS.get(self.key) is self:
                    del _WATCHERS[self.key]
        finally:
            self.watch.close()

    def close(self):
        self.stopping.set()
        self.thread.join()


class StateEvents:
    """One kernel watcher per state directory, with independent subscribers.

    Each subscriber remembers its generation so one stream cannot consume a
    notification intended for another. Streams explicitly close subscriptions
    on every exit; cleanup never acquires locks from a garbage-collection hook.
    A failed watcher is retired so a reconnect gets a fresh checked watch.
    """
    def __init__(self, paths, name='ui-ceremonies.json'):
        self.shared = None
        # Validate on every subscription, including when the watcher is reused.
        directory = root_state.directory(paths)
        self.key = (str(directory.absolute()), name, root_state.OWNER)
        with _WATCHERS_LOCK:
            shared = _WATCHERS.get(self.key)
            fresh = shared is None or shared.error is not None
            if fresh:
                shared = _SharedEvents(paths, name, self.key)
                _WATCHERS[self.key] = shared
            with shared.condition:
                shared.subscribers += 1
                self.generation = shared.generation
            self.shared = shared
            if fresh:
                try:
                    shared.thread.start()
                except BaseException:
                    self.shared = None
                    del _WATCHERS[self.key]
                    shared.watch.close()
                    raise

    def changed(self, timeout):
        shared = self.shared
        if shared is None:
            raise OSError(errno.EBADF, 'UI change notifications are closed')
        with shared.condition:
            shared.condition.wait_for(lambda: shared.error is not None or
                shared.generation != self.generation, max(0, timeout))
            if shared.error is not None:
                raise shared.error
            changed = shared.generation != self.generation
            self.generation = shared.generation
            return changed

    def close(self):
        if self.shared is None:
            return
        with _WATCHERS_LOCK:
            shared, self.shared = self.shared, None
            if shared is None:
                return
            shared.subscribers -= 1
            if shared.subscribers:
                return
            if _WATCHERS.get(self.key) is shared:
                del _WATCHERS[self.key]
        shared.close()
