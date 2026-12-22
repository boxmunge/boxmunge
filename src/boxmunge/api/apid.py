# SPDX-License-Identifier: Apache-2.0
"""Unix action APIs for installed peers and explicit marked developer fixtures.

Installed services use their systemd sockets. --dev serves a marked fixture;
--dev-controls enables its test operator, and --dev-app maps explicit local
admin listeners to generated fixture signing keys. Neither dev flag applies
to installed mode.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Any

# Each mode imports what it serves inside its own branch: the gate and the
# per-plugin frontends never load the action set (tests/api/test_apid_imports).
from boxmunge.api.server import ServerError, UnixHTTPServer, prepare_socket_path
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.paths import BoxPaths

DEV_SOCKET_MODE = 0o600


def build_dev_app(root: Path, plugin: str, *, controls=False, dev_apps=()):
    """Build a marked fixture, with only explicitly selected test controls/apps."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.dev.fixture import require_fixture
    from boxmunge.api.dev.fixture_host import FixtureHost
    from boxmunge.api.invoke import Invoker
    from boxmunge.api.principal import Principal, Tier
    from boxmunge.api.server import ApiApp
    if controls or dev_apps:
        from boxmunge.api.dev.controls import build
        app = build(root, plugin, dev_apps=dev_apps)
        for value in dev_apps:
            project = value.partition("=")[0]
            print(f"TEST MODE local app {project}: BOXMUNGE_ADMIN_KEYS={root / 'state/app-public-keys' / project / 'keys.json'}", file=sys.stderr)
        return app
    require_fixture(root)
    paths = BoxPaths(root.resolve())
    invoker = Invoker(build_registry(), paths, FixtureHost(paths),
                      AuditLog(paths.audit_log, create=True), served_tiers=frozenset({Tier.OBSERVE}))
    return ApiApp(invoker, Principal.plugin(plugin), mode="dev")


def run_dev(root: Path, socket_path: Path, plugin: str, *, exit_on_stdin_eof: bool = False, controls=False, dev_apps=()) -> None:
    app = build_dev_app(root, plugin, controls=controls, dev_apps=dev_apps)
    _serve(app, root, socket_path, plugin, exit_on_stdin_eof=exit_on_stdin_eof)


def _serve(app, root, socket_path, plugin, *, exit_on_stdin_eof=False, activated_fd=None, idle_exit=False):
    if exit_on_stdin_eof:
        os.fstat(_STDIN_FD)  # a closed stdin must fail now, not leave the server unwatched
    if activated_fd is None:
        prepare_socket_path(socket_path)
    # Stop requests are held back until the handler is installed and we are inside
    # the try below, so a stop at any point after the bind unwinds through the
    # socket cleanup.
    held = signal.pthread_sigmask(signal.SIG_BLOCK, _STOP_SIGNALS)
    if idle_exit:
        from boxmunge.api.idle_exit import IdleExitServer
        server = IdleExitServer(socket_path, app, socket_mode=DEV_SOCKET_MODE, access_log=True,
                                activated_fd=activated_fd)
    else:
        server = UnixHTTPServer(socket_path, app, socket_mode=DEV_SOCKET_MODE, access_log=True,
                                activated_fd=activated_fd)
    live = _enable_live_state(app)
    _keep_metrics(app)
    stop = _ShutdownRequest(server)
    stop.start_stopper()
    for sig in _STOP_SIGNALS:
        signal.signal(sig, stop)
    watcher_failure: list[OSError] = []
    try:
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, held)
            if exit_on_stdin_eof:
                threading.Thread(target=_stop_at_stdin_eof, args=(stop, watcher_failure),
                                 daemon=True).start()
            if activated_fd is None:
                print(f"boxmunge-apid DEV MODE: serving the fixture box {root} on {socket_path} "
                      f"as plugin:{plugin}, {app._mode}: fixture host; explicitly mapped local apps may receive signed requests. TEST MODE. Ctrl-C stops.",
                      file=sys.stderr)
            else:
                print(f"boxmunge-apid: serving {app._mode} on its systemd socket.", file=sys.stderr)
            server.serve_forever()
            if getattr(server, "idled", False):
                print(f"boxmunge-apid: no requests for {server.idle_after:g} s; exiting. "
                      "Its systemd socket starts it again on the next request.", file=sys.stderr)
        finally:
            server.server_close()
            if activated_fd is None:
                unlink_nofollow(socket_path, missing_ok=True)
        unwatched = (f"cannot watch stdin for --exit-on-stdin-eof: {watcher_failure[0]}"
                     if watcher_failure else None)
        try:
            server.drain()  # nothing may still be running (or printing) as the interpreter exits
        except ServerError as e:
            raise ServerError(f"{e}; also {unwatched}" if unwatched else str(e)) from e
        if unwatched:
            raise ServerError(unwatched)
    finally:
        _flush_usage(app)
        stop.close()
        if live is not None:
            from boxmunge.api import live_state
            live_state.disable(live.paths)


def _enable_live_state(app):
    """The served box's live-state collector (api/live_state), for apps that
    run actions; it starts nothing until a dashboard or status screen reads."""
    invoker = getattr(app, "_invoker", None)
    if invoker is None:
        return None
    from boxmunge.api import live_state
    return live_state.enable(invoker.paths, invoker._host, invoker._result_schema_of)


def _keep_metrics(app):
    """Sample host metrics for apid's whole life, so the dashboard's charts
    open on the last 15 minutes instead of filling from empty. The process
    that serves plugins' actions (the app worker, or a dev fixture) also
    records the persisted usage history: one writer of its file."""
    invoker = getattr(app, "_invoker", None)
    if invoker is not None:
        invoker._host.keep_metrics()
        if app._mode in USAGE_MODES:
            invoker._host.keep_usage()


def _flush_usage(app):
    invoker = getattr(app, "_invoker", None)
    if invoker is not None and app._mode in USAGE_MODES:
        invoker._host.flush_usage()


USAGE_MODES = frozenset({"app-worker", "dev"})


_STDIN_FD = 0
_STOP_SIGNALS = frozenset({signal.SIGTERM, signal.SIGINT})


_STOP, _QUIT = b"x", b"q"


class _ShutdownRequest:
    """Ask serve_forever to return, from a signal handler or a watcher thread.

    It must only request: raising out of a handler lands in arbitrary
    socketserver code, and anything that takes a lock (starting a thread,
    Event.set) can deadlock when a second signal runs a nested handler on the
    thread that holds it. So a request is one non-blocking write to a pipe (the
    self-pipe trick); a stopper thread, started once beforehand, blocks reading
    it and then calls shutdown(), which blocks until serve_forever returns and
    so can never run on the main thread.

    The pipe is never closed: a watcher thread may still write to it, and
    run_dev ends the process. close() wakes the stopper with a distinct byte
    so it exits without calling shutdown(), which would hang if serve_forever
    never started."""

    def __init__(self, server: UnixHTTPServer) -> None:
        self._server = server
        self._read, self._write = os.pipe()
        os.set_blocking(self._write, False)
        self._closed = False

    def start_stopper(self) -> None:
        threading.Thread(target=self._stop_when_asked, daemon=True).start()

    def _stop_when_asked(self) -> None:
        if os.read(self._read, 1) == _STOP and not self._closed:
            self._server.shutdown()

    def __call__(self, signum: int, frame: Any) -> None:
        self._send(_STOP)

    def request(self) -> None:
        self._send(_STOP)

    def _send(self, byte: bytes) -> None:
        try:
            os.write(self._write, byte)
        except BlockingIOError:
            pass  # a full pipe already means "requested"

    def close(self) -> None:
        """Serving is over: late stop signals are ignored, the stopper exits."""
        for sig in _STOP_SIGNALS:
            signal.signal(sig, signal.SIG_IGN)
        self._closed = True
        self._send(_QUIT)


def _stop_at_stdin_eof(stop: _ShutdownRequest, failure: list[OSError]) -> None:
    """Stop the server when stdin closes, which is how a supervising process
    that is killed outright (no chance to signal us) still takes us down.
    A watcher that cannot read stops the server too, with a failure to report."""
    # Raw fd reads: a daemon thread blocked inside sys.stdin's buffered reader
    # holds its lock, and interpreter shutdown then aborts (SIGABRT) on it.
    try:
        while os.read(_STDIN_FD, 4096):
            pass
    except OSError as e:
        failure.append(e)
    stop.request()


def _require_plugin_identity(parser: argparse.ArgumentParser, uid: int) -> None:
    """The installed frontend runs as exactly its plugin's mapped host UID:
    a remap offset (a multiple of 65536, never 0) plus a plugin UID, with
    the same GID and no supplementary groups (setpriv in the unit)."""
    from boxmunge.plugin_store import PLUGIN_UIDS
    if uid < 65536 or uid % 65536 not in PLUGIN_UIDS:
        parser.error(f"--installed-uid {uid} is not a plugin's mapped host UID "
                     f"(remap offset + {PLUGIN_UIDS.start}..{PLUGIN_UIDS.stop - 1})")
    ids = (os.getuid(), os.geteuid(), os.getgid(), os.getegid())
    if ids != (uid,) * 4 or os.getgroups():
        parser.error(f"The installed frontend must run as its plugin's dedicated UID and GID {uid} "
                     f"with no supplementary groups; it runs as uid/euid/gid/egid {ids}, "
                     f"groups {os.getgroups()}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="boxmunge-apid",
        description="Serve installed peer APIs or an explicit marked developer fixture over a Unix socket.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dev", action="store_true",
                      help="serve a fixture box made by --make-fixture")
    mode.add_argument("--make-fixture", type=Path, metavar="DIR",
                      help="write a realistic fixture box into DIR (new or empty)")
    mode.add_argument("--app-worker", action="store_true", help="serve the private worker signing socket")
    mode.add_argument("--gate", action="store_true", help="serve the platform gate on its systemd socket")
    mode.add_argument("--installed-uid", type=int, metavar="HOST_UID", help="serve the plugin whose registered mapped UID matches this systemd instance")
    mode.add_argument("--installed-plugin", metavar="NAME", help="serve a root-registered plugin on its systemd socket")
    parser.add_argument("--dev-controls", action="store_true", help="with --dev: synthetic apps, login and software approvals; never real authentication")
    parser.add_argument("--dev-app", action="append", default=[], metavar="PROJECT=SOCKET",
                        help="with --dev: call this explicit local admin socket with generated fixture keys")
    parser.add_argument("--root", type=Path, metavar="DIR", help="fixture box to serve")
    parser.add_argument("--socket", type=Path, metavar="PATH", help="unix socket to listen on")
    parser.add_argument("--exit-on-stdin-eof", action="store_true",
                        help="with --dev: stop when stdin closes, so a supervising "
                             "process that dies cannot leave the server running")
    parser.add_argument("--plugin", default="dev", metavar="NAME",
                        help="plugin name the dev principal takes (default: dev)")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.make_fixture is not None and (args.root or args.socket):
        parser.error("--make-fixture takes only its directory")
    if args.dev and (args.root is None or args.socket is None):
        parser.error("--dev needs --root DIR and --socket PATH")
    if args.dev_app and not args.dev:
        parser.error("--dev-app only applies to --dev fixture mode")
    if args.dev_controls and not args.dev:
        parser.error("--dev-controls only applies to --dev fixture mode")
    if args.exit_on_stdin_eof and not args.dev:
        parser.error("--exit-on-stdin-eof only applies to --dev")
    installed = bool(args.gate or args.app_worker or args.installed_plugin or args.installed_uid is not None)
    errors: tuple[type[Exception], ...] = (ServerError, ValueError, OSError)
    if not installed:
        from boxmunge.api.dev.fixture import FixtureError, make_fixture
        errors += (FixtureError,)
    try:
        if args.make_fixture is not None:
            make_fixture(args.make_fixture)
            print(f"Fixture box written to {args.make_fixture}.\n"
                  f"Serve it with: boxmunge-apid --dev --root {args.make_fixture} "
                  f"--socket ./api.sock")
            return
        if installed:
            if args.socket is not None or args.root is not None:
                parser.error("Installed mode uses the host root and systemd socket, not --root or --socket")
            if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
                parser.error("Installed mode needs exactly one socket passed by systemd")
            paths = BoxPaths()
            if args.installed_uid is not None:
                _require_plugin_identity(parser, args.installed_uid)
                from boxmunge.api.frontend import Frontend
                app = Frontend()
            else:
                if os.geteuid() != 0:
                    parser.error("Host API services must run as root")
                from boxmunge.api.ui_runtime import build
                app = build(paths, plugin=args.installed_plugin, worker=args.app_worker)
            # The gate and the plugin frontends exit when idle (api/idle_exit); the
            # worker stays up: it records the usage history from boot.
            _serve(app, paths.root, Path("systemd"), args.installed_plugin, activated_fd=3,
                   idle_exit=args.gate or args.installed_uid is not None)
            return
        run_dev(args.root, args.socket, args.plugin,
                    exit_on_stdin_eof=args.exit_on_stdin_eof, controls=args.dev_controls, dev_apps=args.dev_app)
    except errors as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
