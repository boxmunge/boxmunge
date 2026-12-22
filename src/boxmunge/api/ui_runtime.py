# SPDX-License-Identifier: Apache-2.0
"""Compose the gate and installed-plugin APIs from trusted host state.

The gate imports only what sign-in, sessions and approvals need; the action
set loads on the first approval it confirms (_ActionsOnDemand). The
worker and installed plugins load the whole action set at start."""
import threading

from boxmunge.api.authorization import PluginAuthorization
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.sessions import Sessions
from boxmunge.api.ui_keys import credential_active, key_bytes, private_key
from boxmunge.ui_config import read


class _ActionsOnDemand:
    """The action registry, built on the first lookup. The gate looks an
    action up only when an owner confirms an approval."""

    def __init__(self):
        self._registry, self._lock = None, threading.Lock()

    def get(self, name):
        with self._lock:
            if self._registry is None:
                from boxmunge.api.actions import build_registry
                self._registry = build_registry()
        return self._registry.get(name)


def _authorization(paths, config, registry):
    grants = PluginGrants(paths)
    ceremonies = Ceremonies(paths, config["auth_host"], registry, authorize_resource=grants.authorize)
    sessions = Sessions(paths, key_bytes(paths.config / "ui-proof.key", private=True),
                        credential_active=lambda key: credential_active(paths, key))
    return grants, PluginAuthorization(paths, grants, ceremonies, sessions, private_key(paths))


def build(paths, *, plugin=None, worker=False):
    config = read(paths)
    if plugin is None and not worker:
        from boxmunge.api.ui_api import GateApiApp, UiService
        return GateApiApp(paths, UiService(_authorization(paths, config, _ActionsOnDemand())[1]))
    from boxmunge.api.actions import build_registry
    from boxmunge.app_bridge import AppRelay
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.host import LiveHost
    from boxmunge.api.invoke import Invoker
    from boxmunge.api.principal import Tier
    from boxmunge.api.server import ApiApp
    registry = build_registry()
    grants, auth = _authorization(paths, config, registry)
    relay = AppRelay(paths, None)
    invoker = Invoker(registry, paths, LiveHost(paths), AuditLog(paths.audit_log, create=False),
                      served_tiers=frozenset({Tier.OBSERVE, Tier.OPERATE}), jobs=True, authorization=auth, app_relay=relay)
    if worker:
        from boxmunge.api.app_worker import AppWorkerApiApp, AppWorkerService
        from boxmunge.fs_walk import deploy_ids
        ids = deploy_ids()
        if ids is None:
            raise ValueError("Deploy account is missing. Run the installer as supervisor before enabling app signing.")
        return AppWorkerApiApp(invoker, AppWorkerService(invoker, relay, ids[0]))
    return ApiApp(invoker, grants.get(plugin).principal, mode="installed")
