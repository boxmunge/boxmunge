# SPDX-License-Identifier: Apache-2.0
"""Compose the gate and installed-plugin APIs from trusted host state."""
from boxmunge.api.actions import build_registry
from boxmunge.api.audit import AuditLog
from boxmunge.api.authorization import PluginAuthorization
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.host import LiveHost
from boxmunge.api.invoke import Invoker
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Tier
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import Sessions
from boxmunge.api.ui_api import GateApiApp, UiService
from boxmunge.api.ui_keys import credential_active, key_bytes, private_key
from boxmunge.ui_config import read


def build(paths, *, plugin=None, worker=False):
    config = read(paths)
    registry = build_registry()
    grants = PluginGrants(paths)
    ceremonies = Ceremonies(paths, config["auth_host"], registry, authorize_resource=grants.authorize)
    sessions = Sessions(paths, key_bytes(paths.config / "ui-proof.key", private=True),
                         credential_active=lambda key: credential_active(paths, key))
    auth = PluginAuthorization(paths, grants, ceremonies, sessions, private_key(paths))
    from boxmunge.app_bridge import AppRelay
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
    if plugin is None:
        return GateApiApp(invoker, UiService(auth))
    return ApiApp(invoker, grants.get(plugin).principal, mode="installed")
