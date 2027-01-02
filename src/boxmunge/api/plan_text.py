# SPDX-License-Identifier: Apache-2.0
"""The same apid-written words appear on the gate and in the nightly digest."""
from boxmunge.api.admission import canonical


def describe(action: str, params: dict, plan: dict) -> str:
    if action == 'access.approve':
        return "Access request approved.\n" + plan["text"]
    if action.startswith('walls.'):
        if action == 'walls.create':
            text = (f"New status screen on {params['host']} showing layout {params['layout']!r}, "
                    f"for {params['days']} days, label {params['label']!r}")
            if params.get('project'):
                text += f", project {params['project']!r}"
            if params.get('allow'):
                text += f", only from {', '.join(params['allow'])}"
            if params['turn_on']:
                text += f", and turns on status screens for {params['plugin']}"
            return text+'.'
        target = 'all status screens' if params['id'] == 'all' else f"status screen {params['label']!r} (layout {params['layout']!r})"
        if action == 'walls.extend':
            return f"Extend {target} on {params['host']} for {params['days']} days."
        if action == 'walls.allow':
            if params['allow']:
                return f"Limit {target} on {params['host']} to networks {', '.join(params['allow'])}."
            trim = " Its end date moves to 90 days from now, the longest an unlimited screen runs." if params['trim'] else ""
            return f"Remove the network limit from {target} on {params['host']}.{trim}"
        if action == 'walls.link':
            return (f"New one-time pairing link for {target} on {params['host']}. Displays already paired stay "
                    f"paired; an earlier unused link stops working.")
        return f"End {target} on {params['host']}."
    if action.startswith('settings.'):
        return _settings(action, params, plan)
    lines = [f"Action: {action}", f"Project: {params.get('project', 'box')}"]
    targets = plan.get("targets", {})
    if action == "app.action":
        lines += ["Description: " + targets.get("description", "")]
        if "summary" in targets:
            lines += ["Summary: " + targets["summary"]]
    lines += [f"{key}: {canonical(value)}" for key, value in sorted(params.items()) if key != "project"]
    lines += [f"Approved targets: {canonical(plan.get('targets', {}))}",
              "If the project changes, this action will stop without running."]
    return "\n".join(lines)


_STALE = " If the settings change before this runs, it stops without changing anything."


def _shown(value) -> str:
    """A bound secret's masked form ("****abcd"), never its hash."""
    return value.get("shown", "") if isinstance(value, dict) else ""


def _settings(action: str, params: dict, plan: dict) -> str:
    """Box settings in words. Params hold keyed hashes, never secrets, and
    neither is shown; key IDs and user keys by their last four at most. What
    the change replaces comes from the plan, bound by the settings version."""
    now = (plan.get("targets") or {}).get("current") or {}
    if action == 'settings.set_offsite':
        keep = (f"deleting snapshots older than {params['max_age']}" if params.get('max_age')
                else "leaving expiry to the bucket's own lifecycle rule")
        s3 = "".join(f", {key} {params[key]!r}" for key in ("region", "provider", "endpoint")
                     if key in params)
        new = f"offsite:{params['bucket']}/{params['path']}"
        if now.get("remote") is None:
            replacing = ""
        elif now["remote"] == new:
            replacing = f" This REPLACES the keys of the current remote {new}."
        else:
            replacing = (f" This REPLACES the current off-site remote, {now['remote']}; "
                         f"snapshots already there are not moved.")
        return (f"Copy backups off-site to {params['backend']} bucket {params['bucket']!r}, path "
                f"{params['path']!r}{s3}, {keep}, with key ID {_shown(params.get('key_id'))} and "
                f"a new secret key (not shown).{replacing} The remote is checked live first; "
                f"nothing is saved if the check fails." + _STALE)
    if action == 'settings.clear_offsite':
        what = f" ({now['remote']})" if now.get("remote") else ""
        return f"Stop copying backups off-site{what}. Snapshots already there stay." + _STALE
    if action in ('settings.set_alert_channel', 'settings.clear_alert_channel'):
        return _channel(action, params, now)
    if action == 'settings.set_alerts':
        replacing = (f" This REPLACES the keys now set (user key {now['alerts']})."
                     if now.get("alerts") else "")
        return (f"Send this box's alerts with Pushover user key {_shown(params.get('user_key'))} "
                f"and a new application token (not shown).{replacing} A test notification goes "
                f"first; nothing is saved if Pushover refuses it." + _STALE)
    what = f" (user key {now['alerts']})" if now.get("alerts") else ""
    return f"Turn Pushover alerts off{what}." + _STALE


def _channel(action: str, params: dict, now: dict) -> str:
    """An alert channel in words: its type, name and non-secret target, and
    each secret by its shown form (host and last four at most) or "not shown"."""
    from boxmunge.alert_channels import DEFAULT_NTFY
    from boxmunge.alert_channels.urls import host_label
    name, existing = params['name'], (now.get("channels") or {}).get(params['name'])
    if action == 'settings.clear_alert_channel':
        what = f" ({existing})" if existing else ""
        return f"Remove the alert channel {name!r}{what}; alerts stop going there." + _STALE
    kind = params['type']
    if kind == 'ntfy':
        where = (f"ntfy server {host_label(params.get('server', DEFAULT_NTFY))}, topic "
                 f"{_shown(params.get('topic'))}")
        if 'token' in params:
            where += ", with an access token (not shown)"
    elif kind == 'telegram':
        where = f"Telegram chat {params['chat_id']}, with bot token {_shown(params['bot_token'])}"
    else:
        where = f"{kind} webhook {_shown(params.get('webhook_url'))}"
        if 'hmac_secret' in params:
            where += ", signed with a new HMAC secret (not shown)"
    private = (" Private network addresses are allowed for it."
               if params.get('allow_private') is True else "")
    replacing = (f" This REPLACES the {existing} channel {name!r} now set." if existing else "")
    return (f"Send this box's alerts to a {kind} channel named {name!r}: {where}.{private}"
            f"{replacing} A test alert goes first; nothing is saved if it is not delivered."
            + _STALE)
