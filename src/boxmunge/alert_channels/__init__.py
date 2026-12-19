# SPDX-License-Identifier: Apache-2.0
"""The alert channels a box sends to, read from boxmunge.yml.

The `pushover:` block is read as it always was and is the channel named
`pushover`; it is never rewritten into the list. Every other channel is
an entry of the optional `alerts.channels` list:

    alerts:
      channels:
        - {name: phone, type: ntfy, topic: "..."}

`SPECS` is each type's closed field set: what is required, what is
optional, and which fields are secrets (write-only; shown by mask()).
`check_entry` judges one entry and is shared by config_values (the file),
the API's parameter check and the setup helper, so all three refuse the
same things. No message here holds a value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Mapping

from boxmunge.alert_channels.urls import url_problem

PUSHOVER = "pushover"
NAME_PATTERN = "[a-z0-9][a-z0-9-]{0,31}"
TOPIC_PATTERN = "[A-Za-z0-9_-]{1,64}"
TOKEN_PATTERN = "[!-~]{1,256}"
BOT_TOKEN_PATTERN = "[0-9]{5,16}:[A-Za-z0-9_-]{30,64}"
CHAT_ID_PATTERN = "-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31}"
HMAC_PATTERN = "[0-9a-f]{64}"
DISCORD_PATTERN = (r"https://(?:discord\.com|discordapp\.com|ptb\.discord\.com|"
                   r"canary\.discord\.com)/api/webhooks/[0-9]{1,25}/[A-Za-z0-9_-]{20,100}")
SLACK_PATTERN = r"https://hooks\.slack\.com/(?:services|triggers|workflows)/[A-Za-z0-9/_-]{10,200}"
DEFAULT_NTFY = "https://ntfy.sh"


@dataclass(frozen=True)
class Spec:
    required: tuple[str, ...]
    optional: tuple[str, ...]
    secret: tuple[str, ...]


SPECS: Mapping[str, Spec] = MappingProxyType({
    "ntfy": Spec(("topic",), ("server", "token", "allow_private"), ("topic", "token")),
    "telegram": Spec(("bot_token", "chat_id"), (), ("bot_token",)),
    "discord": Spec(("webhook_url",), (), ("webhook_url",)),
    "slack": Spec(("webhook_url",), (), ("webhook_url",)),
    "webhook": Spec(("webhook_url",), ("hmac_secret", "allow_private"),
                    ("webhook_url", "hmac_secret")),
})
TYPES = tuple(SPECS)                    # the list's types
ALL_TYPES = (PUSHOVER, *TYPES)
# Every field any list type has, as the setup helper's flat schema lists them.
FIELDS = tuple(dict.fromkeys(f for s in SPECS.values() for f in s.required + s.optional))
SECRET_FIELDS = frozenset(f for s in SPECS.values() for f in s.secret)
URL_FIELDS = frozenset({"webhook_url", "server"})

_PATTERNS = {
    "topic": (TOPIC_PATTERN, "1 to 64 letters, digits, - or _"),
    "token": (TOKEN_PATTERN, "1 to 256 printable characters without spaces"),
    "bot_token": (BOT_TOKEN_PATTERN, "a Telegram bot token as BotFather gives it (digits, a "
                                     "colon, then letters and digits)"),
    "chat_id": (CHAT_ID_PATTERN, "a numeric chat ID (groups start with -) or @channelname"),
    "hmac_secret": (HMAC_PATTERN, "64 lowercase hex characters; generate with "
                                  "openssl rand -hex 32"),
}
_FIXED_URLS = {
    "discord": (DISCORD_PATTERN, "a Discord webhook URL (https://discord.com/api/webhooks/...)"),
    "slack": (SLACK_PATTERN, "a Slack webhook URL (https://hooks.slack.com/services/...)"),
}


@dataclass(frozen=True)
class Channel:
    name: str
    type: str
    fields: Mapping[str, Any]   # the entry's fields, values as checked (chat_id a string)


def field_problem(kind: str, field: str, value: Any, allow_private: bool) -> str | None:
    """Why `value` cannot be `field` of a `kind` channel, or None."""
    if field == "allow_private":
        return None if isinstance(value, bool) else "must be true or false"
    if field == "chat_id" and isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return "must be a string"
    if field in _PATTERNS:
        pattern, must = _PATTERNS[field]
        return None if re.fullmatch(pattern, value) else f"must be {must}"
    if field == "webhook_url" and kind in _FIXED_URLS:
        pattern, must = _FIXED_URLS[kind]
        return None if re.fullmatch(pattern, value) else f"must be {must}"
    if field in URL_FIELDS:
        return url_problem(value, allow_private=allow_private)
    return "is not a field this channel has"


def check_entry(entry: Any) -> list[tuple[str, str]]:
    """Every problem of one list entry as (field, message); [] when usable.
    The field is "" for the entry as a whole."""
    if not isinstance(entry, dict):
        return [("", "must be a mapping with a type and its fields")]
    kind = entry.get("type")
    if kind not in SPECS:
        return [("type", f"must be one of {', '.join(TYPES)} (Pushover keeps its own "
                         f"`pushover:` block)")]
    spec = SPECS[kind]
    wrong: list[tuple[str, str]] = []
    name = entry.get("name", kind)
    if not isinstance(name, str) or not re.fullmatch(NAME_PATTERN, name):
        wrong.append(("name", "must be 1 to 32 lowercase letters, digits or -, starting with "
                              "a letter or digit"))
    elif name == PUSHOVER:
        wrong.append(("name", "pushover is the name of the `pushover:` block's channel"))
    allowed = {"name", "type", *spec.required, *spec.optional}
    wrong += [(k, f"is not a field of a {kind} channel") for k in entry
              if k not in allowed]
    wrong += [(k, "is missing") for k in spec.required if k not in entry]
    allow_private = entry.get("allow_private") is True
    for k in (*spec.required, *spec.optional):
        if k in entry:
            problem = field_problem(kind, k, entry[k], allow_private)
            if problem:
                wrong.append((k, problem))
    return wrong


def _entries(config: Mapping[str, Any]) -> tuple[list[Any], str | None]:
    block = config.get("alerts")
    if block is None:
        return [], None
    if not isinstance(block, dict) or set(block) - {"channels"}:
        return [], "must be a mapping holding only `channels`"
    entries = block.get("channels")
    if entries is None:
        return [], None
    if not isinstance(entries, list):
        return [], "`channels` must be a list of channel mappings"
    return entries, None


def entry_label(index: int, entry: Any) -> str:
    """How messages name an entry: by its name when it has a usable one."""
    name = entry.get("name", entry.get("type")) if isinstance(entry, dict) else None
    if isinstance(name, str) and re.fullmatch(NAME_PATTERN, name):
        return name
    return f"alerts.channels[{index}]"


def list_problems(config: Mapping[str, Any]) -> list[tuple[str, str]]:
    """(setting, message) for everything wrong with `alerts`: the block,
    each broken entry's fields, and a repeated name."""
    entries, block_problem = _entries(config)
    if block_problem:
        return [("alerts", block_problem)]
    wrong: list[tuple[str, str]] = []
    seen: set[str] = set()
    for i, entry in enumerate(entries):
        wrong += [(f"alerts.channels[{i}]" + (f".{f}" if f else ""), m)
                  for f, m in check_entry(entry)]
        name = entry_label(i, entry)
        if isinstance(entry, dict) and not check_entry(entry):
            if name in seen:
                wrong.append((f"alerts.channels[{i}].name",
                              "repeats an earlier channel's name; names must be unique"))
            seen.add(name)
    return wrong


def channels(config: Mapping[str, Any]) -> tuple[list[Channel], list[tuple[str, str]]]:
    """(usable channels, (label, problem) per unusable entry). Pushover
    first when both its keys are set; a malformed `pushover:` block is an
    unusable entry. An unusable entry never stops the others."""
    usable: list[Channel] = []
    broken: list[tuple[str, str]] = []
    pushover = config.get("pushover") or {}
    if not isinstance(pushover, dict):
        broken.append((PUSHOVER, "'pushover' must be a mapping with user_key and app_token"))
    elif pushover.get("user_key") and pushover.get("app_token"):
        usable.append(Channel(PUSHOVER, PUSHOVER, MappingProxyType({
            "user_key": str(pushover["user_key"]), "app_token": str(pushover["app_token"])})))
    entries, block_problem = _entries(config)
    if block_problem:
        broken.append(("alerts", block_problem))
    seen = {c.name for c in usable}
    for i, entry in enumerate(entries):
        label = entry_label(i, entry)
        problems = check_entry(entry)
        if problems:
            broken.append((label, "; ".join(f"{f or 'the entry'} {m}" for f, m in problems)))
            continue
        if label in seen:
            broken.append((label, "repeats an earlier channel's name, so it is not used"))
            continue
        seen.add(label)
        fields = {k: (str(v) if k == "chat_id" else v) for k, v in entry.items()
                  if k not in ("name", "type")}
        if entry["type"] == "ntfy":
            fields.setdefault("server", DEFAULT_NTFY)
        usable.append(Channel(label, entry["type"], MappingProxyType(fields)))
    return usable, broken


def configured(config: Mapping[str, Any]) -> bool:
    """Whether at least one channel can be sent to."""
    return bool(channels(config)[0])
