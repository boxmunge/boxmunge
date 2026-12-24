# SPDX-License-Identifier: Apache-2.0
"""What the two presets allow, and which flags are the owner's."""
from __future__ import annotations

import importlib
import pkgutil
import re
import sys

import pytest

import boxmunge.commands
from boxmunge.access import request_kinds
from boxmunge.access.presets import ACTION_SCOPES, CLASSES, FLAGS, HELP_FLAGS, PRESETS, UPLOAD, FormFlags


@pytest.mark.guard
def test_the_presets_name_only_real_commands_and_actions():
    from boxmunge.api.actions import build_registry
    from boxmunge.shell import ALLOWED_COMMANDS

    forms = set().union(*(entry.commands for entry in CLASSES.values())) - {UPLOAD}
    assert {form.split()[0] for form in forms} <= ALLOWED_COMMANDS
    actions = set().union(*(entry.actions for entry in CLASSES.values()))
    assert actions <= {action.name for action in build_registry().actions()}


def test_what_the_two_presets_allow():
    observe, maintain = PRESETS["observe"], PRESETS["maintain"]
    assert set(PRESETS) == {"observe", "maintain"} and observe.classes < maintain.classes == set(CLASSES)
    assert ACTION_SCOPES == {"project", "filtered", "box"}
    for form in ("logs", "status", "access whoami", "access request"):
        assert observe.allows_command(form) and maintain.allows_command(form)
    for form in ("stage", "secrets get", "secrets list", "rehearse", "data chown", "supply-chain pin", UPLOAD):
        assert maintain.allows_command(form) and not observe.allows_command(form)
    for form in ("restore", "project-delete", "project-add", "add-git-project", "recover", "retention",
                 "backup-remote", "backup-key", "upgrade", "ui", "plugin", "secrets", "supply-chain trust",
                 "supply-chain skip-cooldown", "supply-chain accept-drift", "access add", "access revoke",
                 "access approve", "identity invite", "no-such-command", ""):
        assert not maintain.allows_command(form)
    assert observe.allows_action("project.logs") and not observe.allows_action("project.deploy")
    assert maintain.allows_action("project.deploy")
    for action in ("supply_chain.trust", "supply_chain.trust_host", "identity.invite", "settings.set", "app.action",
                   "access.approve"):
        assert not maintain.allows_action(action)


# --- the words an owner reads -------------------------------------------------

# Words that must stand in the text of a form's class; None for a routine form the text need not name.
NAMED = {
    "session": {"access whoami": "what this key may do", "access request": "ask the owner for more",
                **dict.fromkeys(("help", "agent-help", "version", "handshake", "mcp-serve", "access requests"))},
    "read": {"status": "status", "check": "smoke tests", "log": "logs", "logs": "logs", "domains": "domains",
             "domain": "domains", "jobs": "jobs", "job show": "jobs", "security": "scan results",
             "supply-chain": "image", "inbox": "uploads", "identity status": "sign-in setup",
             **dict.fromkeys(("project-list", "tls-log"))},
    "release": {"stage": "staging", "promote": "production", "prod-deploy": "production", UPLOAD: "upload",
                "rollback": "undo the last deploy, which also puts the project's data back",
                **dict.fromkeys(("unstage", "validate", "inbox clean", "job run"))},
    "operate": {"pause": "pause it, which takes it offline", "resume": "bring it back", "backup": "take backups",
                "certs retry": None},
    "supply-chain": {"security scan": "scan the images", "supply-chain approve": "put a newer image live",
                     "supply-chain pin": "hold a service", "supply-chain unpin": "release that hold",
                     "supply-chain untrust": "end the project's trust in an image signer"},
    "data": {**{f"secrets {verb}": "read, set and remove its secrets" for verb in ("list", "get", "set", "unset")},
             "data adopt": "copy a service's data", "data chown": "change which user owns a service's data",
             "identity rotate-secret": "replace its identity secret"},
    "recovery": {"test-restore": "test-restore", "rehearse": "rehearse"},
}


def test_the_owner_is_told_every_kind_of_thing_a_preset_allows(monkeypatch):
    """A new class needs words, and a new form is either named in them or listed here as routine."""
    assert set(request_kinds.CLASS_WORDS) == set(NAMED) == set(CLASSES)
    for name, forms in NAMED.items():
        assert set(forms) == CLASSES[name].commands, name
        for form, words in forms.items():
            assert words is None or words in request_kinds.CLASS_WORDS[name][1], form
    for preset in PRESETS.values():
        assert len(request_kinds.preset_words(preset.name)) == len(preset.classes)
    monkeypatch.delitem(request_kinds.CLASS_WORDS, "data")
    with pytest.raises(KeyError):
        request_kinds.preset_words("maintain")


# --- flags ------------------------------------------------------------------

FORMS = sorted(set().union(*(entry.commands for entry in CLASSES.values())) - {UPLOAD})
# Forms that read their own arguments, or take none: the usage alone says which flags they have.
OWN_PARSER = {"help", "agent-help", "version", "mcp-serve", "validate", "security", "secrets list", "secrets get",
              "secrets set", "secrets unset"}
# Read before the parser runs, so only the usage has them.
BEFORE_PARSER = {"logs": {"--host", "--boxmunge"}, "security scan": {"--apply-held"}}
# Owner-only flags with no action parameter, by form.
NO_PARAMETER = {
    "prod-deploy": {"--abandon"}, "rollback": {"--leave-realm"}, "logs": {"--host", "--boxmunge"},
    "security scan": {"--apply-held"}, "supply-chain untrust": {"--host"}, "data chown": {"--no-snapshot"},
    "test-restore": {"--allow-unsigned", "--trust-key"}, "rehearse": {"--scheduled"},
    **{f"secrets {verb}": {"--host"} for verb in ("list", "get", "set", "unset")}}


def _classified(form):
    flags = FLAGS.get(form, FormFlags())
    return flags.allowed | flags.owner_only


def _usage_flags(form):
    """The flags in the usage lines of exactly this form."""
    from boxmunge.commands.usage import USAGE

    synopsis = USAGE[form.split()[0]].split("\n\n")[0].removeprefix("Usage:")
    found, seen = set(), False
    for part in re.split(r"(?:^|\n)\s*boxmunge ", synopsis)[1:]:
        words = part.split()
        verb = len(words) > 1 and re.fullmatch(r"[a-z][a-z-]*", words[1])
        if " ".join(words[:2] if verb else words[:1]) == form:
            seen = True
            found |= set(re.findall(r"(?<![\w-])--?[a-z][a-z-]*", part))
    assert seen, f"the usage has no line for {form}"
    return found


class _Parsed(BaseException):
    """Carries what a command declared, past any handler that catches errors."""


@pytest.fixture
def parser_flags(monkeypatch):
    """The flags a form declares to the shared parser, without running it."""
    from boxmunge.cli import COMMANDS
    from boxmunge.commands import argv

    def declared(_command, _args, *, flags=frozenset(), options=frozenset(), **_counts):
        raise _Parsed({*flags, *options})

    for module in pkgutil.iter_modules(boxmunge.commands.__path__):
        importlib.import_module(f"boxmunge.commands.{module.name}")
    original = argv.parse_args
    for name, module in list(sys.modules.items()):
        if name.startswith("boxmunge") and getattr(module, "parse_args", None) is original:
            monkeypatch.setattr(module, "parse_args", declared)

    def flags_of(form):
        command, *verb = form.split()
        with pytest.raises(_Parsed) as caught:
            COMMANDS[command]([*verb, "shop"])
        return caught.value.args[0]
    return flags_of


@pytest.mark.guard
@pytest.mark.parametrize("form", FORMS)
def test_every_flag_of_an_allowed_command_is_classified(form, parser_flags):
    usage = _usage_flags(form)
    assert usage == _classified(form), f"{form}: name each flag in access/presets.py FLAGS"
    if form not in OWN_PARSER:
        assert parser_flags(form) == usage - BEFORE_PARSER.get(form, set())


@pytest.mark.guard
def test_owner_only_flags_are_the_parameters_that_need_the_govern_tier():
    from boxmunge.api.actions import build_registry
    from boxmunge.api.param_tiers import param_tiers
    from boxmunge.api.principal import Tier

    governed = {}
    for action in build_registry().actions():
        if PRESETS["maintain"].allows_action(action.name):
            flags = {"--" + name.replace("_", "-") for name, tier in param_tiers(action.params).items()
                     if tier is Tier.GOVERN}
            if flags:
                assert action.cli in FORMS, f"{action.name}: no allowed form for its flags"
                governed.setdefault(action.cli, set()).update(flags)
    assert set(governed) == {"stage", "promote", "prod-deploy", "rollback", "pause", "resume"}
    for form in FORMS:
        assert FLAGS.get(form, FormFlags()).owner_only == governed.get(form, set()) | NO_PARAMETER.get(form, set()), form


def test_the_flag_table_is_well_formed():
    assert set(FLAGS) <= set(FORMS)
    for form, flags in FLAGS.items():
        assert flags.allowed or flags.owner_only, form
        assert not flags.allowed & flags.owner_only, form


def test_a_project_key_may_not_pass_an_owner_only_or_unknown_flag():
    observe, maintain = PRESETS["observe"], PRESETS["maintain"]
    assert maintain.allows_command("stage", frozenset({"--ref", "--dry-run"}))
    assert not observe.allows_command("stage", frozenset({"--dry-run"}))
    for form, flags in FLAGS.items():
        assert maintain.allows_command(form, flags.allowed)
        for flag in flags.owner_only:
            assert not maintain.allows_command(form, flags.allowed | {flag})
    for form in FORMS:
        assert not maintain.allows_command(form, frozenset({"--no-such-flag"}))
        assert maintain.allows_command(form, HELP_FLAGS)
    assert not maintain.allows_command(UPLOAD, frozenset({"--host"}))
    assert not maintain.allows_command("restore", HELP_FLAGS)
