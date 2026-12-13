# SPDX-License-Identifier: Apache-2.0
"""Project manifests consent to named plugins and bounded observation wildcards."""
from dataclasses import FrozenInstanceError

import pytest
import yaml

from boxmunge.manifest import validate_manifest
from tests.test_manifest import MINIMAL_MANIFEST


def parse(block):
    from boxmunge.plugin_consent_schema import parse_project_consent
    return parse_project_consent(block)


@pytest.mark.parametrize("block", [None, {}, {"allow": {}}])
def test_absent_block_defaults(block):
    from boxmunge.plugin_consent_schema import ProjectConsent
    assert parse(block) == ProjectConsent({}, None)


def test_allow_named_and_wildcard():
    consent = parse({"allow": {"dashboard": "manage", "helper": "observe", "*": "observe"}})
    assert consent.allow == {"dashboard": "manage", "helper": "observe"}
    assert consent.wildcard == "observe"


def test_consent_is_immutable_and_independent_of_input():
    block = {"allow": {"dashboard": "observe"}}
    consent = parse(block)
    block["allow"]["dashboard"] = "operate"
    assert consent.allow["dashboard"] == "observe"
    with pytest.raises(TypeError):
        consent.allow["dashboard"] = "operate"
    with pytest.raises(FrozenInstanceError):
        consent.wildcard = "observe"


@pytest.mark.parametrize("tier", ["operate", "manage"])
def test_wildcard_higher_levels_refused_with_reason(tier):
    with pytest.raises(ValueError, match="wildcard.*plugins installed later"):
        parse({"allow": {"*": tier}})


def test_platform_key_refused():
    with pytest.raises(ValueError, match="plugins.platform"):
        parse({"platform": "observe"})


def test_unknown_key_refused():
    with pytest.raises(ValueError, match="plugins.alow"):
        parse({"alow": {"dashboard": "observe"}})


@pytest.mark.parametrize("tier", ["admin", "Observe", None, True, [], {}])
def test_bad_tier_refused(tier):
    with pytest.raises(ValueError, match="observe.*operate.*manage"):
        parse({"allow": {"dashboard": tier}})


@pytest.mark.parametrize("name", ["../other", "Bad", "boxmunge-app", "caddy", "app-staging", "x" * 64, 7])
def test_plugin_name_must_be_valid_project_name(name):
    with pytest.raises(ValueError, match="name"):
        parse({"allow": {name: "observe"}})


def test_too_many_entries():
    entries = {f"plugin-{i}": "observe" for i in range(64)}
    assert len(parse({"allow": entries}).allow) == 64
    with pytest.raises(ValueError, match="64"):
        parse({"allow": {**entries, "*": "observe"}})


@pytest.mark.parametrize("block", [[], "observe", {"allow": []}, {"allow": None}])
def test_malformed_shape_refused(block):
    with pytest.raises(ValueError, match="mapping"):
        parse(block)


@pytest.mark.parametrize("block,reason", [
    ({"allow": {"*": "operate"}}, "plugins installed later"),
    ({"allow": {"*": "manage"}}, "plugins installed later"),
    ({"platform": "observe"}, "plugins.platform"),
    ({"allow": {"dashboard": "admin"}}, "observe"),
    ([], "mapping"),
])
@pytest.mark.parametrize("lenient", [False, True])
def test_malformed_consent_fails_project_validation(block, reason, lenient):
    manifest = yaml.safe_load(MINIMAL_MANIFEST)
    manifest["plugins"] = block
    errors, _ = validate_manifest(manifest, "tiny", lenient_values=lenient)
    assert any(reason in error for error in errors), errors


@pytest.mark.parametrize("tier", ["observe", "operate", "manage"])
def test_valid_consent_passes_project_validation(tier):
    manifest = yaml.safe_load(MINIMAL_MANIFEST)
    manifest["plugins"] = {"allow": {"dashboard": tier, "*": "observe"}}
    assert validate_manifest(manifest, "tiny")[0] == []
