# SPDX-License-Identifier: Apache-2.0
"""Plugin schemas separate source declarations from root-held registration."""
import copy

import pytest
import yaml

from boxmunge.manifest import CURRENT_SCHEMA_VERSION, at_current_schema, validate_manifest
from boxmunge.plugin_manifest import problems, release_manifest
from tests.test_manifest import MINIMAL_MANIFEST
from tests.test_plugin_lifecycle import BLOCK


def document(schema=4):
    block = copy.deepcopy(BLOCK)
    if schema == 4:
        del block["grant"]
    return {"schema_version": schema, "project": "dashboard", "plugin": block}


def test_schema4_without_grant_accepted():
    manifest = document()
    block = release_manifest(manifest)
    assert block["name"] == "dashboard" and "grant" not in block
    assert block["ignored_grant"] is False
    assert problems(manifest) == []


def test_schema4_plugin_grant_refused():
    manifest = document()
    manifest["plugin"]["grant"] = {"observe": "all"}
    with pytest.raises(ValueError, match=r"plugin\.grant"):
        release_manifest(manifest)
    assert any("plugin.grant" in p for p in problems(manifest))


@pytest.mark.parametrize("explicit_schema", [False, True])
def test_schema3_grant_ignored_flag(explicit_schema):
    manifest = document(3)
    if not explicit_schema:
        del manifest["schema_version"]
    original = copy.deepcopy(manifest)
    assert release_manifest(manifest)["ignored_grant"] is True
    assert manifest == original


@pytest.mark.parametrize("version", ["1.2.3", "0.0.0", "1.2.3-rc.1+build.7"])
def test_source_and_semver_accepted(version):
    manifest = document()
    manifest["plugin"].update(version=version, source={"dockerfile": "build/Dockerfile"})
    block = release_manifest(manifest)
    assert block["version"] == version
    assert block["source"] == {"dockerfile": "build/Dockerfile"}


@pytest.mark.parametrize("version", [None, 123, "1.2", "v1.2.3", "01.2.3", "1.2.3-01", "1.2.3\n"])
def test_bad_semver_refused(version):
    manifest = document()
    manifest["plugin"]["version"] = version
    with pytest.raises(ValueError, match=r"plugin\.version.*semver"):
        release_manifest(manifest)


@pytest.mark.parametrize("path", ["../Dockerfile", "build/../../Dockerfile", "/Dockerfile", "", ".", None, 7])
def test_source_dockerfile_outside_tree_refused(path):
    manifest = document()
    manifest["plugin"]["source"] = {"dockerfile": path}
    with pytest.raises(ValueError, match=r"plugin\.source\.dockerfile.*inside.*tree"):
        release_manifest(manifest)


@pytest.mark.parametrize("path", [
    "-Dockerfile", "build/-Dockerfile", "build/-nested/Dockerfile",
    "Docker file", "Dockerfile;echo", "Dockerfile$HOME", "Döckerfile",
    "Dockerfile\n", "build/\rDockerfile", "build/\tDockerfile",
    "Dockerfile\x7f", "Dockerfile\x01", "Dockerfile\x00", "build\\Dockerfile",
    "a" * 257,
])
def test_source_dockerfile_whitelist_refused(path):
    manifest = document()
    manifest["plugin"]["source"] = {"dockerfile": path}
    with pytest.raises(ValueError, match=r"plugin\.source\.dockerfile"):
        release_manifest(manifest)


@pytest.mark.parametrize("path", ["Dockerfile", "build_1.2/Dockerfile-dev", "a" * 256])
def test_source_dockerfile_whitelist_accepted(path):
    manifest = document()
    manifest["plugin"]["source"] = {"dockerfile": path}
    assert release_manifest(manifest)["source"]["dockerfile"] == path


@pytest.mark.parametrize("source", [None, [], {}, {"dockerfile": "Dockerfile", "context": ".."}])
def test_source_shape_refused(source):
    manifest = document()
    manifest["plugin"]["source"] = source
    with pytest.raises(ValueError, match=r"plugin\.source"):
        release_manifest(manifest)


@pytest.mark.parametrize("schema", [3, 4])
@pytest.mark.parametrize("field", ["security_view", "host", "data_limit"])
@pytest.mark.parametrize("location", ["manifest", "plugin"])
def test_registration_only_fields_refused_in_manifest(schema, field, location):
    manifest = document(schema)
    target = manifest if location == "manifest" else manifest["plugin"]
    target[field] = True
    with pytest.raises(ValueError, match=field):
        release_manifest(manifest)


@pytest.mark.parametrize("schema", [3, 4])
@pytest.mark.parametrize("tier", ["observe", "operate", "manage"])
def test_plugin_manifest_refuses_plugins(schema, tier):
    manifest = document(schema)
    manifest["plugins"] = {"allow": {"helper": tier}}
    with pytest.raises(ValueError, match="plugins"):
        release_manifest(manifest)
    assert any("plugins" in p for p in problems(manifest))
    errors, _ = validate_manifest(manifest, "dashboard")
    assert any("plugins" in error for error in errors)


def test_project_schema_stays_three(tmp_path):
    assert CURRENT_SCHEMA_VERSION == 3
    project = yaml.safe_load(MINIMAL_MANIFEST)
    project["schema_version"] = 4
    errors, _ = validate_manifest(project, "tiny")
    assert any("Project manifests skip schema_version 4" in error for error in errors)
    assert at_current_schema(document(), tmp_path / "manifest.yml") == document()


def test_schema4_plugin_has_no_unsupported_schema_error():
    errors, _ = validate_manifest(document(), "dashboard")
    assert not any("schema_version" in error for error in errors), errors


@pytest.mark.parametrize('path', ['a//b', 'docker/', '/Dockerfile', 'a/-b/Dockerfile'])
def test_source_dockerfile_refuses_empty_and_unsafe_segments(path):
    from boxmunge.plugin_manifest import release_manifest
    manifest = {'schema_version': 4, 'project': 'dashboard', 'plugin': {
        'name': 'dashboard', 'api': '>=1.0,<2.0', 'role': 'ui', 'routes': {'host': 'ui'},
        'source': {'dockerfile': path}}, 'services': {'ui': {'port': 8000, 'internal': True}}}
    with pytest.raises(ValueError, match='dockerfile'):
        release_manifest(manifest)
