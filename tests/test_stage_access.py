"""stage decides who may reach staging before it changes anything."""
from __future__ import annotations

import pytest

from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.project_registry import add_project
from boxmunge.secrets import SecretsFile, set_key
from boxmunge.staging_access import StagingAccessError, staging_access
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, prod_and_stage, staging_docker_off

OVERRIDE = "myapp.example.com {\n  @out not remote_ip 10.0.0.0/8\n  abort @out\n}\n"
STAGING_OVERRIDE = "staging.myapp.example.com {\n  @out not remote_ip 10.0.0.0/8\n  abort @out\n}\n"


def _deployed(paths):
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1, files={"VERSION": "v1\n"})
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    with staging_docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
    return paths.project_dir("myapp")


def _credentials(paths, user="reviewer", password="pw") -> None:
    secrets = SecretsFile.project(paths, "myapp")
    set_key(secrets, "STAGING_AUTH_USER", user)
    set_key(secrets, "STAGING_AUTH_PASS", password)


def test_a_project_with_no_override_and_no_credentials_stages_as_before(paths, capsys) -> None:
    prod_and_stage(paths)
    assert "Staging is NOT protected" in capsys.readouterr().out
    assert "basicauth" not in paths.project_staging_caddy_site("myapp").read_text()


def test_stage_refuses_a_production_override_without_staging_protection(paths, capsys) -> None:
    project = _deployed(paths)
    (project / "caddy.override.conf").write_text(OVERRIDE)
    with staging_docker_off() as docker:
        docker["up"].reset_mock()
        assert run_stage("myapp", paths, ref=V2) == 1
    err = capsys.readouterr().err
    assert "caddy.override.conf" in err and "--public-staging" in err
    assert "caddy.staging.override.conf" in err and "STAGING_AUTH_USER" in err
    assert not paths.project_staging_caddy_site("myapp").exists()
    assert not docker["up"].called


def test_public_staging_goes_ahead_and_says_so(paths, capsys) -> None:
    project = _deployed(paths)
    (project / "caddy.override.conf").write_text(OVERRIDE)
    with staging_docker_off():
        assert run_stage("myapp", paths, ref=V2, public_staging=True) == 0
    assert "public, as --public-staging was given" in capsys.readouterr().out


def test_credentials_protect_staging_next_to_the_urls(paths, capsys) -> None:
    project = _deployed(paths)
    (project / "caddy.override.conf").write_text(OVERRIDE)
    _credentials(paths)
    with staging_docker_off():
        assert run_stage("myapp", paths, ref=V2) == 0
    assert "basicauth" in paths.project_staging_caddy_site("myapp").read_text()
    out = capsys.readouterr().out
    assert out.index("https://staging.") < out.index("protected by basic auth (user 'reviewer')")


def test_a_staging_override_is_used_verbatim_and_counts_as_protection(paths, capsys) -> None:
    project = _deployed(paths)
    (project / "caddy.override.conf").write_text(OVERRIDE)
    (project / "caddy.staging.override.conf").write_text(STAGING_OVERRIDE)
    with staging_docker_off():
        assert run_stage("myapp", paths, ref=V2) == 0
    assert paths.project_staging_caddy_site("myapp").read_text() == STAGING_OVERRIDE
    assert "protected by your caddy.staging.override.conf" in capsys.readouterr().out


def test_an_unusable_staging_override_refuses_the_stage(paths, capsys) -> None:
    project = _deployed(paths)
    (project / "caddy.staging.override.conf").symlink_to("/etc/hostname")
    with staging_docker_off():
        assert run_stage("myapp", paths, ref=V2) == 1
    assert "outside the project" in capsys.readouterr().err


def test_half_set_credentials_refuse_the_stage_even_without_an_override(paths, capsys) -> None:
    _deployed(paths)
    set_key(SecretsFile.project(paths, "myapp"), "STAGING_AUTH_USER", "reviewer")
    with staging_docker_off():
        assert run_stage("myapp", paths, ref=V2) == 1
    assert "be set and non-empty" in capsys.readouterr().err
    assert not paths.project_staging_caddy_site("myapp").exists()


def test_half_set_credentials_are_refused_even_with_a_staging_override(paths) -> None:
    project = _deployed(paths)
    (project / "caddy.staging.override.conf").write_text(STAGING_OVERRIDE)
    set_key(SecretsFile.project(paths, "myapp"), "STAGING_AUTH_PASS", "pw")
    with pytest.raises(StagingAccessError):
        staging_access(paths, "myapp")
