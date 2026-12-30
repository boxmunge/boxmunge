# SPDX-License-Identifier: Apache-2.0
"""identity.env and identity-staging.env: content, mode, atomic writes, separation."""
import stat

import pytest

from boxmunge.identity import env_files
from boxmunge.paths import BoxPaths

PROD = env_files.OidcEnv("https://auth.example.com/r/shop", "cl_01HZZZZZZZZZZZZZZZZZZZZZZZ",
                         "nbmcs_prodsecretAAAA", env_files.app_origin(["shop.example.com", "www.shop.example.com"],
                                                                      False))
STAGE = env_files.OidcEnv("https://auth.example.com/r/shop", "cl_01HYYYYYYYYYYYYYYYYYYYYYYY",
                          "nbmcs_stagesecretBBBB", env_files.app_origin(["shop.example.com"], True))


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(tmp_path)
    p.project_dir("shop").mkdir(parents=True)
    return p


def test_production_file_content_and_origin(paths):
    env_files.write(paths, "shop", False, PROD)
    text = (paths.project_dir("shop") / "identity.env").read_text()
    assert text == ("OIDC_ISSUER=https://auth.example.com/r/shop\n"
                    "OIDC_CLIENT_ID=cl_01HZZZZZZZZZZZZZZZZZZZZZZZ\n"
                    "OIDC_CLIENT_SECRET=nbmcs_prodsecretAAAA\n"
                    "OIDC_APP_ORIGIN=https://shop.example.com\n")


def test_staging_file_uses_staging_host(paths):
    env_files.write(paths, "shop", True, STAGE)
    read = env_files.read(paths, "shop", True)
    assert read["OIDC_APP_ORIGIN"] == "https://staging.shop.example.com"
    assert not (paths.project_dir("shop") / "identity.env").exists()


def test_mode_0640_and_no_temp_left(paths):
    env_files.write(paths, "shop", False, PROD)
    env_files.write(paths, "shop", False, PROD)   # a rewrite replaces, never appends
    path = paths.project_dir("shop") / "identity.env"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert sorted(p.name for p in paths.project_dir("shop").iterdir()) == ["identity.env"]


def test_failed_write_leaves_no_temp_and_keeps_old_file(paths, monkeypatch):
    env_files.write(paths, "shop", False, PROD)
    import os

    def boom(*a, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(env_files.os, "rename", boom)
    with pytest.raises(OSError, match="disk full"):
        env_files.write(paths, "shop", False, env_files.OidcEnv(PROD.issuer, PROD.client_id, "nbmcs_new", PROD.app_origin))
    monkeypatch.undo()
    assert sorted(os.listdir(paths.project_dir("shop"))) == ["identity.env"]
    assert env_files.read(paths, "shop", False)["OIDC_CLIENT_SECRET"] == "nbmcs_prodsecretAAAA"


def test_files_never_carry_each_others_secret(paths):
    env_files.write(paths, "shop", False, PROD)
    env_files.write(paths, "shop", True, STAGE)
    prod = (paths.project_dir("shop") / "identity.env").read_text()
    stage = (paths.project_dir("shop") / "identity-staging.env").read_text()
    assert STAGE.client_secret not in prod and PROD.client_secret not in stage
    assert "staging." not in prod


def test_unsafe_value_refused(paths):
    bad = env_files.OidcEnv(PROD.issuer, PROD.client_id, "x\nOIDC_ISSUER=evil", PROD.app_origin)
    with pytest.raises(ValueError, match="OIDC_CLIENT_SECRET"):
        env_files.write(paths, "shop", False, bad)
    assert not (paths.project_dir("shop") / "identity.env").exists()


def test_symlink_is_not_followed(paths, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("OIDC_ISSUER=x\n")
    (paths.project_dir("shop") / "identity.env").symlink_to(target)
    with pytest.raises(env_files.EnvFileMalformed):
        env_files.read(paths, "shop", False)


def test_fifo_is_refused_at_once(paths):
    import os
    os.mkfifo(paths.project_dir("shop") / "identity.env")   # would block a plain open
    with pytest.raises(env_files.EnvFileMalformed, match="regular file"):
        env_files.read(paths, "shop", False)


@pytest.mark.parametrize("body", ["OIDC_ISSUER=x\nEVIL=1\n", "no equals\n",
                                  "OIDC_ISSUER=x\nOIDC_ISSUER=y\n", "OIDC_ISSUER=\xff\n"])
def test_malformed_file_names_its_line(paths, body):
    (paths.project_dir("shop") / "identity.env").write_bytes(body.encode("latin-1"))
    with pytest.raises(env_files.EnvFileMalformed):
        env_files.read(paths, "shop", False)


def test_repr_never_shows_the_secret():
    assert PROD.client_secret not in repr(PROD)
    assert PROD.client_id in repr(PROD)


def test_app_origin_needs_a_host():
    with pytest.raises(ValueError):
        env_files.app_origin([], False)
