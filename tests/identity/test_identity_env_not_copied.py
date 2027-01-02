# SPDX-License-Identifier: Apache-2.0
"""identity.env and identity-staging.env are never copied back (brief §8.2 P4):
not stashed, not in a project backup or restore, not in the staging data copy;
after a rotation the file holds the new secret and the old one appears nowhere.
Staging's environment never holds the production secret, nor the reverse.

There is no rehearsal file list in this release (0.14.1 adds the rehearsal),
so it has no test here."""
from __future__ import annotations

import gzip
import subprocess
import tarfile

import pytest
import yaml

from boxmunge import stash
from boxmunge.bundle import BOX_OWNED_ENTRIES
from boxmunge.identity import env_files
from boxmunge.staging_copy_plan import CopyPlan, StagingDataError, Store
from boxmunge.staging_prepare import refuse_identity_env_copy, write_staging_overlay
from boxmunge.version import write_installed_version

OLD = "nbmcs_OLDSECRETxxxxxxxxxxxx"
NEW = "nbmcs_NEWSECRETyyyyyyyyyyyy"
STAGE = "nbmcs_STAGESECRETzzzzzzzzzz"
MANIFEST = {
    "schema_version": 5, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": "shop", "hosts": ["shop.example.com"],
    "identity": {"auth_host": "auth.example.com",
                 "oidc": {"service": "web", "callback_paths": ["/auth/callback"]}},
    "services": {"web": {"port": 3000, "routes": [{"path": "/"}]}, "worker": {}},
}


def _env(secret: str, staging: bool) -> env_files.OidcEnv:
    return env_files.OidcEnv("https://auth.example.com/r/shop", "cl_01HZZZZZZZZZZZZZZZZZZZZZZZ", secret,
                             env_files.app_origin(["shop.example.com"], staging))


@pytest.fixture
def project(paths):
    d = paths.project_dir("shop")
    d.mkdir(parents=True)
    (d / "manifest.yml").write_text(yaml.safe_dump(MANIFEST))
    (d / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    (d / "secrets.env").write_text("APP=1\n")
    env_files.write(paths, "shop", False, _env(OLD, False))
    env_files.write(paths, "shop", True, _env(STAGE, True))
    return d


def _everywhere(root, needle: str) -> list[str]:
    """Every file under root holding needle, gzip and tar members included."""
    found = []
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        if data[:2] == b"\037\213":
            data = gzip.decompress(data)
        if needle.encode() in data:
            found.append(str(path))
    return found


def _rotate(paths) -> None:
    env_files.write(paths, "shop", False, _env(NEW, False))


# ---- the upgrade stash -------------------------------------------------------

def test_stash_project_files_are_pinned() -> None:
    assert stash._PROJECT_FILES == ("manifest.yml", "compose.yml", "project.env", "secrets.env")


def test_stash_round_trip_never_carries_an_identity_env(paths, project) -> None:
    (paths.root / "stashes").mkdir(exist_ok=True)
    paths.config_file.write_text("hostname: test\n")
    write_installed_version(paths, "0.14.0", "abc1234")
    archive = stash.create_stash(paths).path
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    assert "projects/shop/secrets.env" in names
    assert not [n for n in names if "identity" in n]
    _rotate(paths)
    stash.restore_stash(paths, archive)
    assert env_files.read(paths, "shop", False)["OIDC_CLIENT_SECRET"] == NEW
    assert env_files.read(paths, "shop", True)["OIDC_CLIENT_SECRET"] == STAGE
    assert _everywhere(paths.root, OLD) == []


# ---- project backup and restore -----------------------------------------------

def test_backup_and_restore_carry_app_data_only(paths, project, monkeypatch) -> None:
    """A snapshot is what the dump command writes from inside the container,
    and a restore pipes it back in: no project file is read or written."""
    from boxmunge import backup_dump
    from boxmunge import restore_core

    def dump(project_dir, name, service, command, *, timeout, stdout, **kw):
        stdout.write(b"app-data-only")
        return subprocess.CompletedProcess([], 0, b"", b"")
    monkeypatch.setattr(backup_dump, "run_in_service", dump)
    monkeypatch.setattr("boxmunge.backup.chown_for_system_container", lambda *a: None)
    monkeypatch.setattr("boxmunge.backup.fchown_for_system_container", lambda *a: None)
    raw = backup_dump.execute_dump(paths, "shop", "dump", "web")
    with open(raw, "rb") as f:
        snapshot = f.read()
    assert snapshot == b"app-data-only"

    _rotate(paths)
    received = []

    def restore_in(project_dir, name, service, command, *, timeout, stdin, **kw):
        received.append(stdin.read())
        return subprocess.CompletedProcess([], 0, "", "")
    monkeypatch.setattr(restore_core, "run_in_service", restore_in)
    with open(raw, "rb") as f:
        restore_core.run_restore_command(project, "shop", "web", "restore", f.fileno())
    assert received == [b"app-data-only"]
    assert env_files.read(paths, "shop", False)["OIDC_CLIENT_SECRET"] == NEW
    assert _everywhere(paths.project_backups("shop"), OLD) == []


# ---- the staging data copy ---------------------------------------------------

@pytest.mark.parametrize("name", ["identity.env", "identity-staging.env"])
def test_staging_copy_refuses_an_identity_env_store(tmp_path, name) -> None:
    src = Store("bind", f"./{name}", str(tmp_path / name))
    dest = Store("bind", f"./{name}", str(tmp_path / f"{name}-staging"))
    with pytest.raises(StagingDataError, match=f"would copy ./{name}.*identity-staging.env"):
        refuse_identity_env_copy(CopyPlan(pairs=[(src, dest)]))


def test_staging_copy_of_data_passes(tmp_path) -> None:
    data = Store("bind", "./data", str(tmp_path / "data"))
    refuse_identity_env_copy(CopyPlan(pairs=[(data, Store("bind", "./data", str(tmp_path / "d")))]))


def test_identity_env_files_are_box_state(paths, project, tmp_path) -> None:
    """A release install keeps them, they are never release code (so never in
    .releases/previous for a rollback to copy back), a bundle may not carry
    them, a container may not mount them read-write, and the bind-source
    record never hashes them (a rotation rewrites them between deploys)."""
    from boxmunge.bind_sources import _CONTROL_FILES
    from boxmunge.bundle import BundleError, check_bundle_contents
    from boxmunge.compose_own_files import CONTROL_ENTRIES
    from boxmunge.release import install_release, live_code_entries
    names = {"identity.env", "identity-staging.env"}
    assert names <= set(BOX_OWNED_ENTRIES) and names <= set(CONTROL_ENTRIES)
    assert not names & set(_CONTROL_FILES)
    assert not names & {e.name for e in live_code_entries(project)}
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "manifest.yml").write_text(yaml.safe_dump(MANIFEST))
    (tree / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    install_release(tree, project)
    assert env_files.read(paths, "shop", False)["OIDC_CLIENT_SECRET"] == OLD
    assert env_files.read(paths, "shop", True)["OIDC_CLIENT_SECRET"] == STAGE
    for name in names:
        (tree / name).write_text("OIDC_CLIENT_SECRET=x\n")
        with pytest.raises(BundleError, match=name):
            check_bundle_contents(tree)
        (tree / name).unlink()


# ---- production and staging never see each other's secret ---------------------

def _env_files_named(overlay: dict, base) -> dict[str, list[str]]:
    out = {}
    for name, svc in overlay["services"].items():
        out[name] = [str(base / p[2:]) if p.startswith("./") else p for p in svc.get("env_file", [])]
    return out


def _secrets_in(files: list[str]) -> str:
    return "".join(open(f).read() for f in files)


def test_staging_environment_never_holds_the_production_secret(paths, project, monkeypatch, tmp_path):
    from boxmunge.compose import render_compose_override
    _rotate(paths)
    monkeypatch.setattr("boxmunge.staging_prepare.load_user_compose",
                        lambda path, name: {"services": {"web": {}, "worker": {}}})
    release = tmp_path / "release"
    release.mkdir()
    write_staging_overlay(paths, "shop", MANIFEST, release, release, None, None)
    from boxmunge.staged_release import STAGING_OVERLAY
    staging = _env_files_named(yaml.safe_load((release / STAGING_OVERLAY).read_text()), release)
    production = _env_files_named(yaml.safe_load(render_compose_override(
        paths, MANIFEST, {"services": {"web": {}, "worker": {}}}, {}, installing=True,
        digests={}, bases={})), project)
    assert str(project / "identity-staging.env") in staging["web"]
    assert str(project / "identity.env") in production["web"]
    assert not any("identity" in f for f in staging["worker"] + production["worker"])
    staged, produced = _secrets_in(staging["web"]), _secrets_in(production["web"])
    assert STAGE in staged and NEW not in staged and OLD not in staged
    assert NEW in produced and STAGE not in produced
