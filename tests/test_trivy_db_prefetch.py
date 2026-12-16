"""bootstrap/trivy-db.sh: the DB is fetched once for deploy and root, best-effort."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "trivy-db.sh"
INSTALL = (REPO / "install.sh").read_text()


def _run(tmp: Path, *, have_db: set[str] = frozenset(), trivy_ok: bool = True,
         homes: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess, list[str]]:
    homes = homes or {"deploy": str(tmp / "h-deploy"), "root": str(tmp / "h-root")}
    for user, home in homes.items():
        Path(home).mkdir(exist_ok=True)
        if user in have_db:
            (Path(home) / ".cache/trivy/db").mkdir(parents=True)
            (Path(home) / ".cache/trivy/db/trivy.db").write_text("x")
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    log = tmp / "log"
    stubs = {
        "getent": 'user="$2"; case "$user" in' + "".join(
            f' {u}) echo "{u}:x:0:0::{h}:/bin/sh";;' for u, h in homes.items())
        + ' *) exit 2;; esac',
        "runuser": f'echo "runuser $*" >> {log}; shift 2; exec "$@"',   # drop: -u USER --
        "timeout": 'shift; exec "$@"',
        "env": 'shift; exec "$@"',
        "trivy": f'echo "trivy $*" >> {log}; ' + ('exit 0' if trivy_ok else 'echo "boom: no route" >&2; exit 1'),
    }
    for name, body in stubs.items():
        (bin_dir / name).write_text("#!/bin/bash\n" + body + "\n")
        (bin_dir / name).chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "LC_ALL": "C"}
    proc = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30)
    return proc, (log.read_text().splitlines() if log.exists() else [])


def test_fetches_for_deploy_and_root_when_no_db_exists(tmp_path) -> None:
    proc, log = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert [l for l in log if l.startswith("runuser")] == [
        f"runuser -u deploy -- env HOME={tmp_path}/h-deploy timeout 600 trivy image --cache-dir {tmp_path}/h-deploy/.cache/trivy --download-db-only",
        f"runuser -u root -- env HOME={tmp_path}/h-root timeout 600 trivy image --cache-dir {tmp_path}/h-root/.cache/trivy --download-db-only"]
    assert "Trivy DB fetched for deploy" in proc.stdout


def test_an_account_that_has_a_db_is_left_alone(tmp_path) -> None:
    proc, log = _run(tmp_path, have_db={"deploy", "root"})
    assert proc.returncode == 0 and log == []
    assert "Trivy DB present for deploy; skipping download" in proc.stdout
    assert "Trivy DB present for root; skipping download" in proc.stdout


def test_a_failed_fetch_says_so_and_still_exits_zero(tmp_path) -> None:
    proc, _ = _run(tmp_path, trivy_ok=False)
    assert proc.returncode == 0, proc.stderr
    assert "fetch for deploy failed; its first scan downloads it (boom: no route)" in proc.stdout


def test_install_runs_it_after_the_deploy_user_exists_and_on_every_install() -> None:
    call = INSTALL.index('bash "${SCRIPT_DIR}/bootstrap/trivy-db.sh"')
    assert call > INSTALL.index('bash "${SCRIPT_DIR}/bootstrap/init-host.sh" "$@"')
    # outside the fresh-install branch: the next top-level line follows its `fi`
    assert re.search(r'Existing installation detected[^\n]*\nfi\n\n[^\n]*\n' +
                     re.escape('bash "${SCRIPT_DIR}/bootstrap/trivy-db.sh"'), INSTALL)
