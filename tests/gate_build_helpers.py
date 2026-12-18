# SPDX-License-Identifier: Apache-2.0
"""The gate image's source digest, computed independently of the shipped
transfer code (bootstrap/gate-sources.sh), and the build arguments a test
build of gate/Dockerfile needs."""
from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE_PY = ("__init__.py", "__main__.py", "app.py", "client.py", "security.py", "wall_paths.py")


def gate_image_digest(gate: Path) -> str:
    """sha256 of `find . -type f | LC_ALL=C sort | xargs sha256sum` over
    what gate/Dockerfile copies to /app/gate, taken from the tree <gate>."""
    names = [*GATE_PY, *("static/" + p.name for p in (gate / "static").iterdir())]
    lines = "".join(f"{hashlib.sha256((gate / n).read_bytes()).hexdigest()}  ./{n}\n"
                    for n in sorted(names, key=str.encode))
    return hashlib.sha256(lines.encode()).hexdigest()


def gate_build_args() -> list[str]:
    """`docker build` arguments for the repository's own gate sources."""
    return ["--build-arg", f"BOXMUNGE_GATE_SOURCES={gate_image_digest(REPO / 'gate')}"]


def transfer_code() -> str:
    """The stdlib-only transfer program both shipped copies run."""
    text = (REPO / "bootstrap" / "gate-sources.sh").read_text()
    return text.split("<<'PYGATE'\n", 1)[1].split("\nPYGATE", 1)[0]


def run_transfer(src: Path, dest: Path, mode: str) -> subprocess.CompletedProcess:
    return subprocess.run(["python3", "-I", "-", str(src), str(dest), mode, "replace"],
                          input=transfer_code(), text=True, capture_output=True, timeout=60)
