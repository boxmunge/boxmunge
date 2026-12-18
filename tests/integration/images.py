# SPDX-License-Identifier: Apache-2.0
"""The registry images the integration tests use, pulled before they run.

Starts never pull (boxmunge refuses a start whose image is not in the local
store), so a module that starts one of these images through boxmunge needs it
pulled first. It must not rely on an earlier module having pulled it: CI runs
the modules in shards, and which modules run before which changes with them.

Before the first test, tests/integration/conftest.py pulls every image in
IMAGES that a selected module names, in its own source, in a helper module
it imports from tests.integration, or in a file of tests/integration it names
(a compose file, a Dockerfile, a script). tests/test_integration_images.py
fails when a file here names an image-like reference that is in neither
IMAGES nor NOT_IMAGES, so a new image cannot be left to luck. The remapped
daemon's modules (userns/) pull their own images after each remap, into the
store the remapped daemon uses: they declare theirs in USERNS_IMAGES, which
the same test checks over userns/. CI's Docker Hub mirror holds every image
named here (scripts/ci-images.py).
"""
from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent

IMAGES = frozenset({
    "docker:28.5.2-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac",
    "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e",
    "alpine:3.19.0",
    "alpine:3.20",
    "busybox:1.36",
    "busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
    "caddy:2-alpine",
    "caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
    "crowdsecurity/crowdsec:v1.6.8",
    "debian:bookworm",
    "debian:bookworm-20240110-slim",
    "debian:trixie",
    "debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6",
    "mysql:8.4",
    "nginx:1",
    "nginx:1.25",
    "nginx:1.27-alpine",
    "nginx:alpine",
    "postgres:16",
    "postgres:16-alpine",
    "python:3.13-slim",
    "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7",
    "python:3.13-slim-trixie",
    "redis:7-alpine",
    "registry:2",
})

# Strings shaped like an image reference that are not one to pull: images
# the tests build or tag themselves, compose and Docker syntax, user:group.
NOT_IMAGES = frozenset({
    "src:url", "font-family:ScreenCustom", "background-image:url",  # CSS fragments in the status screen page test
    "boxmunge.invalid/plugin:qualification-",  # unique locally built starter images
    "boxmunge.invalid/gate:qualification-",  # unique locally built gate image
    "fixture:backups",  # a backup_remote value in shim_hop.sh, not an image
    "boxmunge.invalid/gate:stale-",  # unique locally built gate image (staleness test)
    "boxmunge-remap:boxmunge-remap",   # user:group
    "boxmunge.invalid/projb/web:latest",  # built by the test
    "container:projb-db-1",            # network_mode
    "db:Status-Status",                # dpkg-query's ${db:Status-Status} field
    "deploy:deploy", "root:docker",    # user:group
    "example.com/app:c", "example.com/app:cache",  # never pulled: config only
    "host:port.", "host:repo",         # prose
    "ignored:1", "nginx:1.27",         # never pulled: config only
    "myapp-frontend:3000",             # host:port
    "myapp-web:2",                     # built by the test
    "no-new-privileges:true", "no-new-privileges:true.",  # security_opt
    "ok:1048576", "ok:1114112", "ok:1245184",  # expected output
    "plugin:dashboard",                # API principal name
    "r:gz",                            # tarfile gzip-read mode, not a registry image
    "service:db",                      # network_mode
})

# What userns/ names: the images its modules pull into the remapped daemon,
# and the strings shaped like one that are not.
USERNS_IMAGES = frozenset({
    "alpine:3.21",
    "busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662",
    "caddy:2-alpine",
    "postgres:16-alpine",
    # the orphan restore recipe (OPERATIONS.md): the canary's FROM
    "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7",
})
USERNS_NOT_IMAGES = frozenset({
    "boxmunge-probe-test:remapped",    # built by the test
    "boxmunge.invalid/dind/highids:1", "boxmunge.invalid/dind/sweep:1",  # built by the tests
    "i:03d",                           # an f-string format
    "no:cacheprovider",                # pytest -p
    "project:anon", "project:shop",    # expected output
    "remote:box",                      # an rclone remote
    "root:deploy",                     # user:group
})

IMAGE_LIKE = re.compile(
    r"(?<![\w./:-])((?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*"
    r":[A-Za-z0-9][A-Za-z0-9._-]*(?:@sha256:[0-9a-f]{64})?)(?![\w/:.-])")
SCANNED = (".py", ".sh", ".yml", ".yaml")


def image_like(text: str) -> set[str]:
    return set(IMAGE_LIKE.findall(text))


def scanned_files() -> list[Path]:
    """The files of tests/integration (but this file, and outside userns/)
    that are scanned."""
    return sorted(p for p in HERE.rglob("*") if p.is_file() and "userns" not in p.parts
                  and p != HERE / "images.py"
                  and "__pycache__" not in p.parts
                  and (p.suffix in SCANNED or p.name.startswith("Dockerfile")))


def userns_files() -> list[Path]:
    """The files of userns/ that are scanned for USERNS_IMAGES."""
    return sorted(p for p in (HERE / "userns").rglob("*") if p.is_file()
                  and "__pycache__" not in p.parts
                  and (p.suffix in SCANNED or p.name.startswith("Dockerfile")))


def _helpers(source: str) -> set[Path]:
    """The tests.integration modules a module imports."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and node.module == "tests.integration":
            names = [f"tests.integration.{a.name}" for a in node.names]  # a module each
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        elif isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        else:
            names = []
        for name in names:
            if name.startswith("tests.integration.") and not name.startswith(
                    "tests.integration.userns"):
                path = HERE / (name.removeprefix("tests.integration.").replace(".", "/") + ".py")
                if path.is_file() and path != HERE / "images.py":  # names every image
                    found.add(path)
    return found


def named_by(module: Path) -> set[str]:
    """The IMAGES a test module names: itself, conftest.py, the
    tests.integration helpers they import (and theirs), and the other files
    of tests/integration they name."""
    seen: set[Path] = set()
    # conftest.py's fixtures serve every module.
    todo = [module.resolve(), HERE / "conftest.py"]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        if path.suffix == ".py":
            todo.extend(_helpers(path.read_text()) - seen)
    texts = [p.read_text() for p in seen]
    others = [p for p in scanned_files() if p.suffix != ".py" or p.parent != HERE]
    for path in others:
        if path in seen:
            continue
        rel = path.relative_to(HERE)
        if any(rel.parts[0] in text for text in texts):
            texts.append(path.read_text())
    return {ref for text in texts for ref in image_like(text)} & IMAGES


def ensure(refs: set[str], why: str) -> None:
    """Pull each of refs that the local store lacks; a failed pull fails."""
    for ref in sorted(refs):
        if subprocess.run(["docker", "image", "inspect", ref], capture_output=True,
                          timeout=60, check=False).returncode == 0:
            continue
        pulled = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True,
                                timeout=600, check=False)
        if pulled.returncode != 0:
            raise RuntimeError(f"cannot pull {ref} ({why}): {pulled.stderr.strip()}")
