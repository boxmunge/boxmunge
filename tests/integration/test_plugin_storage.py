# SPDX-License-Identifier: Apache-2.0
"""Real plugin data ownership, retained contents and platform archive capture."""
import io
import subprocess
import tarfile
import uuid

import pytest

from boxmunge import data_helper, plugin_storage as storage
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]


def test_plugin_volume_ownership_retention_archive_and_limit(helper_image, monkeypatch, tmp_path):
    project = "store-" + uuid.uuid4().hex[:12]
    entry = {"uid": 62001, "data_limit_bytes": 65536,
             "release": {"publisher": {"issuer": "https://publisher.example", "subject": "reviewed"}}}
    # Exercise the production threshold using KiB, without a large test write.
    monkeypatch.setattr(storage, "DEFAULT_LIMIT", 65536)
    target = storage.name(project)
    try:
        storage.ensure(project, entry)
        def plugin(script):
            result = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", "62001:62001", *data_helper.volume(target, "/data"),
                "--entrypoint", "sh", helper_image, "-c", script], capture_output=True, timeout=15)
            assert result.returncode == 0, result.stderr.decode()
        plugin('test "$(stat -c %u:%g:%a /data)" = 62001:62001:700 && '
               'printf persistent > /data/state && ln -s /not-mounted/secret /data/link')
        storage.ensure(project, entry)  # reinstall/heal preserves contents
        plugin('test "$(cat /data/state)" = persistent && test ! -e /config && test ! -e /projects')
        with (tmp_path / "dump").open("w+b") as output:
            result = storage.dump(project, entry["release"]["publisher"], output, 15)
            assert result.returncode == 0, result.stderr
            output.seek(0)
            with tarfile.open(fileobj=io.BytesIO(output.read()), mode="r:gz") as archive:
                assert archive.extractfile("./state").read() == b"persistent"
                assert archive.getmember("./link").issym()
        plugin('dd if=/dev/zero of=/data/full bs=1024 count=64 2>/dev/null')
        with pytest.raises(ValueError, match="reaching.*limit"):
            storage.require_room(project, entry, fresh=True)
        assert storage.inspect(project, entry["release"]["publisher"]) == target
        raised = {**entry, "data_limit_bytes": 128 * 1024}
        storage.ensure(project, raised)
        storage.purge(project, raised)
        with pytest.raises(ValueError, match="missing"):
            storage.inspect(project, entry["release"]["publisher"])
    finally:
        subprocess.run(["docker", "volume", "rm", "-f", target], capture_output=True, timeout=15)
        storage.invalidate(project)
