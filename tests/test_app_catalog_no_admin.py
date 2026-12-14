# SPDX-License-Identifier: Apache-2.0
"""A project without an admin block has an empty app catalog, and undeclared
app endpoints reach the browser as apid's 404, not a proxy 502."""
import json
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

import yaml

from boxmunge.api.apid import build_dev_app
from boxmunge.api.dev.fixture import make_fixture
from tests.api.unix_http import serving
from tests.test_dashboard_starter import UnixPreview, fetch
from tests.userns_helpers import ready_dev_box

PROJECT = "shop"


@contextmanager
def no_admin_preview(tmp_path, monkeypatch):
    paths = make_fixture(tmp_path / "box")
    ready_dev_box(paths, monkeypatch)
    app = build_dev_app(paths.root, "dashboard", controls=True)
    manifest = paths.project_manifest(PROJECT)
    doc = yaml.safe_load(manifest.read_text())
    del doc["admin"]
    manifest.write_text(yaml.safe_dump(doc))
    # AF_UNIX names must stay below macOS's short limit.
    with tempfile.TemporaryDirectory(prefix="bm-na-", dir="/tmp") as directory:
        api, ui = Path(directory) / "a", Path(directory) / "u"
        with serving(app, api):
            assets = Path(__file__).resolve().parents[1] / "plugins" / "dashboard-starter"
            server = UnixPreview(ui, assets, api)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                yield app, ui, server
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


def _data_error(ui, server):
    status, _, raw = fetch(ui, server, "/api/app-data?" + urlencode({"project": PROJECT, "name": "stats"}))
    return status, json.loads(raw)


def test_no_admin_block_is_an_empty_catalog(tmp_path, monkeypatch):
    with no_admin_preview(tmp_path, monkeypatch) as (app, ui, server):
        status, body = app.handle("GET", f"/v1/apps/{PROJECT}/catalog", None)
        assert status == 200, body
        assert body["data"] == {"project": PROJECT, "data": [], "actions": []}
        status, _, raw = fetch(ui, server, "/api/app-catalog?" + urlencode({"project": PROJECT}))
        document = json.loads(raw)
        assert status == 200 and document["ok"], document
        assert document["data"] == {"project": PROJECT, "data": [], "actions": []}


def test_undeclared_endpoint_reaches_the_browser_as_404(tmp_path, monkeypatch):
    with no_admin_preview(tmp_path, monkeypatch) as (_, ui, server):
        status, document = _data_error(ui, server)
        assert status == 404, document
        assert document["error"]["code"] == "app_not_declared"


def test_undeclared_message_has_one_full_stop(tmp_path, monkeypatch):
    with no_admin_preview(tmp_path, monkeypatch) as (_, ui, server):
        message = _data_error(ui, server)[1]["error"]["message"]
        assert "admin block" in message and ".." not in message
