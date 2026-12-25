# SPDX-License-Identifier: Apache-2.0
"""What vm-access-0141.py puts inside its VM: the local, unsigned releases, a
version service that answers on loopback, an alert receiver on the guest's own
address, an off-site store in a container, and the test projects and plugin.
"""
from __future__ import annotations

import io
import json
import shlex
import tarfile
import time

import yaml

import access0141_box as box

OLD, BASE, NEW = "0.13.2", "0.14.0", "0.14.1"
NEXT = "0.14.2"  # the source of NEW under a later number: what NEW itself upgrades to
# The test's own files: below boxmunge's root, where AIDE does not look, so that writing one is
# never a change that makes the rebuild of AIDE's database refuse.
SCRATCH = "/opt/boxmunge/vm-test"
SHIM = "/opt/boxmunge/bin/boxmunge-upgrade"
VERSION_PORT, ALERT_PORT, STORE_PORT = 47188, 47189, 47187
VERSION_URL = f"http://127.0.0.1:{VERSION_PORT}"
ALERTS = "/opt/boxmunge/vm-test/alerts.jsonl"
RELEASE_URL = "https://github.com/boxmunge/boxmunge/releases"
AUTH = f"auth.{box.DOMAIN}"
PLUGIN, PLUGIN_HOST = "ops", f"ops.{box.DOMAIN}"

# Local releases come from /opt/boxmunge/vm-test/release/<version>; every other URL goes out.
# With --write-out the caller reads the status from stdout.
CURL = f"""#!/bin/sh
for a; do last=$a; done
case "$last" in
{RELEASE_URL}/download/v*/*)
    rest=${{last#{RELEASE_URL}/download/v}}; dir=/opt/boxmunge/vm-test/release/${{rest%%/*}}
    if [ -d "$dir" ]; then
        prev=; out=; code=
        for a; do [ "$prev" = -o ] && out=$a; [ "$a" = --write-out ] && code=1; prev=$a; done
        [ -f "$dir/${{last##*/}}" ] || {{ [ -n "$code" ] && printf 404; exit 22; }}
        cp "$dir/${{last##*/}}" "$out" || exit 23
        [ -n "$code" ] && printf 200
        exit 0
    fi ;;
esac
exec /usr/bin/curl "$@"
"""
# The local builds are unsigned: accept exactly their SHA256SUMS.
COSIGN = """#!/bin/sh
if [ "$1" = verify-blob ]; then
    for a; do last=$a; done
    for sums in /opt/boxmunge/vm-test/release/*/SHA256SUMS; do cmp -s "$last" "$sums" && exit 0; done
fi
exec /opt/boxmunge/vm-test/staging/cosign "$@"
"""
VERSION_SERVICE = f"""import http.server, pathlib
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = pathlib.Path('/opt/boxmunge/vm-test/offer.json').read_bytes()
        self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        self.send_response(204); self.end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', {VERSION_PORT}), H).serve_forever()
"""
RECEIVER = f"""import http.server, json, pathlib
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        down = pathlib.Path('/opt/boxmunge/vm-test/receiver-down').exists()
        if not down:
            with open('{ALERTS}', 'a') as out:
                out.write(json.dumps(json.loads(body)) + chr(10))
        self.send_response(503 if down else 200); self.send_header('Content-Length', '0'); self.end_headers()
http.server.ThreadingHTTPServer(('10.0.2.15', {ALERT_PORT}), H).serve_forever()
"""
NOTHING_NEW = {"security": None, "breakfix": None, "latest": None, "blocked": None}


def offer(version: str | None) -> None:
    """What the VM's version service answers from now on."""
    answer = dict(NOTHING_NEW)
    if version:
        answer["breakfix"] = answer["latest"] = {
            "version": version, "url": f"{RELEASE_URL}/tag/v{version}", "class": "breakfix"}
    box.push(json.dumps(answer).encode(), "/opt/boxmunge/vm-test/offer.json")


def _unit(name: str, script: str, body: str) -> None:
    box.push(body.encode(), f"/opt/boxmunge/vm-test/staging/{script}")
    box.push((f"[Unit]\nAfter=network-online.target\nWants=network-online.target\n[Service]\n"
              f"ExecStart=/usr/bin/python3 -I /opt/boxmunge/vm-test/staging/{script}\nRestart=always\nRestartSec=2\n"
              "[Install]\nWantedBy=multi-user.target\n").encode(), f"/etc/systemd/system/{name}.service")


def upload_release(version: str, *, port: int = box.SSH, place: str = f"{SCRATCH}/release") -> None:
    for path in sorted((box.CACHE / "rel" / version).iterdir()):
        box.push(path, f"{place}/{version}/{path.name}", port=port)


def wrap_tools() -> None:
    """The curl and cosign wrappers; run again after an install put cosign back."""
    box.root("""set -e
mkdir -p /opt/boxmunge/vm-test/staging
if [ -x /usr/local/bin/cosign ] && ! head -c 9 /usr/local/bin/cosign | grep -q '#!/bin/sh'; then
    mv /usr/local/bin/cosign /opt/boxmunge/vm-test/staging/cosign
fi
test -x /opt/boxmunge/vm-test/staging/cosign""")
    # Only what differs is written: AIDE would report a file written again.
    for name, body in (("curl", CURL), ("cosign", COSIGN)):
        box.push(body.encode(), f"{SCRATCH}/staging/{name}.wrapper", mode="0755")
        box.root(f"cmp -s {SCRATCH}/staging/{name}.wrapper /usr/local/bin/{name} || "
                 f"install -m 0755 {SCRATCH}/staging/{name}.wrapper /usr/local/bin/{name}")


def version_service_file() -> None:
    box.push(VERSION_SERVICE.encode(), f"{SCRATCH}/staging/version_service.py")


def install_services() -> None:
    wrap_tools()
    offer(None)
    _unit("vm-version-service", "version_service.py", VERSION_SERVICE)
    _unit("vm-alert-receiver", "receiver.py", RECEIVER)
    drop_in = f'[Service]\nEnvironment="BOXMUNGE_VERSION_CHECK_URL={VERSION_URL}"\n'
    for unit in ("auto-update", "health"):
        box.push(drop_in.encode(), f"/etc/systemd/system/boxmunge-{unit}.service.d/vm.conf")
    box.root(f"""set -e
grep -q boxmunge.dev /etc/hosts || echo '127.0.0.1 boxmunge.dev www.boxmunge.dev' >> /etc/hosts
touch {ALERTS}
systemctl daemon-reload
systemctl enable --now vm-version-service vm-alert-receiver""")


OFFSITE = f"""set -e
image=$(docker inspect -f '{{{{.Image}}}}' boxmunge-system)
net=$(docker inspect -f '{{{{range $k, $v := .NetworkSettings.Networks}}}}{{{{$k}}}}{{{{end}}}}' boxmunge-system)
mkdir -p /srv/offsite && chown deploy:deploy /srv/offsite
docker rm -f vm-offsite >/dev/null 2>&1 || true
docker run -d --name vm-offsite --restart always --network "$net" --userns host \
    --user "$(id -u deploy):$(id -g deploy)" -v /srv/offsite:/data --entrypoint rclone "$image" \
    serve webdav /data --addr :{STORE_PORT} >/dev/null
printf '[offsite]\\ntype = webdav\\nurl = http://vm-offsite:{STORE_PORT}\\nvendor = rclone\\n' \
    > /opt/boxmunge/config/rclone/rclone.conf
"""


def set_config(changes: dict) -> None:
    """Set top-level keys of boxmunge.yml with the box's own yaml."""
    script = ("import json, sys, yaml, pathlib; f = pathlib.Path('/opt/boxmunge/config/boxmunge.yml'); "
              "d = yaml.safe_load(f.read_text()); d.update(json.loads(sys.argv[1])); "
              "f.write_text(yaml.safe_dump(d, sort_keys=False))")
    box.root(f"/opt/boxmunge/env-active/bin/python -c {box.shlex.quote(script)} {box.shlex.quote(json.dumps(changes))}")


def configure_box() -> None:
    box.root(OFFSITE)
    set_config({"alerts": {"channels": [{"name": "vm", "type": "webhook", "allow_private": True,
                                         "webhook_url": f"http://10.0.2.15:{ALERT_PORT}/"}]},
                "backup_remote": f"offsite:{box.NAME}", "backup_remote_max_age": "35d"})


# --- projects ----------------------------------------------------------------

IDS = {"alpha": "01VMACCESS0000000000000000", "bravo": "01VMACCESS0000000000000001",
       "slow": "01VMACCESS0000000000000002", "gitapp": "01VMACCESS0000000000000003"}
SMOKE = "#!/bin/sh\nwget -q -O- -T 5 http://127.0.0.1:8080/ | grep -q alpha || { echo 'smoke: no answer' >&2; exit 1; }\n"
IMAGE_USER = {"user": "image", "reason": "the image's entrypoint starts as root and drops to its own user"}


def project_files(project: str, version: str = "v1", *, manifest: dict | None = None, web: dict | None = None,
                  files: dict[str, str] | None = None, smoke: str | None = None, db: dict | None = None) -> dict[str, str]:
    """A busybox site with a writable directory and a postgres behind it; `db` adds to its service."""
    service = {"build": ".", "restart": "unless-stopped", "command": ["sh", "/start.sh"],
               "volumes": ["./data/uploads:/uploads"], **(web or {})}
    compose = {"services": {
        "web": service,
        "db": {"image": "postgres:16-alpine", "restart": "unless-stopped", "read_only": False,
               "environment": {"POSTGRES_PASSWORD": "vm", "POSTGRES_DB": "vm"},
               "tmpfs": ["/var/run/postgresql", "/tmp"], "volumes": ["pgdata:/var/lib/postgresql/data"], **(db or {})}},
        "volumes": {"pgdata": {}}}
    doc = {"schema_version": 3, "id": IDS[project], "project": project, "source": "bundle",
           "hosts": [f"{project}.{box.DOMAIN}"],
           "services": {"web": {"port": 8080, "routes": [{"path": "/"}], "smoke": "boxmunge-scripts/smoke.sh",
                                "writable": {"external": True}},
                        "db": {"internal": True, "writable": {"external": True}, "security": IMAGE_USER}},
           "backup": {"type": "postgres", "service": "db",
                      "dump_command": "pg_dump --clean --if-exists -U postgres vm",
                      "restore_command": "psql -v ON_ERROR_STOP=1 --single-transaction -U postgres vm"},
           **(manifest or {})}
    return {"manifest.yml": yaml.safe_dump(doc, sort_keys=False), "compose.yml": yaml.safe_dump(compose),
            "Dockerfile": f"FROM busybox:1.37\nRUN mkdir -p /site && echo '{project} {version}' > /site/index.html\n"
                          "COPY start.sh /start.sh\n",
            "start.sh": "exec httpd -f -p 8080 -h /site\n",
            "boxmunge-scripts/smoke.sh": smoke or SMOKE.replace("alpha", project), **(files or {})}


def bundle(files: dict[str, str], top: str) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode, info.mtime = len(text.encode()), 0o644, int(time.time())
            tar.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def ref(number: int) -> str:
    return f"2026-12-24T{number:06d}000000"


def put_bundle(project: str, number: int, **options) -> str:
    """A bundle in the inbox under a known ref, as reception would file it."""
    name = f"/opt/boxmunge/inbox/{project}-{ref(number)}.tar.gz"
    box.push(bundle(project_files(project, f"v{number}", **options), project), name, mode="0640")
    box.root(f"chown deploy:deploy {name}")
    return ref(number)


PLUGIN_CALL = """import http.client, json, os, socket, sys
class C(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(os.environ['BOXMUNGE_API_SOCKET'])
def call(method, path, body=None):
    c = C('boxmunge', timeout=60)
    c.request(method, path, json.dumps(body) if body is not None else None, {'Content-Type': 'application/json'})
    r = c.getresponse(); return r.status, r.read().decode()
if __name__ == '__main__':
    status, text = call(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else None)
    print(status, text)
"""
PLUGIN_SERVER = """import http.server, json, sys
sys.path.insert(0, '/app')
from call import call
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        text = b'ops plugin'
        if self.path.startswith('/read/'):
            project, action = self.path.split('/')[2:4]
            status, text = call('POST', '/v1/actions/' + action, {'params': {'project': project},
                'session_proof': self.headers.get('X-Boxmunge-Session-Proof', '')})
            text = f'{status} {text}'.encode()
        self.send_response(200); self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(text))); self.end_headers(); self.wfile.write(text)
http.server.ThreadingHTTPServer(('0.0.0.0', 8000), H).serve_forever()
"""


def plugin_bundle() -> bytes:
    manifest = {"schema_version": 4, "project": PLUGIN,
                "plugin": {"name": PLUGIN, "api": ">=1.0,<2.0", "role": "ui", "routes": {"host": PLUGIN},
                           "version": "1.0.0", "source": {"dockerfile": "Dockerfile"}}}
    return bundle({"manifest.yml": yaml.safe_dump(manifest, sort_keys=False), "server.py": PLUGIN_SERVER,
                   "call.py": PLUGIN_CALL,
                   "Dockerfile": "FROM python:3.14-alpine\nCOPY manifest.yml /boxmunge/manifest.yml\n"
                                 "COPY server.py call.py /app/\nCMD [\"python\", \"/app/server.py\"]\n"}, PLUGIN)


# An upgrade rebuilds AIDE's database in the background; a power off during it leaves the old one.
AIDE_READY = ("while systemctl is-active -q boxmunge-aide-rebaseline; do sleep 5; done; "
              "/opt/boxmunge/env-active/bin/boxmunge-server _aide-rebaseline; "
              "ls -la /var/lib/aide; cat /opt/boxmunge/upgrade-root/aide-rebaseline.json")

END_PROBATION = (
    "python3 -c \"import json; f='/opt/boxmunge/upgrade-state/probation.json'; d=json.load(open(f)); "
    "d['expires_at']='2000-01-01T00:00:00+00:00'; json.dump(d, open(f, 'w'))\" && "
    # A health tick holding upgrade.lock makes the shim skip its check.
    "for i in $(seq 24); do "
    f"BOXMUNGE_VERSION_CHECK_URL={VERSION_URL} {SHIM} check-probation; "
    "test -e /opt/boxmunge/upgrade-state/probation.json || break; sleep 5; done; "
    "ls /opt/boxmunge/upgrade-state; test ! -e /opt/boxmunge/upgrade-state/probation.json")


def upgrade(version: str) -> str:
    return f"BOXMUNGE_VERSION_CHECK_URL={VERSION_URL} {SHIM} target {version}"


def plugin_access(arguments: str) -> str:
    """`plugin access` as root, on a terminal of its own that answers its prompt with y."""
    command = shlex.quote(f"boxmunge-server plugin access {arguments}")
    return f"printf 'y\\n' | script -qec {command} /dev/null"
