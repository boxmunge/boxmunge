"""bootstrap/crowdsec-bouncer.sh's saved registration name, run against
stand-ins for cscli, CrowdSec's local API (curl) and systemd.

The name file can name a registration that is gone, revoked, not the one the
configured key belongs to, or nothing at all; each must leave a run that
passes (forgetting the name, retiring nothing) rather than one that fails
until the file is edited. The runs against real CrowdSec are in
tests/integration/test_host_defences_trixie.py. Needs Docker.
"""
from __future__ import annotations

import pytest

from tests.integration.conftest import skip_no_docker
from tests.integration.test_bootstrap_trixie import _run_on_trixie

pytestmark = [pytest.mark.integration, skip_no_docker]

CONFIG = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
NAME_FILE = f"{CONFIG}.boxmunge-name"

# State: /tmp/b.json is CrowdSec's bouncer list, /tmp/keys maps "key name".
# A pull (on restart, and on each is-active while running) marks the
# registration whose key the config holds as a firewall bouncer that pulled.
_STUBS = r"""mkdir -p /stubs /etc/crowdsec/bouncers
cat > /stubs/cscli <<'SH'
#!/bin/bash
set -e
case "$1 $2" in
"bouncers list") cat /tmp/b.json ;;
"bouncers add")
    k="k${RANDOM}${RANDOM}"; echo "$k $3" >> /tmp/keys
    jq --arg n "$3" '. + [{name: $n, revoked: false, type: "", last_pull: null}]' /tmp/b.json > /tmp/b.new
    mv /tmp/b.new /tmp/b.json; printf '%s\n' "$k" ;;
"bouncers delete")
    jq --arg n "$3" 'map(select(.name != $n))' /tmp/b.json > /tmp/b.new; mv /tmp/b.new /tmp/b.json ;;
esac
SH
cat > /stubs/curl <<'SH'
#!/bin/bash
key="$(sed -n 's/^header = "X-Api-Key: \(.*\)"$/\1/p')"
name="$(awk -v k="$key" '$1 == k { print $2 }' /tmp/keys)"
if [ -n "$name" ] && jq -e --arg n "$name" 'any(.[]; .name == $n and (.revoked | not))' /tmp/b.json >/dev/null
then printf 200; else printf 403; fi
SH
cat > /stubs/pull <<'SH'
#!/bin/bash
key="$(sed -n 's/^api_key: //p' /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml | tail -n 1)"
name="$(awk -v k="$key" '$1 == k { print $2 }' /tmp/keys)"
[ -n "$name" ] || exit 0
now="$(date -u -d "@$(( $(date +%s) + 1 ))" +%Y-%m-%dT%H:%M:%SZ)"
jq --arg n "$name" --arg t "$now" 'map(if .name == $n and (.revoked | not)
    then .type = "crowdsec-firewall-bouncer" | .last_pull = $t else . end)' /tmp/b.json > /tmp/b.new
mv /tmp/b.new /tmp/b.json
SH
cat > /stubs/systemctl <<'SH'
#!/bin/bash
case "$1" in
restart) if [ -e /tmp/broken ]; then rm -f /tmp/active; else touch /tmp/active; pull; fi ;;
is-active) [ -e /tmp/active ] || exit 3; [ -e /tmp/broken ] || pull ;;
esac
exit 0
SH
chmod +x /stubs/*
export PATH=/stubs:$PATH
sed 's/^VERIFY_SECONDS=60$/VERIFY_SECONDS=4/' /bootstrap/crowdsec-bouncer.sh > /tmp/bouncer.sh
# reset <configured key's registration> [other registrations...]
reset() {
    : > /tmp/keys; echo '[]' > /tmp/b.json; rm -f /tmp/active /tmp/broken NAME_FILE
    for n in "$@"; do
        echo "key-$n $n" >> /tmp/keys
        jq --arg n "$n" '. + [{name: $n, revoked: false, type: "", last_pull: null}]' /tmp/b.json > /tmp/b.new
        mv /tmp/b.new /tmp/b.json
    done
    printf 'api_url: http://127.0.0.1:8080/\napi_key: key-%s\n' "$1" > CONFIG
}
run() {
    bash /tmp/bouncer.sh > /tmp/out 2>&1; rc=$?
    echo "== $1 rc=${rc}"; cat /tmp/out
    echo "NAMEFILE=$(cat NAME_FILE 2>/dev/null || echo none)"
    echo "LEFT=$(jq -r '[.[].name] | sort | join(",")' /tmp/b.json)"
}
""".replace("NAME_FILE", NAME_FILE).replace("CONFIG", CONFIG)

PKG = "FirewallBouncer-pkg"
OURS = "boxmunge-firewall-bouncer-"

_SCENARIOS = f"""
reset {PKG} {OURS}1; run missing
reset {PKG}; : > {NAME_FILE}; run empty
reset {PKG}; echo {OURS}5 > {NAME_FILE}; run deleted
reset {PKG}; echo '../x' > {NAME_FILE}; run garbage
reset {PKG} {OURS}6; echo {OURS}6 > {NAME_FILE}
jq 'map(if .name == "{OURS}6" then .revoked = true else . end)' /tmp/b.json > /tmp/b.new; mv /tmp/b.new /tmp/b.json
run revoked
reset {PKG} {OURS}7; echo {OURS}7 > {NAME_FILE}; run reconfigured
reset {OURS}8 {OURS}3 {PKG}; echo {OURS}8 > {NAME_FILE}; run healthy
reset gone {OURS}2; sed -i 's/^api_key: .*/api_key: key-unknown/' {CONFIG}; touch /tmp/broken; run register-fails
rm /tmp/broken; run next-run
"""


def _left(*names: str) -> str:
    """The registrations a run leaves, as it prints them (jq's sort)."""
    return "LEFT=" + ",".join(sorted(names)) + "\n"


def _runs(out: str) -> dict[str, str]:
    parts = out.split("== ")[1:]
    return {p.split(" ", 1)[0]: p for p in parts}


def test_a_saved_name_never_leaves_a_run_that_cannot_pass() -> None:
    result = _run_on_trixie("apt-get install -y -qq jq >/dev/null\n" + _STUBS + _SCENARIOS,
                            timeout=600)
    assert result.returncode == 0, result.stdout + result.stderr
    runs = _runs(result.stdout)

    missing = runs["missing"]
    assert "rc=0" in missing and "WARNING" not in missing
    assert _left(f"{OURS}1", PKG) in missing        # nothing named, nothing retired

    for stale in ("empty", "deleted", "garbage", "revoked"):
        out = runs[stale]
        assert "rc=0" in out, out
        assert "names no registration CrowdSec lists as active" in out, out
        assert "NAMEFILE=none" in out, out

    reconfigured = runs["reconfigured"]
    assert "rc=0" in reconfigured and f"pulls with a key that is not {OURS}7's" in reconfigured
    assert "NAMEFILE=none" in reconfigured and _left(f"{OURS}7", PKG) in reconfigured

    healthy = runs["healthy"]
    assert "rc=0" in healthy and "WARNING" not in healthy
    assert f"NAMEFILE={OURS}8" in healthy and _left(f"{OURS}8", PKG) in healthy

    failed = runs["register-fails"]
    assert "rc=1" in failed and "Registering crowdsec-firewall-bouncer" in failed
    assert "is the\n       bouncer there, unrevoked, with a recent last pull?" in failed
    assert "the next run checks it without registering again" in failed
    new = failed.split("NAMEFILE=", 1)[1].split("\n", 1)[0]
    assert new.startswith(OURS) and _left("gone", f"{OURS}2", new) in failed  # none retired yet

    after = runs["next-run"]
    assert "rc=0" in after and "Registering" not in after and "WARNING" not in after
    # Our older registration retired; one not of ours ("gone") kept.
    assert f"NAMEFILE={new}" in after and _left("gone", new) in after
