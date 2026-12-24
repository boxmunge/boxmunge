"""Memory and IO tuning install.sh applies on every install and upgrade:
THP on madvise, the AIDE daily check's priority. Run in bash on temp paths."""
from __future__ import annotations

import os
import sys
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"
INSTALL = (REPO / "install.sh").read_text()


def _run(script: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(BOOTSTRAP / script)], capture_output=True, text=True,
                          timeout=30, check=False, env={**os.environ, **env})


def test_thp_is_set_now_and_at_boot(tmp_path) -> None:
    thp, tmpfiles = tmp_path / "enabled", tmp_path / "d" / "boxmunge-thp.conf"
    thp.write_text("[always] madvise never\n")
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(thp), BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0, result.stderr
    assert thp.read_text() == "madvise\n"
    assert "w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n" in tmpfiles.read_text()


def test_thp_never_and_madvise_are_left_alone(tmp_path) -> None:
    for current in ("always madvise [never]\n", "always [madvise] never\n"):
        thp, tmpfiles = tmp_path / "enabled", tmp_path / "boxmunge-thp.conf"
        thp.write_text(current)
        result = _run("thp.sh", BOXMUNGE_THP_FILE=str(thp), BOXMUNGE_THP_TMPFILES=str(tmpfiles))
        assert result.returncode == 0 and "left as it is" in result.stdout
        assert thp.read_text() == current and not tmpfiles.exists()


def test_thp_is_skipped_quietly_where_the_file_is_missing(tmp_path) -> None:
    tmpfiles = tmp_path / "boxmunge-thp.conf"
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(tmp_path / "absent"),
                  BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0 and "left as it is" in result.stdout
    assert not tmpfiles.exists()


def test_install_runs_thp_on_every_install_and_upgrade() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/thp.sh"' in INSTALL


def _journald(tmp_path, **files: str) -> tuple[subprocess.CompletedProcess, Path, Path]:
    conf_dir, main, log = tmp_path / "journald.conf.d", tmp_path / "journald.conf", tmp_path / "calls"
    conf_dir.mkdir()
    fake = tmp_path / "systemctl"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    fake.chmod(0o755)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    main.write_text(files.pop("main", "[Journal]\n#SystemMaxUse=\n"))
    for name, text in files.items():
        (conf_dir / name).write_text(text)
    result = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(conf_dir),
                  BOXMUNGE_JOURNALD_CONF=str(main), BOXMUNGE_SYSTEMCTL=str(fake),
                  BOXMUNGE_SYSTEMD_RUN=str(run_dir),
                  BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(tmp_path, "")))
    return result, conf_dir / "50-boxmunge-size.conf", log


def test_journald_caps_are_written_once_and_restart_journald_only_on_change(tmp_path) -> None:
    result, dropin, log = _journald(tmp_path)
    assert result.returncode == 0, result.stderr
    text = dropin.read_text()
    assert "SystemMaxUse=64M\n" in text and "RuntimeMaxUse=32M\n" in text
    assert "MaxFileSec" not in text and "MaxRetentionSec" not in text   # the retention drop-in's
    assert log.read_text() == "restart systemd-journald\n"
    again = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(dropin.parent),
                 BOXMUNGE_JOURNALD_CONF=str(tmp_path / "journald.conf"),
                 BOXMUNGE_SYSTEMCTL=str(tmp_path / "systemctl"),
                 BOXMUNGE_SYSTEMD_RUN=str(tmp_path / "run"),
                 BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(tmp_path, "")))
    assert "already in place" in again.stdout and log.read_text().count("restart") == 1


def test_an_operators_own_journald_caps_are_left_alone(tmp_path) -> None:
    for kwargs in ({"main": "[Journal]\nSystemMaxUse=1G\n"}, {"10-mine.conf": "[Journal]\nRuntimeMaxUse=8M\n"}):
        sub = tmp_path / str(len(kwargs["main"] if "main" in kwargs else "x"))
        sub.mkdir()
        result, dropin, log = _journald(sub, **kwargs)
        assert "left as they are" in result.stdout
        assert not dropin.exists() and not log.exists()


def test_install_applies_journald_caps_on_every_install_and_upgrade() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/journald-caps.sh"' in INSTALL


def _aide(tmp_path, unit_exists: bool) -> tuple[subprocess.CompletedProcess, Path, Path]:
    fake, log = tmp_path / "systemctl", tmp_path / "calls"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {log}\n[ "$1" = cat ] && exit {0 if unit_exists else 1}\nexit 0\n')
    fake.chmod(0o755)
    dropin_dir = tmp_path / "dailyaidecheck.service.d"
    result = _run("aide-priority.sh", BOXMUNGE_SYSTEMCTL=str(fake),
                  BOXMUNGE_AIDE_DROPIN_DIR=str(dropin_dir))
    return result, dropin_dir / "boxmunge-priority.conf", log


def test_aide_daily_check_yields_cpu_io_and_memory(tmp_path) -> None:
    result, dropin, log = _aide(tmp_path, True)
    assert result.returncode == 0, result.stderr
    text = dropin.read_text()
    for line in ("Nice=19", "IOSchedulingClass=idle", "CPUWeight=20", "MemoryHigh=300M"):
        assert f"\n{line}\n" in text
    assert "daemon-reload" in log.read_text()


def test_aide_priority_is_skipped_where_the_unit_is_missing(tmp_path) -> None:
    result, dropin, log = _aide(tmp_path, False)
    assert result.returncode == 0 and "not needed" in result.stdout
    assert not dropin.exists() and "daemon-reload" not in log.read_text()


def test_aide_excludes_docker_data_and_install_runs_the_priority_drop_in() -> None:
    aide = (BOOTSTRAP / "aide-dropin.sh").read_text()
    assert "\n!/var/lib/docker\n!/var/lib/containerd\n" in aide
    assert 'bash "${SCRIPT_DIR}/bootstrap/aide-priority.sh"' in INSTALL


def _trim(tmp_path, enabled, packages=(), acquis="", remove_rc=0, version="1.7.4", list_out=None, remove_script=""):
    """Run crowdsec-trim.sh against a fake cscli, dpkg-query and systemctl."""
    import json
    log = tmp_path / "calls"
    cscli = tmp_path / "cscli"
    # Real cscli items carry their dependencies: Caddy's entry names base-http-scenarios and http-cve.
    deps = {"crowdsecurity/caddy": ["crowdsecurity/base-http-scenarios", "crowdsecurity/http-cve"]}
    listing = list_out or json.dumps({"collections": [
        {"name": n, "status": "enabled", "version": "0.1", "collections": deps.get(n, [])} for n in enabled]})
    ver = f'[ "$1" = version ] && echo "version: v{version}-debian-pragmatic" && exit 0\n' if version else ""
    cscli.write_text(f'#!/bin/sh\necho "cscli $@" >> {log}\n{ver}'
                     f'[ "$2" = list ] && {{ [ -f {tmp_path}/state ] && cat {tmp_path}/state || echo \'{listing}\'; exit 0; }}\n'
                     f'[ "$2" = remove ] && {{ {remove_script or ":"}; }}\nexit {remove_rc}\n')
    dpkg = tmp_path / "dpkg-query"
    dpkg.write_text('#!/bin/sh\ncase " ' + " ".join(packages) + ' " in *" $3 "*) printf "install ok installed";; '
                    '*) exit 1;; esac\n')
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f'#!/bin/sh\necho "systemctl $@" >> {log}\n')
    acquis_file, acquis_dir = tmp_path / "acquis.yaml", tmp_path / "acquis.d"
    acquis_file.write_text(acquis)
    acquis_dir.mkdir(exist_ok=True)
    # boxmunge's interpreter: -I would drop PYTHONPATH, so the stand-in drops the flag and runs from src.
    python = tmp_path / "python"
    python.write_text(f'#!/bin/sh\nshift\nPYTHONPATH={REPO / "src"} exec {sys.executable} "$@"\n')
    for f in (cscli, dpkg, systemctl, python):
        f.chmod(0o755)
    result = _run("crowdsec-trim.sh", BOXMUNGE_PYTHON=str(python), BOXMUNGE_CSCLI=str(cscli), BOXMUNGE_SYSTEMCTL=str(systemctl),
                  BOXMUNGE_DPKG_QUERY=str(dpkg), BOXMUNGE_ACQUIS_FILE=str(acquis_file),
                  BOXMUNGE_ACQUIS_DIR=str(acquis_dir))
    return result, (log.read_text() if log.exists() else "")


CADDY_SET = ["crowdsecurity/linux", "crowdsecurity/sshd", "crowdsecurity/caddy",
             "crowdsecurity/base-http-scenarios", "crowdsecurity/http-cve"]


def test_unused_web_server_rules_go_and_caddys_shared_ones_stay(tmp_path) -> None:
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/apache2", "crowdsecurity/nginx"])
    assert result.returncode == 0, result.stderr
    assert "removed CrowdSec's nginx rules: nginx is not installed" in result.stdout
    removes = [line for line in calls.splitlines() if line.startswith("cscli collections remove")]
    assert removes == ["cscli collections remove --force crowdsecurity/apache2",
                       "cscli collections remove --force crowdsecurity/nginx"]    # nothing else named
    assert "base-http-scenarios" not in "".join(removes) and "http-cve" not in "".join(removes)
    assert calls.splitlines()[-1] == "systemctl reload crowdsec"


def test_an_installed_server_or_an_existing_log_keeps_its_rules(tmp_path) -> None:
    (tmp_path / "apache2").mkdir()
    (tmp_path / "apache2" / "access.log").write_text("x")
    result, calls = _trim(tmp_path, ["crowdsecurity/caddy", "crowdsecurity/apache2", "crowdsecurity/nginx"],
                          packages=["nginx"], acquis=f"filenames:\n  - {tmp_path}/apache2/*.log\n")
    assert "kept nginx rules: nginx is installed" in result.stdout
    assert "kept apache2 rules" in result.stdout and "which exists" in result.stdout
    assert "remove" not in calls and "reload" not in calls


def test_debians_stock_acquisition_naming_absent_logs_does_not_keep_the_rules(tmp_path) -> None:
    stock = ("filenames:\n  - /nonexistent-bm/nginx/*.log\n  - /nonexistent-bm/apache2/*.log\nlabels:\n  type: x\n")
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/apache2", "crowdsecurity/nginx"], acquis=stock)
    assert "removed CrowdSec's apache2 rules" in result.stdout and "removed CrowdSec's nginx rules" in result.stdout


# Debian's stock /etc/crowdsec/acquis.yaml is the one CrowdSec ships in config/acquis.yaml
# (https://github.com/crowdsecurity/crowdsec/blob/v1.6.0/config/acquis.yaml, unchanged since v1.4.6).
DEBIAN_STOCK_ACQUIS = """filenames:
  - /var/log/nginx/*.log
  - ./tests/nginx/nginx.log
#this is not a syslog log, indicate which kind of logs it is
labels:
  type: nginx
---
filenames:
 - /var/log/auth.log
 - /var/log/syslog
labels:
  type: syslog
---
filename: /var/log/apache2/*.log
labels:
  type: apache2
"""


def _stock(tmp_path) -> str:
    """The stock text with /var/log/ moved under tmp_path, so the host's own logs
    (CI runners have nginx logs) cannot decide the test."""
    return DEBIAN_STOCK_ACQUIS.replace("/var/log/", f"{tmp_path}/varlog/")


def test_debians_real_stock_acquis_yaml_lets_both_collections_go(tmp_path) -> None:
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/apache2", "crowdsecurity/nginx"],
                          acquis=_stock(tmp_path))
    assert "removed CrowdSec's apache2 rules" in result.stdout and "removed CrowdSec's nginx rules" in result.stdout


def test_an_existing_log_in_stock_acquis_keeps_that_server_only(tmp_path) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "a.log").write_text("x")
    stock = _stock(tmp_path).replace(f"{tmp_path}/varlog/apache2/*.log", f"{tmp_path}/logs/*.log")
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/apache2", "crowdsecurity/nginx"], acquis=stock)
    assert "kept apache2 rules" in result.stdout and "removed CrowdSec's nginx rules" in result.stdout


def test_unparseable_acquisition_yaml_keeps_the_rules_and_says_so(tmp_path) -> None:
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/nginx"], acquis="filenames: [unclosed\n")
    assert "kept nginx rules" in result.stdout and "could not be parsed" in result.stdout and "remove" not in calls


def test_removing_a_shared_item_is_caught_even_though_caddys_entry_names_it(tmp_path) -> None:
    """After removal the shared items are checked by item name, not by text in the listing."""
    import json
    state = tmp_path / "state"
    caddy = {"name": "crowdsecurity/caddy", "status": "enabled", "collections": ["crowdsecurity/base-http-scenarios"]}
    names = ["crowdsecurity/nginx", "crowdsecurity/base-http-scenarios", "crowdsecurity/http-cve"]
    before = json.dumps({"collections": [caddy] + [{"name": n, "status": "enabled"} for n in names]})
    after = json.dumps({"collections": [caddy, {"name": "crowdsecurity/http-cve", "status": "enabled"}]})
    # cscli lists `before` until the first remove, `after` once removed (base-http-scenarios gone too).
    result, calls = _trim(tmp_path, [], list_out=before, remove_script=f"echo '{after}' > {state}")
    assert result.returncode == 1 and "also removed crowdsecurity/base-http-scenarios" in result.stderr


def test_a_non_file_source_labelled_for_the_server_is_in_use(tmp_path) -> None:
    result, calls = _trim(tmp_path, CADDY_SET + ["crowdsecurity/nginx"],
                          acquis="source: docker\ncontainer_name:\n  - nginx\nlabels:\n  type: nginx\n")
    assert "kept nginx rules" in result.stdout and "docker source labelled nginx" in result.stdout and "remove" not in calls


def test_an_old_or_unreadable_cscli_skips_removal_and_says_why(tmp_path) -> None:
    for version in ("1.6.4", None):
        sub = tmp_path / str(version)
        sub.mkdir()
        result, calls = _trim(sub, CADDY_SET + ["crowdsecurity/apache2"], version=version)
        assert result.returncode == 0 and "skipped removing apache2 rules" in result.stdout
        assert "remove" not in calls and "reload" not in calls


def test_a_hub_failure_is_one_plain_sentence_not_a_traceback(tmp_path) -> None:
    result, calls = _trim(tmp_path, [], list_out="Error: could not fetch hub index")
    assert result.returncode == 1
    assert "Traceback" not in result.stderr + result.stdout and "JSONDecodeError" not in result.stderr
    assert "did not return a collection list" in result.stderr


def test_nothing_enabled_means_no_removal_and_no_reload(tmp_path) -> None:
    result, calls = _trim(tmp_path, CADDY_SET)
    assert result.returncode == 0 and "remove" not in calls and "reload" not in calls


def test_a_refusal_by_cscli_is_logged_and_left_with_no_reload(tmp_path) -> None:
    result, calls = _trim(tmp_path, ["crowdsecurity/caddy", "crowdsecurity/nginx"], remove_rc=1)
    assert result.returncode == 0 and "cscli would not remove crowdsecurity/nginx (see above)" in result.stdout
    assert "reload" not in calls


def test_install_runs_the_crowdsec_trim() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/crowdsec-trim.sh"' in INSTALL


def test_nothing_is_removed_until_caddys_collection_is_enabled(tmp_path) -> None:
    result, calls = _trim(tmp_path, ["crowdsecurity/linux", "crowdsecurity/apache2", "crowdsecurity/nginx"])
    assert result.returncode == 0
    assert "kept: Caddy's CrowdSec rules are not installed yet; will retry next upgrade" in result.stdout
    assert "remove" not in calls and "reload" not in calls


def _caps_gate(tmp_path, gate_output: str, gate_rc: int = 0):
    gate = tmp_path / "gate"
    gate.write_text(f"#!/bin/sh\n[ -n '{gate_output}' ] && echo '{gate_output}'\nexit {gate_rc}\n")
    gate.chmod(0o755)
    return gate


def test_journald_caps_wait_for_max_age_or_an_open_hold(tmp_path) -> None:
    for why in ("logging.max_age is set in boxmunge.yml", "a preservation hold is open (h1)"):
        sub = tmp_path / why[:8].strip()
        sub.mkdir()
        conf_dir = sub / "d"
        conf_dir.mkdir()
        result = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(conf_dir),
                      BOXMUNGE_JOURNALD_CONF=str(sub / "j.conf"),
                      BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(sub, why)))
        assert result.returncode == 0 and f"size caps not applied: {why}" in result.stdout
        assert not list(conf_dir.iterdir())


def test_an_unreadable_gate_fails_the_caps_noisily(tmp_path) -> None:
    conf_dir = tmp_path / "d"
    conf_dir.mkdir()
    result = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(conf_dir),
                  BOXMUNGE_JOURNALD_CONF=str(tmp_path / "j.conf"),
                  BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(tmp_path, "", 1)))
    assert result.returncode != 0 and not list(conf_dir.iterdir())


def test_a_cap_we_made_goes_when_max_age_or_a_hold_now_blocks_it(tmp_path) -> None:
    result, dropin, log = _journald(tmp_path)
    assert dropin.exists()
    why = "logging.max_age is set in boxmunge.yml"
    again = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(dropin.parent),
                 BOXMUNGE_JOURNALD_CONF=str(tmp_path / "journald.conf"),
                 BOXMUNGE_SYSTEMCTL=str(tmp_path / "systemctl"),
                 BOXMUNGE_SYSTEMD_RUN=str(tmp_path / "run"),
                 BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(tmp_path, why)))
    assert f"removed the journal size cap: {why}" in again.stdout
    assert not dropin.exists() and log.read_text().count("restart") == 2


def test_a_file_without_our_header_is_never_removed_when_blocked(tmp_path) -> None:
    conf_dir = tmp_path / "d"
    conf_dir.mkdir()
    theirs = conf_dir / "50-boxmunge-size.conf"
    theirs.write_text("[Journal]\nSystemMaxUse=1G\n")
    result = _run("journald-caps.sh", BOXMUNGE_JOURNALD_CONF_DIR=str(conf_dir),
                  BOXMUNGE_JOURNALD_CONF=str(tmp_path / "j.conf"),
                  BOXMUNGE_JOURNAL_CAP_GATE=str(_caps_gate(tmp_path, "a preservation hold is open (h1)")))
    assert result.returncode == 0 and "size caps not applied" in result.stdout
    assert theirs.read_text() == "[Journal]\nSystemMaxUse=1G\n"


def _dropin(tmp_path, **env):
    conf = tmp_path / "conf.d"
    conf.mkdir(exist_ok=True)
    run = tmp_path / "systemd-run"
    run.write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/runs\n')
    run.chmod(0o755)
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/systemctl-calls\n'
                         f'cat {tmp_path}/load-state 2>/dev/null || echo not-found\n')
    systemctl.chmod(0o755)
    env.setdefault("BOXMUNGE_SERVER", "/opt/bm/env-b/bin/boxmunge-server")
    env.setdefault("BOXMUNGE_ROOT", "/opt/bm")
    result = _run("aide-dropin.sh", BOXMUNGE_AIDE_CONF_DIR=str(conf), BOXMUNGE_SYSTEMCTL=str(systemctl),
                  BOXMUNGE_AIDE_MARKER=str(tmp_path / "up" / "marker"), BOXMUNGE_SYSTEMD_RUN=str(run), **env)
    runs = (tmp_path / "runs").read_text() if (tmp_path / "runs").exists() else ""
    return result, conf, runs


def test_aide_rules_file_name_has_no_dot_and_the_old_one_is_removed(tmp_path) -> None:
    """Debian's aide.conf includes only ^[a-zA-Z0-9_-]+$ names from aide.conf.d."""
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "90_boxmunge.conf").write_text("stale")
    result, conf, _ = _dropin(tmp_path)
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in conf.iterdir()) == ["90_boxmunge"]
    assert "/opt/bm/config Full" in (conf / "90_boxmunge").read_text()


def test_the_first_time_the_rules_take_effect_a_background_rebaseline_starts_once(tmp_path) -> None:
    from boxmunge.aide_rebaseline import GENERATION
    result, conf, runs = _dropin(tmp_path)
    assert result.returncode == 0, result.stderr
    assert runs.strip() == ("--unit=boxmunge-aide-rebaseline --collect --property=Nice=19 --property=IOSchedulingClass=idle "
                            "--property=After=dailyaidecheck.service --no-block /opt/bm/env-b/bin/boxmunge-server _aide-rebaseline")
    assert not (tmp_path / "up" / "marker").exists(), "the rebuild writes the marker when it has a verdict"
    (tmp_path / "runs").unlink()
    result, conf, runs = _dropin(tmp_path)
    assert result.returncode == 0 and "_aide-rebaseline" in runs, "a job that never finished runs again"
    (tmp_path / "up").mkdir()
    (tmp_path / "up" / "marker").write_text(f"{GENERATION}\n")
    (tmp_path / "runs").unlink()
    result, conf, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "", "a later upgrade does not start it once it has finished"


def test_a_rebuild_running_or_waiting_for_the_daily_check_is_not_started_twice(tmp_path) -> None:
    (tmp_path / "load-state").write_text("loaded\n")
    result, _, runs = _dropin(tmp_path)
    assert result.returncode == 0 and runs == "" and "already running or waiting" in result.stdout
    assert "show --property=LoadState --value boxmunge-aide-rebaseline.service" in (tmp_path / "systemctl-calls").read_text()
    assert not (tmp_path / "up" / "marker").exists()


def test_a_fresh_bootstrap_builds_its_database_under_the_rules_and_starts_no_rebaseline(tmp_path) -> None:
    result, conf, runs = _dropin(tmp_path, BOXMUNGE_AIDE_FRESH="1")
    assert result.returncode == 0 and runs == "" and (tmp_path / "up" / "marker").exists()


def test_aide_rules_are_skipped_where_aide_is_absent(tmp_path) -> None:
    result = _run("aide-dropin.sh", BOXMUNGE_AIDE_CONF_DIR=str(tmp_path / "none"), BOXMUNGE_SERVER="/x")
    assert result.returncode == 0 and "not needed" in result.stdout


def test_install_writes_the_aide_rules_on_upgrade_and_hands_over_the_new_releases_binary() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/aide-dropin.sh"' in INSTALL
    assert 'BOXMUNGE_SERVER="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")/bin/boxmunge-server"' in INSTALL
