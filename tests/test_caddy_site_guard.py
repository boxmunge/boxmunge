# SPDX-License-Identifier: Apache-2.0
"""No file in deploy's caddy/sites may serve a reserved host: Caddy itself
reads the files (`caddy adapt`, faked here; tests/integration runs the real
one), every host matcher it produces is checked, and every Caddy reload
refuses before Caddy validates anything, and again after it reloads."""
import os
import subprocess
from types import SimpleNamespace

import pytest

from boxmunge import caddy_site_guard as guard, docker
from boxmunge.caddy_journal import write_site
from boxmunge.reserved_hosts import Holder, ReservedHostsUnreadable
from tests.test_ui_enable import box  # noqa: F401 (pytest fixture, requested by name)

AUTH = Holder("this box's passkey sign-in host (auth_host in ui.json)", "passkey sign-in", "-")
REAL_ADAPT = guard.adapt
DASH = Holder("plugin dashboard's UI host (plugins.yml)", "the dashboard plugin's UI", "-")


def _route(host, *, path=None, nested=None):
    match = {"host": [host]} | ({"path": [path]} if path else {})
    route = {"match": [match], "terminal": True}
    if nested:
        route["handle"] = [{"handler": "subroute", "routes": nested}]
    return route


def _doc(*routes):
    return {"apps": {"http": {"servers": {"srv0": {"listen": [":443"], "routes": list(routes)}}}}}


class FakeCaddy:
    """`adapt`: each file's routes are what its first line names as hosts."""

    def __init__(self, paths):
        self.paths, self.calls, self.fail = paths, [], set()

    def __call__(self, paths, names):
        self.calls.append(list(names))
        if self.fail & set(names):
            raise guard.Unchecked("Caddy could not read the site files: syntax error")
        routes = []
        for name in names:
            first = (paths.caddy_sites / name).read_text().split("\n")[0]
            routes += [_route(host) for host in first.split()]
        return _doc(*routes)


@pytest.fixture
def sites(paths, monkeypatch):
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.caddy_ui_sites.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(guard, "held", lambda p: {"auth.example.com": AUTH, "dash.example.com": DASH})
    caddy = FakeCaddy(paths)
    monkeypatch.setattr(guard, "adapt", caddy)
    (paths.caddy_sites / "shop.conf").write_text("shop.example.com\n")
    return caddy


def test_matched_hosts_reads_every_host_matcher_at_any_depth_and_nothing_else():
    doc = _doc(_route("a.example.com", path="/x*", nested=[
        {"match": [{"host": ["Auth.Example.com."]}, {"not": [{"host": ["n.example.com"]}]}]}]))
    doc["apps"]["http"]["servers"]["srv0"]["routes"][0]["handle"].append(
        {"handler": "reverse_proxy", "headers": {"request": {"set": {"Host": ["{http.request.host}"]}}}})
    doc["apps"]["http"]["servers"]["srv0"]["logs"] = {"skip_hosts": ["auth.example.com"]}
    assert guard.matched_hosts(doc) == ["a.example.com", "Auth.Example.com."]


@pytest.mark.parametrize("host", ["auth.example.com", "AUTH.example.com", "auth.example.com.",
                                  "dash.example.com"])
def test_a_reserved_host_matcher_in_any_form_is_named_with_its_file(paths, sites, host):
    (paths.caddy_sites / "zz.conf").write_text(f"{host}\n")
    found = guard.problems(paths)
    assert [name for name, _ in found] == ["zz.conf"]
    assert f"/etc/caddy/sites/zz.conf serves {host}" in found[0][1]


def test_a_nested_or_path_restricted_matcher_counts(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", lambda p, names: _doc(
        _route("*.example.com", nested=[_route("auth.example.com", path="/login*")])))
    assert guard.problems(paths)


def test_a_placeholder_in_a_host_matcher_is_refused(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", lambda p, names: _doc(_route("{http.request.host}")))
    assert "placeholder" in guard.problems(paths)[0][1]


def test_wildcards_and_other_hosts_pass_with_one_adapt(paths, sites):
    (paths.caddy_sites / "w.conf").write_text("*.example.com other.example.com\n")
    assert guard.problems(paths) == [] and sites.calls == [["shop.conf", "w.conf"]]


def test_a_claim_spanning_files_is_refused_without_a_name(paths, sites, monkeypatch):
    def adapt(p, names):
        if len(names) == 1:
            raise guard.Unchecked("needs a snippet from another file")
        return _doc(_route("auth.example.com"))
    monkeypatch.setattr(guard, "adapt", adapt)
    (paths.caddy_sites / "uses.conf").write_text("x\n")
    assert guard.problems(paths) == [(None, guard.problems(paths)[0][1])]
    assert "no one of them does alone" in guard.problems(paths)[0][1]


def test_a_file_caddy_cannot_read_refuses(paths, sites):
    (paths.caddy_sites / "bad.conf").write_text("x\n")
    sites.fail.add("bad.conf")
    assert guard.problems(paths) == [(None, "Caddy could not read the site files: syntax error")]


def test_unreadable_reserved_records_refuse(paths, sites, monkeypatch):
    def unreadable(p):
        raise ReservedHostsUnreadable("plugins.yml cannot be read.")
    monkeypatch.setattr(guard, "held", unreadable)
    assert "plugins.yml cannot be read, so the site files cannot be checked" in guard.problems(paths)[0][1]


def test_nothing_reserved_runs_no_caddy(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "held", lambda p: {})
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    assert guard.problems(paths) == [] and sites.calls == []


@pytest.mark.parametrize("name", ["a b.conf", "-x.conf", "a\"b.conf"])
def test_a_name_an_import_line_could_not_carry_is_refused(paths, sites, name):
    (paths.caddy_sites / name).write_text("x\n")
    assert "a site file name boxmunge does not write" in guard.problems(paths)[0][1]


def test_a_link_is_refused(paths, sites, tmp_path):
    (tmp_path / "t").write_text("x\n")
    (paths.caddy_sites / "l.conf").symlink_to(tmp_path / "t")
    assert "is not a regular file" in guard.problems(paths)[0][1]


def test_the_caddyfile_imports_only_the_named_project_files_in_order():
    assert guard.caddyfile_for(["a.conf", "b-staging.conf"]) == (
        "import /etc/caddy/sites/a.conf\nimport /etc/caddy/sites/b-staging.conf\n")


def test_the_ui_file_root_still_has_in_caddy_sites_is_not_imported(paths, sites, monkeypatch):
    (paths.caddy_sites / "boxmunge-ui.conf").write_text("auth.example.com\n")
    monkeypatch.setattr(guard, "ROOT_UID", os.getuid())      # the test's file is "root's"
    assert guard.problems(paths) == [] and "boxmunge-ui.conf" not in sites.calls[0]
    monkeypatch.setattr(guard, "ROOT_UID", 0)                # deploy's: imported, a claim
    assert guard.problems(paths)[0][0] == "boxmunge-ui.conf"


def test_a_copy_planted_once_the_ui_sites_moved_is_dropped(paths, sites, capsys):
    (paths.caddy_ui_sites / "boxmunge-ui.conf").write_text("auth.example.com {\n}\n")
    (paths.caddy_sites / "boxmunge-ui.conf").write_text("auth.example.com\n")
    guard.drop_planted_ui_copy(paths)
    assert not (paths.caddy_sites / "boxmunge-ui.conf").exists() and guard.problems(paths) == []
    assert "WARNING: removed" in capsys.readouterr().err


def test_set_aside_renames_named_files_out_of_the_import(paths, sites):
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    assert guard.set_aside(paths, guard.problems(paths)) == (["zz.conf"], {})
    assert list(paths.caddy_sites.glob("zz.conf.refused-*")) and guard.problems(paths) == []


# --- how Caddy is run ----------------------------------------------------------

def _runs(monkeypatch, running, image="sha256:" + "a" * 64):
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        if argv[:2] == ["docker", "inspect"]:
            out = "true" if "State.Running" in argv[3] else image
            return SimpleNamespace(returncode=0 if (running or "Image" in argv[3]) else 1, stdout=out)
        return SimpleNamespace(returncode=0, stdout='{"apps": {}}', stderr="")
    monkeypatch.setattr(guard.subprocess, "run", run)
    return calls


def test_the_running_caddy_reads_the_files_itself(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", REAL_ADAPT)
    calls = _runs(monkeypatch, running=True)
    assert guard.adapt(paths, ["shop.conf"]) == {"apps": {}}
    assert calls[-1] == ["docker", "exec", "-i", "boxmunge-caddy", "caddy", "adapt",
                         "--config", "/dev/stdin", "--adapter", "caddyfile"]


def test_a_stopped_caddy_s_image_reads_them_bounded_and_offline(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", REAL_ADAPT)
    calls = _runs(monkeypatch, running=False)
    guard.adapt(paths, ["shop.conf"])
    argv = calls[-1]
    for flag in (["--network", "none"], ["--pull", "never"], ["--memory", "256m"],
                 ["--pids-limit", "64"], ["--read-only"], ["--cap-drop", "ALL"],
                 ["--label", "boxmunge.check=caddy-sites"],
                 ["-v", f"{paths.caddy_sites}:/etc/caddy/sites:ro"]):
        assert any(argv[i:i + len(flag)] == flag for i in range(len(argv))), flag
    assert "sha256:" + "a" * 64 in argv


def test_no_caddy_container_at_all_refuses(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", REAL_ADAPT)
    _runs(monkeypatch, running=False, image="")
    with pytest.raises(guard.Unchecked, match="no Caddy container"):
        guard.adapt(paths, ["shop.conf"])


def test_a_timeout_refuses_and_removes_the_throwaway_container(paths, sites, monkeypatch):
    monkeypatch.setattr(guard, "adapt", REAL_ADAPT)
    calls = _runs(monkeypatch, running=False)
    inner = guard.subprocess.run

    def run(argv, **kw):
        if argv[:2] == ["docker", "run"]:
            calls.append(argv)
            raise subprocess.TimeoutExpired(argv, kw["timeout"])
        return inner(argv, **kw)
    monkeypatch.setattr(guard.subprocess, "run", run)
    with pytest.raises(guard.Unchecked, match="within 30s"):
        guard.adapt(paths, ["shop.conf"])
    name = calls[-2][calls[-2].index("--name") + 1]
    assert calls[-1] == ["docker", "rm", "-f", name]


# --- the reload ---------------------------------------------------------------

def test_the_reload_refuses_before_validating_and_puts_journaled_sites_back(paths, sites, monkeypatch):
    calls = []
    monkeypatch.setattr(docker, "caddy_validate", lambda d: calls.append("validate") or True)
    monkeypatch.setattr(docker, "_run", lambda *a, **kw: calls.append("reload"))
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    write_site(paths.caddy, paths.caddy_sites / "shop.conf", "shop.example.com new\n")
    with pytest.raises(docker.ReservedHostSites, match="zz.conf serves auth.example.com") as e:
        docker.caddy_reload_locked(paths.caddy)
    assert calls == [] and e.value.restored == ["shop.conf"]
    assert (paths.caddy_sites / "shop.conf").read_text() == "shop.example.com\n"
    (paths.caddy_sites / "zz.conf").unlink()
    docker.caddy_reload_locked(paths.caddy)
    assert calls == ["validate", "reload"]


@pytest.fixture
def reports(monkeypatch):
    found = []
    monkeypatch.setattr(guard, "report", lambda p, level, text: found.append((level, text)))
    return found


def test_a_file_changed_while_caddy_reloads_is_set_aside_and_the_load_stands(paths, sites, monkeypatch,
                                                                              reports):
    calls = []

    def reload(*a, **kw):
        calls.append("reload")
        if calls.count("reload") == 1:   # written in the window between the check and the reload
            (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    monkeypatch.setattr(docker, "caddy_validate", lambda d: True)
    monkeypatch.setattr(docker, "_run", reload)
    write_site(paths.caddy, paths.caddy_sites / "shop.conf", "shop.example.com new\n")
    docker.caddy_reload_locked(paths.caddy)          # no CaddyConfigRejected: Caddy runs the files
    assert calls == ["reload", "reload"]
    assert (paths.caddy_sites / "shop.conf").read_text() == "shop.example.com new\n"
    assert not (paths.caddy_sites / "zz.conf").exists() and list(paths.caddy_sites.glob("zz.conf.refused-*"))
    assert reports == [("error", reports[0][1])] and reports[0][1].startswith("After Caddy reloaded")
    assert "Set aside, so Caddy no longer loads them" in reports[0][1] and "zz.conf serves" in reports[0][1]


def test_an_unnamed_finding_after_the_load_is_a_warning_and_nothing_moves(paths, sites, monkeypatch, reports):
    reloads = []
    found = iter([[], [(None, "Caddy did not read the site files within 30s")]])
    monkeypatch.setattr(guard, "problems", lambda p: next(found))
    monkeypatch.setattr(docker, "caddy_validate", lambda d: True)
    monkeypatch.setattr(docker, "_run", lambda *a, **kw: reloads.append(1))
    docker.caddy_reload_locked(paths.caddy)
    assert reloads == [1] and reports[0][0] == "warning"
    assert "could not be checked: Caddy did not read the site files" in reports[0][1]


def test_a_check_that_raises_after_the_load_is_a_warning(paths, sites, monkeypatch, reports):
    def boom(p):
        raise RuntimeError("synthetic")
    guard.after_reload(paths, lambda: pytest.fail("reloaded"))   # nothing found: nothing reported
    assert reports == []
    monkeypatch.setattr(guard, "problems", boom)
    guard.after_reload(paths, lambda: pytest.fail("reloaded"))
    assert reports[0][0] == "warning" and "could not run (RuntimeError: synthetic)" in reports[0][1]


def test_a_failed_second_reload_is_reported_with_its_context(paths, sites, reports):
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")

    def fails():
        raise docker.DockerError("exec failed")
    guard.after_reload(paths, fails)
    assert reports[0][0] == "error"
    assert reports[0][0] == "error" and "Set aside" in reports[0][1]
    assert "reloading Caddy without them failed (exec failed), so Caddy may still serve them" in reports[1][1]


def test_the_report_logs_and_alerts_an_error_and_never_raises(paths, monkeypatch, capsys):
    sent, logged = [], []
    monkeypatch.setattr("boxmunge.log.log_error", lambda c, t, p: logged.append(("error", c)))
    monkeypatch.setattr("boxmunge.log.log_warning", lambda c, t, p: logged.append(("warning", c)))
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **kw: sent.append(kw["component"]))
    guard.report(paths, "error", "x")
    guard.report(paths, "warning", "y")
    assert logged == [("error", "caddy-sites"), ("warning", "caddy-sites")] and sent == ["caddy-sites"]
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **kw: 1 / 0)
    guard.report(paths, "error", "z")
    assert "could not be logged or sent" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["аuth.example.com", "dash.exämple.com"])
def test_a_non_ascii_host_matcher_is_refused(paths, sites, monkeypatch, host):
    monkeypatch.setattr(guard, "adapt", lambda p, names: _doc(_route(host)))
    assert "is not ASCII" in guard.problems(paths)[0][1]


def test_a_real_auth_host_is_reserved_for_the_check(box, monkeypatch):  # noqa: F811
    from boxmunge import ui_config
    ui_config.setup(box, "auth.example.com")
    box.caddy_sites.mkdir(parents=True, exist_ok=True)
    (box.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    monkeypatch.setattr(guard, "adapt", FakeCaddy(box))
    assert "sign-in host" in guard.problems(box)[0][1]
    (box.config / "ui.json").write_text("{not json")
    assert "cannot be checked" in guard.problems(box)[0][1]


def test_the_install_check_command_exits_1_naming_the_file(paths, sites, monkeypatch, capsys):
    from boxmunge.commands import caddy_sites_check_cmd as cmd
    monkeypatch.setattr(cmd, "BoxPaths", lambda: paths)
    cmd.cmd_caddy_sites_check([])                       # nothing to refuse
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    with pytest.raises(SystemExit) as e:
        cmd.cmd_caddy_sites_check([])
    assert e.value.code == 1 and "zz.conf serves auth.example.com" in capsys.readouterr().err


def test_set_aside_never_raises_and_names_what_it_could_not_move(paths, sites, monkeypatch):
    found = [("zz.conf", "/etc/caddy/sites/zz.conf serves auth.example.com")]
    moved, failed = guard.set_aside(paths, found)         # no such file: not moved, no raise
    assert moved == [] and "No such file" in failed["zz.conf"]
    monkeypatch.setattr(guard, "open_dir_path", lambda p: (_ for _ in ()).throw(PermissionError("denied")))
    assert guard.set_aside(paths, found) == ([], {"zz.conf": f"{paths.caddy_sites} cannot be opened: denied"})


def test_settle_reports_what_moved_and_what_did_not_in_one_alert(paths, sites, reports):
    (paths.caddy_sites / "a.conf").write_text("auth.example.com\n")
    found = [("a.conf", "/etc/caddy/sites/a.conf serves auth.example.com"),
             ("gone.conf", "/etc/caddy/sites/gone.conf serves dash.example.com")]
    moved, left = guard.settle(paths, found, "Before Caddy was started or recreated")
    assert moved == ["a.conf"] and left == [found[1]]
    assert [level for level, _ in reports] == ["error"]
    text = reports[0][1]
    assert "Set aside, so Caddy no longer loads them" in text and "a.conf serves" in text
    assert "NOT set aside, so Caddy may still load them" in text and "gone.conf serves" in text


def test_files_together_serving_a_reserved_host_alert_but_a_failed_check_only_warns(paths, sites, reports):
    guard.settle(paths, [(None, guard.SPANNING + ", which no one of them does alone")], "After Caddy reloaded")
    guard.settle(paths, [(None, "Caddy did not read the site files within 30s")], "After Caddy reloaded")
    assert [level for level, _ in reports] == ["error", "warning"]


def test_before_start_names_what_it_moved_before_refusing(paths, sites, monkeypatch, reports):
    (paths.caddy_sites / "zz.conf").write_text("auth.example.com\n")
    monkeypatch.setattr(guard, "problems", lambda p: [
        ("zz.conf", "/etc/caddy/sites/zz.conf serves auth.example.com"),
        (None, guard.SPANNING + ", which no one of them does alone")])
    with pytest.raises(guard.Unchecked, match="Already set aside: zz.conf"):
        guard.before_start(paths, "Caddy was not updated")
    assert reports[0][0] == "error" and "zz.conf serves" in reports[0][1]
