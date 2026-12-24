# SPDX-License-Identifier: Apache-2.0
"""What a project key can start: the command it named, as a list of words.

The words a client types stay arguments of that command. None becomes a program,
a sudo command, or an argument of a root helper that names who is calling.
"""
from __future__ import annotations

import ast
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import boxmunge
from boxmunge import mcp_server, mcp_tools, shell
from boxmunge.access.command_scope import FORMS, OWNER as OWNERS
from boxmunge.access.tool_scope import TOOLS
from boxmunge.commands import release_seam, scoped_views
from boxmunge.mcp_server import call_tool
from boxmunge.mcp_tool_defs import _DEFS_BY_NAME
from tests.access_helpers import open_with_key, put_access

# The owner's key id is no secret: deploy.keys lists it.
WORDS = ("sudo", "boxmunge-access", "/opt/boxmunge/bin/boxmunge-access", "cr_0000000000000001", "; id", "$(id)",
         "`id`", "&&", "|", "-n", "--", "-c", "--upload-pack=id")
SOURCE = Path(boxmunge.__file__).parent
# Each module with a sudo command, and whose it is. A project key's commands reach
# the last four. Three pass a fixed verb and a checked project name; access_client passes a
# fixed verb, the credential of the resolved session, and one JSON object the helper checks.
SUDO = {
    "app_keys_client.py", "ui_enable.py", "upgrade_shim.py", "commands/docker_patch_cmd.py",          # the owner's
    "plugin_heal_check.py", "plugin_registry_update.py", "redeploy_hint.py",                          # text to show
    "signer_client.py", "identity_client.py", "consent_snapshot_client.py", "access_client.py",
}
# Modules that name the root access helper. One that calls it must take the
# credential id from the resolved session, never from an argument; the last tests
# here check that.
ACCESS_HELPER = {
    "access_client.py",                                                       # calls it
    "commands/access_helper_cmd.py", "commands/usage_access.py",              # its own side, and its usage
    "access/render_unit.py",                                                  # another name that begins the same
}


@pytest.fixture
def started(monkeypatch):
    """Every process anything here starts; none runs."""
    calls = []

    def run(argv, **options):
        assert not options.get("shell") and isinstance(argv, list), argv
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def popen(argv, **options):
        run(argv, **options)
        raise FileNotFoundError(argv[0])
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", popen)
    return calls


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    """A box where key 2 may maintain "shop"."""
    monkeypatch.setattr("boxmunge.shell.BoxPaths", lambda: paths)
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: paths)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: paths)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    prepared = SimpleNamespace(refusal=None, env={"BOXMUNGE_TEST_PIN": "abc"})
    monkeypatch.setattr(release_seam, "_prepare", lambda: lambda *_args: prepared)
    paths.audit_log.touch()
    put_access(paths)
    open_with_key(monkeypatch, tmp_path, 2)
    return paths


def lines(form):
    """The form with each word in each place: first, after the project, as an option's value."""
    command, *verb = form.split()
    for word in WORDS:
        yield command, [word, *verb]
        yield command, [*verb, word]
        yield command, [*verb, word, "shop"]
        yield command, [*verb, "shop", word]
        for option in sorted(FORMS[form].options):
            yield command, [*verb, "shop", option, word]
            yield command, [*verb, "shop", f"{option}={word}"]


@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(form for form, scope in FORMS.items() if scope.kind != OWNERS))
def test_a_command_starts_itself_and_nothing_else(form, box, started):
    ran = 0
    for command, args in lines(form):
        shell.run_command(command, args)
        ran += len(started)
        for argv in started:
            if argv[0] == "boxmunge-server":
                assert argv == ["boxmunge-server", command, *args]
            else:       # a view in this process, which reads the box
                assert argv[0] == "docker" and not set(argv) & set(WORDS), argv
        started.clear()
    assert ran or form == "help" or form in scoped_views.VIEWS, "no line got as far as a process"


@pytest.mark.guard
@pytest.mark.parametrize("text", [
    "sudo id", "sudo -n /opt/boxmunge/bin/boxmunge-access approve cr_0000000000000001 {}",
    "boxmunge-access approve cr_0000000000000001 {}", "/opt/boxmunge/bin/boxmunge-access approve cr_0000000000000001",
    "boxmunge-server access approve ar_1", "access approve ar_1", "sh -c id", "/bin/sh", "bash", "python3 -c 1", "env id",
    "exec id", "docker ps", "git clone x", "check shop; sudo id", "$(sudo id)", "`id`", "check $(id)", "X=1 id",
    "scp -t x; id", "/opt/boxmunge/bin/boxmunge-sftp", "upgrade", "docker-patch now", "console",
])
@patch.dict(os.environ)     # the shell marks its process as the deploy shell
def test_a_line_that_is_no_command_of_the_key_starts_nothing(text, box, started, monkeypatch):
    monkeypatch.setattr("sys.argv", ["boxmunge-shell", "-c", text])
    with pytest.raises(SystemExit) as ended:
        shell.main()
    assert ended.value.code != 0
    assert started == []


@pytest.mark.guard
@pytest.mark.parametrize("tool", sorted(_DEFS_BY_NAME))
def test_a_tool_starts_no_program_a_client_names(tool, box, started):
    """With the tool's own handler. Of the arguments that reach a process, only a release's ref is free text."""
    schema = _DEFS_BY_NAME[tool]["inputSchema"]["properties"]
    whole = {name: "shop" if spec.get("format") == "project" else True if spec["type"] == "boolean"
             else 5 if spec["type"] in ("integer", "number") else ["list", "shop"] if spec["type"] == "array" else "x"
             for name, spec in schema.items()}
    command, ran = TOOLS[tool].forms[0].split()[0], 0
    for word in WORDS:
        for name, spec in schema.items():
            given = {"args": ["get", "shop", word]} if spec["type"] == "array" else {**whole, name: word}
            call_tool(tool, given)
            for argv in started:
                assert argv[:2] == ["boxmunge-server", command] or (
                    argv[0] in ("docker", "git") and not set(argv) & set(WORDS)), argv
            ran += len(started)
            started.clear()
    assert ran or tool not in ("stage", "prod_deploy"), "no call got as far as a process"


# --- the source ------------------------------------------------------------------

def _trees():
    for file in sorted(SOURCE.rglob("*.py")):
        yield file.relative_to(SOURCE).as_posix(), ast.parse(file.read_text())


@pytest.mark.guard
def test_the_sudo_commands_are_known():
    """A new one is listed above, once it is clear that no client's word reaches it unchecked."""
    found, access, free = set(), set(), set()
    for name, tree in _trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                    and node.elts[0].value == "sudo":
                found.add(name)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "boxmunge-access" in node.value:
                access.add(name)
            elif isinstance(node, ast.keyword) and node.arg == "shell" \
                    and not (isinstance(node.value, ast.Constant) and node.value.value is False):
                free.add(name)
            elif isinstance(node, ast.Attribute) and node.attr in ("system", "popen", "getoutput") \
                    and isinstance(node.value, ast.Name) and node.value.id in ("os", "subprocess"):
                free.add(name)
    assert found == SUDO
    assert access == ACCESS_HELPER
    assert free == set(), "a command line is a list of words, without a shell"


ASKS = {"request", "issue", "revoke"}      # the functions of access_client that ask root
OPEN = {"caller", "AccessCallError"}       # what else of it another module may use
ACTION = "api/actions/access.py"           # has a lookup of its own, _caller, for the session its context carries


def _dotted(node):
    return ast.unparse(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""


def _assigned(function, name):
    """What each assignment to *name* in the function gives it; None for a loop, a with, an unpacking and so on."""
    plain = {id(node.targets[0]): ast.unparse(node.value) for node in ast.walk(function)
             if isinstance(node, ast.Assign) and len(node.targets) == 1}
    return [plain.get(id(node)) for node in ast.walk(function)
            if isinstance(node, ast.Name) and node.id == name and not isinstance(node.ctx, ast.Load)]


def _functions(tree):
    """Each outermost function, and what is outside them all as one more."""
    inside = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    return [*inside, ast.Module([node for node in tree.body if node not in inside], [])]


def client_calls(tree):
    """(good, bad): the calls of `call` in access_client, by whether they send the actor's own credential."""
    good, bad, known = [], [], set()
    for function in _functions(tree):
        given = {arg.arg for arg in function.args.args} if isinstance(function, ast.FunctionDef) else set()
        own = "actor" in given and not _assigned(function, "actor")
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and _dotted(node.func) == "call":
                known.add(id(node.func))
                fine = own and len(node.args) == 4 and not node.keywords and _dotted(node.args[2]) == "actor.credential"
                (good if fine else bad).append(ast.unparse(node))
        # `call` under another name would not be seen above.
        bad += [f"{function.name if given else 'module'}: call" for node in ast.walk(function)
                if isinstance(node, ast.Name) and node.id == "call" and id(node) not in known]
    return good, bad


def root_calls(tree):
    """(good, bad): the one sudo command of access_client, in `call`, and any other process or sudo command there."""
    ours = {id(node) for function in _functions(tree) if getattr(function, "name", "") == "call"
            for node in ast.walk(function)}
    good, bad, known = [], [], set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _dotted(node.func) == "subprocess.run" and id(node) in ours and node.args \
                and isinstance(node.args[0], ast.List) and ast.unparse(node.args[0]).startswith("['sudo', "):
            good.append(ast.unparse(node))
            known |= {id(node.func), id(node.args[0].elts[0])}
    for node in ast.walk(tree):
        process = (isinstance(node, ast.Attribute) and _dotted(node.value) == "subprocess"
                   and node.attr not in {"DEVNULL", "TimeoutExpired"})
        sudo = isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.split()[:1] == ["sudo"]
        imported = isinstance(node, ast.ImportFrom) and node.module == "subprocess"
        if imported or (process or sudo) and id(node) not in known:
            bad.append(ast.unparse(node))
    return (good, bad) if len(good) == 1 else ([], bad + good)


def actor_uses(tree, name="another.py"):
    """(good, bad): how the module *name* uses access_client, by whether the actor is the resolved session's."""
    good, bad = [], []
    sessions = {"access_client.caller(paths)"} | ({"_caller(ctx)"} if name == ACTION else set())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "boxmunge.access_client":
            bad += [alias.name for alias in node.names if alias.name != "AccessCallError"]
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bad += [f"{alias.name} as {alias.asname}" for alias in node.names
                    if alias.name.endswith("access_client") and alias.asname]
    for function in _functions(tree):
        known = set()
        for node in ast.walk(function):
            if not (isinstance(node, ast.Call) and _dotted(node.func).startswith("access_client.")
                    and node.func.attr in ASKS):
                continue
            known.add(id(node.func))
            actor = ast.unparse(node.args[1]) if len(node.args) > 1 else ""
            sources = _assigned(function, actor) if actor.isidentifier() else [actor]
            fine = bool(sources) and set(sources) <= sessions
            (good if fine else bad).append(ast.unparse(node))
        bad += [ast.unparse(node) for node in ast.walk(function)
                if isinstance(node, ast.Attribute) and _dotted(node.value).endswith("access_client")
                and node.attr not in OPEN and id(node) not in known]
    return good, bad


@pytest.mark.guard
def test_root_is_given_the_credential_of_the_resolved_session():
    used = {}
    for name, tree in _trees():
        good, bad = client_calls(tree) if name == "access_client.py" else actor_uses(tree, name)
        assert bad == [], name
        if good:
            used[name] = len(good)
    assert used == {"access_client.py": 3, ACTION: 1, "commands/access_issue_cmd.py": 2,
                    "commands/access_requests_cmd.py": 1}
    # The action's own lookup, which the check above takes as a session's.
    (lookup,) = [node for node in ast.parse((SOURCE / ACTION).read_text()).body
                 if isinstance(node, ast.FunctionDef) and node.name == "_caller"]
    (found,) = [node for node in ast.walk(lookup) if isinstance(node, ast.Call) and _dotted(node.func) == "by_credential"]
    assert _dotted(found.args[1]) == "who.credential" and _assigned(lookup, "who") == ["ctx.principal"]


@pytest.mark.guard
def test_only_one_function_asks_root():
    good, bad = root_calls(ast.parse((SOURCE / "access_client.py").read_text()))
    assert len(good) == 1 and bad == []


SUDO_CALL = "subprocess.run(['sudo', '-n', 'x'])"


@pytest.mark.guard
@pytest.mark.parametrize("check, source", [
    (client_calls, "def request(paths, actor): call(paths, 'request', 'cr_1', {})"),
    (client_calls, "def request(paths, actor, key): call(paths, 'request', key, {})"),
    (client_calls, "def request(paths, actor, values): call(paths, 'request', values['credential'], {})"),
    (client_calls, "def request(paths, actor, o):\n actor = o\n call(paths, 'request', actor.credential, {})"),
    (client_calls, "def request(paths, o): call(paths, 'request', o.credential, {})"),
    (client_calls, "def request(paths, actor): call(paths, 'request', credential='cr_1', values={})"),
    (client_calls, "def request(paths, actor):\n ask = call\n ask(paths, 'request', 'cr_1', {})"),
    (actor_uses, "def add(args, paths): access_client.issue(paths, args[0], {})"),
    (actor_uses, "def add(args, paths, actor): access_client.issue(paths, actor, {})"),
    (actor_uses, "def add(args, paths):\n actor = access_client.caller(paths)\n actor = args[0]\n"
                 " access_client.issue(paths, actor, {})"),
    (actor_uses, "def add(args, paths):\n for actor in args: access_client.issue(paths, actor, {})"),
    (actor_uses, "def add(args, paths): access_client.issue(paths, actor=args[0], key={})"),
    (actor_uses, "def add(args, paths): access_client.call(paths, 'issue', args[0], {})"),
    (actor_uses, "def add(args, paths):\n ask = access_client.issue\n ask(paths, args[0], {})"),
    (actor_uses, "from boxmunge.access_client import call"),
    (actor_uses, "from boxmunge import access_client as client"),
    (actor_uses, "def approve(args, paths): access_client.approve(paths, args[0], {})"),
    (actor_uses, "from boxmunge.access_client import approve"),
    (actor_uses, "def add(ctx, paths): access_client.issue(paths, _caller(ctx), {})"),
    (root_calls, f"def call(paths):\n {SUDO_CALL}\n {SUDO_CALL}"),
    (root_calls, f"def approve(paths): {SUDO_CALL}"),
    (root_calls, "def approve(argv): subprocess.Popen(argv)"),
    (root_calls, "def approve(run): run(['sudo', '-n', 'x'])"),
    (root_calls, "from subprocess import run"),
])
def test_a_credential_from_elsewhere_is_seen(check, source):
    good, bad = check(ast.parse(source))
    assert good == [] and bad != []
