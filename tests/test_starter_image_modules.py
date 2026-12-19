# SPDX-License-Identifier: Apache-2.0
"""Server imports must survive each plugin image's COPY and context filters."""
import ast
from fnmatch import fnmatchcase
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


def server_modules():
    pending, found = ['plugins.server'], set()
    while pending:
        module = pending.pop()
        path = module.replace('.', '/') + '.py'
        if path in found:
            continue
        found.add(path)
        source = ROOT / path
        if not source.exists():
            # A lazy module may arrive separately; its spelling must already be packaged.
            continue
        for node in ast.walk(ast.parse(source.read_text())):
            names = []
            if isinstance(node, ast.ImportFrom):
                prefix = node.module or ''
                if node.level:
                    prefix = module.rsplit('.', node.level)[0] + '.' + prefix
                if prefix == 'plugins':
                    names = ['plugins.' + alias.name for alias in node.names]
                elif prefix.startswith('plugins.') or prefix == 'gate.wall_paths':
                    names = [prefix]
                elif (ROOT / 'plugins' / (prefix + '.py')).exists():
                    names = ['plugins.' + prefix]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names if alias.name.startswith('plugins.') or alias.name == 'gate.wall_paths']
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id == '_serving_module' and node.args
                  and isinstance(node.args[0], ast.Constant)):
                names = ['plugins.' + node.args[0].value]
            pending.extend(names)
    return found


def in_context(path, rules):
    # Require an explicit inclusion for the file and its parent directories.
    # These manifests start with ** and then admit specific files or globs.
    included = {path: True, **{str(parent): True for parent in Path(path).parents if str(parent) != '.'}}
    for line in rules.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        negate, pattern = line.startswith('!'), line.removeprefix('!').strip('/')
        for candidate in included:
            if fnmatchcase(candidate, pattern):
                included[candidate] = negate
    return all(included.values())


def copied(path, dockerfile):
    for line in dockerfile.splitlines():
        words = shlex.split(line)
        if words and words[0] == 'COPY':
            if any(fnmatchcase(path, pattern) or path.startswith(pattern.rstrip('/') + '/')
                   for pattern in words[1:-1]):
                return True
    return False


@pytest.mark.parametrize('plugin', ['dashboard-starter', 'badge'])
def test_every_server_module_is_copied_from_the_plugin_build_context(plugin):
    folder = ROOT / 'plugins' / plugin
    rules = (folder / 'Dockerfile.dockerignore').read_text()
    dockerfile = (folder / 'Dockerfile').read_text()
    modules = server_modules()
    assert {'plugins/wall_guard.py', 'plugins/wall_assets.py', 'plugins/wall_api.py',
            'plugins/wall_theme.py', 'plugins/layout_store.py', 'gate/wall_paths.py'} <= modules
    assert not [path for path in sorted(modules) if not in_context(path, rules)], 'Server modules excluded from context'
    assert not [path for path in sorted(modules) if not copied(path, dockerfile)], 'Server modules omitted by COPY'


def test_context_check_catches_excluded_helpers_and_copy_omissions():
    assert not in_context('plugins/layout_store.py', '**\n!plugins\n!plugins/server.py\n')
    assert not copied('plugins/layout_store.py', 'COPY plugins/server.py /app/plugins/')
    assert in_context('plugins/wall_api.py', '**\n!plugins\n!plugins/wall_api.py\n')
    assert copied('plugins/wall_api.py', 'COPY plugins/wall_api.py plugins/wall_guard.py /app/plugins/')


def test_packaged_server_modules_import_without_the_boxmunge_package(tmp_path):
    for path in server_modules():
        if not (ROOT / path).exists():
            continue
        destination = tmp_path / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, destination)
    modules = ['plugins.server', 'plugins.wall_assets']
    if (tmp_path / 'plugins/wall_api.py').exists():
        modules.append('plugins.wall_api')
    script = "import sys; sys.path.insert(0, sys.argv[1]); import " + ', '.join(modules)
    result = subprocess.run([sys.executable, '-I', '-c', script, str(tmp_path)],
                            cwd=tmp_path, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
