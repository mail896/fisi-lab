"""Keep the runtime copy list aligned with files needed by the dashboard server."""

import ast
import hashlib
import re
import stat
from pathlib import Path
from types import SimpleNamespace
import unittest

from dashboard import server
from deployment.apps import sync_runtime


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / 'dashboard'


class RuntimeFilesTest(unittest.TestCase):
    def test_imports_and_ansible_references_resolve_inside_runtime_manifest(self):
        copied = set(sync_runtime.FILES)
        required = set()
        for name in copied:
            path = ROOT / name
            if name.endswith('.py') and name.startswith(('dashboard/', 'maintenance/', 'network/')):
                for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
                    modules = ([node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 else
                               [alias.name for alias in node.names] if isinstance(node, ast.Import) else [])
                    for module in filter(None, modules):
                        if module.split('.')[0] not in ('dashboard', 'maintenance', 'network'):
                            continue
                        candidate = ROOT / (module.replace('.', '/') + '.py')
                        if candidate.is_file():
                            required.add(candidate.relative_to(ROOT).as_posix())
            if name.endswith('.yml') and (name in ('fresh-client.yml', 'bootstrap-client.yml',
                    'lab-baseline.yml', 'maintenance-client.yml', 'software-install.yml',
                    'dashboard-pilot.yml') or name.startswith(('roles/', 'tasks/', 'dashboard/'))):
                content = path.read_text(encoding='utf-8')
                for ref in re.findall(r'(?:dashboard|network|roles|tasks|files)/[A-Za-z0-9_./-]+', content):
                    candidate = (ROOT / ref.rstrip('.,')).resolve()
                    if candidate.is_relative_to(ROOT) and candidate.is_file():
                        required.add(candidate.relative_to(ROOT).as_posix())
                for ref in re.findall(r'(?:import_tasks|include_tasks):\s+([A-Za-z0-9_./-]+\.yml)', content):
                    candidate = ((ROOT / ref) if ref.startswith(('tasks/', 'roles/', 'dashboard/')) else (path.parent / ref)).resolve()
                    if candidate.is_relative_to(ROOT) and candidate.is_file():
                        required.add(candidate.relative_to(ROOT).as_posix())
        self.assertFalse(required - copied, sorted(required - copied))
        self.assertIn('dashboard/greeter_refresh.py', required)
        self.assertIn('roles/lab_network/tasks/install.yml', required)

    def test_active_dependency_trees_and_dashboard_jobs_are_complete(self):
        copied = set(sync_runtime.FILES)
        for directory in ('dashboard', 'maintenance', 'network', 'roles', 'tasks', 'files'):
            for path in (ROOT / directory).rglob('*'):
                if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
                    self.assertIn(path.relative_to(ROOT).as_posix(), copied)
        for path in ('dashboard-pilot.yml', 'dashboard/appearance-current.py',
                     'dashboard/appearance-tasks.yml', 'dashboard/greeter_refresh.py',
                     'roles/lab_network/tasks/main.yml', 'roles/lab_serial/files/lab_serial_console.py'):
            self.assertIn(path, copied)

    def test_world_writable_root_runtime_file_is_rejected(self):
        file = SimpleNamespace(lstat=lambda: SimpleNamespace(st_mode=stat.S_IFREG | 0o666,
                                                             st_uid=0, st_gid=0))
        with self.assertRaisesRegex(ValueError, 'nicht rootgeschützt'):
            sync_runtime.regular_root_file(file)

    def test_landing_image_has_content_hash_and_is_in_runtime(self):
        name = 'dashboard/assets/landing-hintergrund.6232469e0f88.webp'
        image = (ROOT / name).read_bytes()
        self.assertLessEqual(len(image), 250_000)
        self.assertEqual(hashlib.sha256(image).hexdigest()[:12], '6232469e0f88')
        self.assertIn(name, sync_runtime.FILES)
        self.assertIn(name.rsplit('/', 1)[-1], (DASHBOARD / 'auth.css').read_text())

    def test_server_assets_and_imports_are_in_runtime_copy_list(self):
        source = ast.parse((DASHBOARD / 'server.py').read_text(encoding='utf-8'))
        required = {'dashboard/server.py'}

        # The server reads these source paths when it builds content-hash URLs.
        for node in ast.walk(source):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value.startswith('dashboard/'):
                    required.add(node.value)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith('dashboard.'):
                    required.add(node.module.replace('.', '/') + '.py')
                elif node.module == 'dashboard':
                    for alias in node.names:
                        candidate = DASHBOARD / (alias.name + '.py')
                        if candidate.is_file():
                            required.add(candidate.relative_to(ROOT).as_posix())
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith('dashboard.'):
                        required.add(alias.name.replace('.', '/') + '.py')

        # These mappings are the files served by the HTTP handler. Their values
        # are resolved after import, so generated asset URLs are covered too.
        for name, mapping in vars(server).items():
            if not (name == 'ASSETS' or name.startswith(('PUBLIC_', 'THEME_'))):
                continue
            if not isinstance(mapping, dict):
                continue
            for route, entry in mapping.items():
                with self.subTest(mapping=name, route=route):
                    self.assertIsInstance(entry, tuple)
                    self.assertIsInstance(entry[0], str)
                    required.add('dashboard/' + entry[0])

        copied = set(sync_runtime.FILES)
        self.assertEqual(len(copied), len(sync_runtime.FILES), 'Duplicate runtime copy entries')
        missing_source = sorted(path for path in required if not (ROOT / path).is_file())
        self.assertEqual(missing_source, [], 'Dashboard source files are missing')
        missing_copy = sorted(required - copied)
        self.assertEqual(missing_copy, [], 'Dashboard files absent from sync_runtime.FILES')


if __name__ == '__main__':
    unittest.main()
