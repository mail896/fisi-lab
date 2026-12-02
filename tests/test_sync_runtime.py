"""Keep the runtime copy list aligned with files needed by the dashboard server."""

import ast
import hashlib
from pathlib import Path
import unittest

from dashboard import server
from deployment.apps import sync_runtime


ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / 'dashboard'


class RuntimeFilesTest(unittest.TestCase):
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
