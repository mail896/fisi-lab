"""Local regression tests for review package D."""
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from deployment.apps import guard_runtime_update
from tests import test_exercises_browser


ROOT = Path(__file__).resolve().parents[1]


class TestArtifacts(unittest.TestCase):
    def test_default_screenshot_path_is_outside_repository(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('LAB_SCREENSHOTS', None)
            old = test_exercises_browser._default_screenshots
            test_exercises_browser._default_screenshots = None
            try:
                target = test_exercises_browser.artifact_path('.checks/example/screenshot.png')
                self.assertFalse(target.is_relative_to(ROOT))
            finally:
                if test_exercises_browser._default_screenshots:
                    shutil.rmtree(test_exercises_browser._default_screenshots)
                test_exercises_browser._default_screenshots = old

    def test_runner_supplies_an_external_screenshot_directory(self):
        source = (ROOT / 'deployment/apps/run_tests.sh').read_text()
        self.assertIn('LAB_SCREENSHOTS=$(mktemp -d "${TMPDIR:-/tmp}/', source)
        self.assertLess(source.index('LAB_SCREENSHOTS=$(mktemp'), source.index('"$python" -B -m unittest'))


class RuntimeUpdateWrapper(unittest.TestCase):
    def test_failed_service_check_keeps_rollback_armed_and_restores_file(self):
        source = (ROOT / 'deployment/apps/apply_fresh_fix.sh').read_text()
        self.assertLess(source.rindex('systemctl show -p'), source.rindex('stopped=0'))
        finish = re.search(r'(?ms)^finish\(\) \{\n.*?^\}\n(?=trap finish EXIT)', source)
        self.assertIsNotNone(finish)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / 'runtime'
            backup = root / 'backup'
            (runtime / 'dashboard').mkdir(parents=True)
            (backup / 'dashboard').mkdir(parents=True)
            (runtime / 'dashboard/example.py').write_text('new')
            (backup / 'dashboard/example.py').write_text('old')
            script = ("checks=0\n"
                      "systemctl() { if [[ $1 == is-active ]]; then ((checks++)); (( checks > 1 )); else return 0; fi; }\n"
                      f'runtime_root={runtime}\nbackup_dir={backup}\n'
                      "files=(dashboard/example.py)\nretired_present=0\n"
                      "retired_timer=maintenance/systemd/cisco-lab-maintenance.timer\n"
                      "teacher_installer=deployment/teacher/teacher-installer.py\n"
                      "stopped=1\n" + finish.group() +
                      "systemctl is-active --quiet cisco-lab-dashboard.service\nfinish\n")
            result = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual((runtime / 'dashboard/example.py').read_text(), 'old')
            self.assertFalse(backup.exists())

    def test_guard_does_not_run_wrapper_when_lock_is_held(self):
        with TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'operation.lock'
            lock_path.touch(mode=0o600)
            real_open = os.open
            def open_local(path, flags):
                return real_open(lock_path, flags)
            with patch.object(guard_runtime_update.os, 'geteuid', return_value=0), \
                 patch.object(guard_runtime_update.os, 'open', side_effect=open_local), \
                 patch.object(guard_runtime_update.pwd, 'getpwnam', return_value=Mock(pw_uid=os.getuid())), \
                 patch.object(guard_runtime_update.fcntl, 'flock', side_effect=BlockingIOError), \
                 patch.object(guard_runtime_update.subprocess, 'run') as run:
                with self.assertRaisesRegex(SystemExit, 'Ein LAB-Auftrag läuft'):
                    guard_runtime_update.main()
                run.assert_not_called()

    def test_guard_propagates_wrapper_failure(self):
        with TemporaryDirectory() as directory:
            lock_path = Path(directory) / 'operation.lock'
            lock_path.touch(mode=0o600)
            real_open = os.open
            with patch.object(guard_runtime_update.os, 'geteuid', return_value=0), \
                 patch.object(guard_runtime_update.os, 'open', side_effect=lambda path, flags: real_open(lock_path, flags)), \
                 patch.object(guard_runtime_update.pwd, 'getpwnam', return_value=Mock(pw_uid=os.getuid())), \
                 patch.object(guard_runtime_update.subprocess, 'run', return_value=Mock(returncode=23)) as run:
                with self.assertRaises(SystemExit) as result:
                    guard_runtime_update.main()
                self.assertEqual(result.exception.code, 23)
                run.assert_called_once()


if __name__ == '__main__':
    unittest.main()
