"""The inactive LAB runtime update restores old bytes after a failed health check."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RuntimeUpdateTests(unittest.TestCase):
    def test_failed_health_check_restores_and_rechecks_previous_runtime(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, runtime, bin_dir = (root / name for name in ('source', 'runtime', 'bin'))
            for path in (source, runtime, bin_dir):
                path.mkdir()
            (source / 'sample.txt').write_text('new')
            (runtime / 'sample.txt').write_text('old')
            events = root / 'events'
            checks = root / 'checks'
            (bin_dir / 'systemctl').write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$EVENTS"
case "$1" in
  show) echo inactive ;;
  is-active)
    n=$(cat "$CHECKS" 2>/dev/null || echo 0)
    n=$((n + 1)); echo "$n" > "$CHECKS"
    [ "$n" -ne 3 ] ;;
esac
''')
            (bin_dir / 'python3').write_text('''#!/bin/sh
if [ "$2" = -c ]; then echo sample.txt; exit 0; fi
cp "$SOURCE/sample.txt" "$RUNTIME/sample.txt"
''')
            for name in ('systemctl', 'python3'):
                (bin_dir / name).chmod(0o755)
            script = (ROOT / 'deployment/apps/apply_fresh_fix.sh').read_text()
            script = script.replace('$EUID', '0')
            script = script.replace('source_root=/home/lab-admin/cisco-lab', f'source_root={source}')
            script = script.replace('runtime_root=/opt/cisco-lab', f'runtime_root={runtime}')
            script = script.replace('/tmp/cisco-lab-runtime.XXXXXXXX', str(root / 'backup.XXXXXXXX'))
            script_path = root / 'apply.sh'
            script_path.write_text(script)
            env = dict(os.environ, PATH=str(bin_dir) + ':' + os.environ['PATH'],
                       EVENTS=str(events), CHECKS=str(checks), SOURCE=str(source), RUNTIME=str(runtime))
            result = subprocess.run(['/bin/bash', str(script_path), '--locked'], env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((runtime / 'sample.txt').read_text(), 'old')
            actions = events.read_text().splitlines()
            self.assertEqual(sum(row.startswith('stop ') for row in actions), 2)
            self.assertEqual(sum(row.startswith('start ') for row in actions), 2)
            self.assertGreaterEqual(sum(row.startswith('is-active ') for row in actions), 5)


if __name__ == '__main__':
    unittest.main()
