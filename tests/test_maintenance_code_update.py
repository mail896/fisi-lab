"""The GUI repair updates only the enrolled client's maintenance code."""
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

import yaml

from dashboard.provision import Provision
from maintenance import controller


class CodeUpdateTests(unittest.TestCase):
    def test_minimal_playbook_contains_only_versioned_client_code(self):
        root = Path(__file__).resolve().parents[1]
        from deployment.apps.sync_runtime import EXPLICIT_FILES
        self.assertIn('maintenance-code-client.yml', EXPLICIT_FILES)
        play = yaml.safe_load((root / 'maintenance-code-client.yml').read_text())[0]
        files = [entry for task in play['tasks']
                 for entry in task.get('cisco_lab_files', {}).get('files', [])]
        self.assertEqual({entry['src'] for entry in files}, set(controller.CLIENT_CODE_FILES))
        self.assertEqual({entry['dest'] for entry in files}, {
            '/usr/local/lib/cisco-lab-maintenance/' + name for name in controller.CLIENT_CODE_FILES})

    def test_update_requires_registration_and_uses_dedicated_playbook(self):
        with TemporaryDirectory() as temporary:
            instance = Provision.__new__(Provision)
            instance.directory = Path(temporary)
            instance.state_lock = threading.RLock()
            instance.deployments = type('Deployments', (), {'lock': threading.Lock()})()
            enrolled = {'LAB-08A': {'pin_sha256': 'pin', 'known_hosts': '/private/pin',
                                    'mac': '00:11:22:33:44:55'}}
            with patch.object(controller, 'targets', return_value=enrolled), \
                 patch.object(instance, 'reserve_maintenance'), \
                 patch.object(instance, 'queue', side_effect=lambda runs: {'runs': runs}):
                with self.assertRaisesRegex(ValueError, 'registrierte'):
                    instance.maintenance_code_start(['LAB-08B'], True)
                response = instance.maintenance_code_start(['LAB-08A'], True)
            self.assertEqual(response['runs'][0]['kind'], 'maintenance_code')
            self.assertEqual(response['runs'][0]['code_hashes'], controller.client_code_hashes())
            self.assertTrue(instance.deployments.lock.locked())
            # queue() normally transfers the lock to the worker; this mock releases it.
            instance.deployments.lock.release()

            run = response['runs'][0]
            (instance.directory / (run['id'] + '.json')).write_text(json.dumps(run))
            with patch.object(controller, 'targets', return_value=enrolled), \
                 patch.object(controller, 'probe', return_value={'code_hashes': run['code_hashes']}), \
                 patch.object(instance, 'reserve_maintenance'), \
                 patch.object(instance, 'run_playbook', return_value=0) as playbook, \
                 patch('dashboard.provision.ansible_tool', return_value='ansible-playbook'):
                instance.install_maintenance_code(run, io.StringIO())
            command = playbook.call_args.args[0]
            self.assertEqual(command[-1], 'maintenance-code-client.yml')
            self.assertEqual(run['status'], 'succeeded')
