"""Local regression probes for review package C; no device or server contact."""
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler
import io
from pathlib import Path
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

from dashboard import exercise_api
from dashboard.intake import Intake
from dashboard.server import Handler, LimitedHTTPServer
from dashboard.software import Software
from network.broker.backend import CommandError, NM
from tests.test_network_broker import BackendFixture, IDENTITY
from tests.loopback_ports import server_in_range


class ServerFixCTests(unittest.TestCase):
    def test_s03_export_limit_antwortet_sofort_503(self):
        h = Mock(path='/api/exercises/export/pdf/' + 'a' * 32 + '/all', identity={'role': 'reader'})
        h.server.exercises.task = Mock(side_effect=AssertionError('teurer Export gestartet'))
        with patch.object(exercise_api.EXPORT_SLOTS, 'acquire', return_value=False) as acquire:
            self.assertTrue(exercise_api.get(h))
        acquire.assert_called_once_with(blocking=False)
        self.assertEqual(h._json.call_args.args[0], 503)
        h.server.exercises.task.assert_not_called()

    def test_s03_http_ueberlastung_startet_keinen_handler(self):
        server = LimitedHTTPServer.__new__(LimitedHTTPServer)
        server.worker_slots = threading.BoundedSemaphore(0)
        server.shutdown_request = Mock()
        sock = Mock()
        server.process_request(sock, ('127.0.0.1', 1))
        self.assertIn(b'503 Service Unavailable', sock.sendall.call_args.args[0])
        server.shutdown_request.assert_called_once_with(sock)

    def test_s03_echte_loopback_grenze(self):
        ready, release = threading.Event(), threading.Event()
        entered = []
        class SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                entered.append(1)
                if len(entered) == 2:
                    ready.set()
                release.wait(5)
                self.send_response(200)
                self.end_headers()
            def log_message(self, *args):
                pass
        class TwoWorkers(LimitedHTTPServer):
            max_workers = 2
        with server_in_range(TwoWorkers, SlowHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            sockets = []
            try:
                for _ in range(2):
                    conn = socket.create_connection(server.server_address, timeout=3)
                    conn.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n')
                    sockets.append(conn)
                self.assertTrue(ready.wait(3))
                third = socket.create_connection(server.server_address, timeout=3)
                third.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                self.assertIn(b'503 Service Unavailable', third.recv(256))
                third.close()
                self.assertEqual(len(entered), 2)
            finally:
                release.set()
                for conn in sockets:
                    try:
                        conn.recv(256)
                    except OSError:
                        pass
                    conn.close()
                server.shutdown()
                thread.join(timeout=3)

    def test_s05_head_startet_keinen_export(self):
        h = Handler.__new__(Handler)
        h.server = SimpleNamespace(base_path='/fisi-lab')
        h.path = '/fisi-lab/api/exercises/export/pdf/' + 'a' * 32 + '/all'
        h._json = Mock()
        h.do_GET = Mock(side_effect=AssertionError('GET wurde ausgeführt'))
        h.do_HEAD()
        self.assertEqual(h._json.call_args.args[0], 405)
        h.do_GET.assert_not_called()

    def test_s04_sperre_bleibt_bis_zum_bootstrap_start(self):
        lock = threading.Lock()
        intake = Intake.__new__(Intake)
        def start(*args, **kwargs):
            self.assertTrue(lock.locked())
            self.assertTrue(kwargs['lock_held'])
            return {'started': True}
        intake.provision = SimpleNamespace(deployments=SimpleNamespace(lock=lock), bootstrap_start=start)
        intake.prepare = Mock(return_value={'host': 'LAB-08B', 'fingerprint': 'test'})
        self.assertEqual(intake.setup('run', 'usb0', 'ssh', 'sudo', True), {'started': True})
        self.assertTrue(lock.locked())  # The worker owns it after start.
        lock.release()
        intake.provision.bootstrap_start = Mock(side_effect=ValueError('start failed'))
        with self.assertRaises(ValueError):
            intake.setup('run', 'usb0', 'ssh', 'sudo', True)
        self.assertFalse(lock.locked())

    def test_s09_diagnose_enthaelt_keine_ausnahmedetails(self):
        with tempfile.TemporaryDirectory() as folder:
            software = Software(Path(folder), Mock())
            log = io.StringIO()
            with patch.object(software, 'enrolled', side_effect=ValueError('secret text')), \
                    patch('dashboard.software.threading.Thread') as thread, redirect_stderr(log):
                thread.return_value.start.side_effect = lambda: thread.call_args.kwargs['target']()
                self.assertTrue(software.refresh_catalog())
            self.assertIn('Software-Katalog Lauf ', log.getvalue())
            self.assertIn('ValueError', log.getvalue())
            self.assertNotIn('secret text', log.getvalue())

    def test_lt05_ansible_kein_unbedingter_neustart(self):
        tasks = yaml.safe_load((Path(__file__).resolve().parents[1] / 'roles/lab_network/tasks/install.yml').read_text())
        def all_steps(rows):
            for row in rows:
                yield row
                if 'block' in row:
                    yield from all_steps(row['block'])
        by_name = {t['name']: t for t in all_steps(tasks) if 'name' in t}
        restart = by_name['Einzelnen Vermittler mit Heal-Schleife starten']['ansible.builtin.systemd_service']
        self.assertIn('lab_network_program_changed.changed', restart['state'])
        self.assertIn('lab_network_service_files_changed.changed', restart['state'])
        self.assertEqual(by_name['NM-Konfiguration ohne Daemon-Neustart neu lesen']['when'],
                         'lab_network_nm_config_changed.changed')


class NetworkRepairFixCTests(BackendFixture):
    def test_lt03_teilfehler_stellen_schulprofil_wieder_her(self):
        for phase in ('load-new', 'modify', 'up'):
            with self.subTest(phase=phase):
                uuid = IDENTITY['school']['uuid']
                if phase == 'load-new':
                    self.school.unlink()
                    self.nm.loaded.discard(uuid)
                    self.nm.active.discard(uuid)
                elif phase == 'up':
                    self.nm.active.discard(uuid)
                original = self.school.read_bytes() if self.school.exists() else None
                fake = self.nm
                failed = [False]
                def run(args):
                    if phase == 'modify' and '-g' in args and 'connection' in args:
                        return 'wrong\n' * 12
                    target = {'load-new': 'load', 'modify': 'modify', 'up': 'up'}[phase]
                    if not failed[0] and target in args and args[0] == NM:
                        failed[0] = True
                        if phase == 'modify':
                            self.school.write_text('partial change')
                        raise CommandError('simulated failure')
                    return fake(args)
                self.backend.run = run
                with patch('network.broker.backend.verify_keyfile'):
                    with self.assertRaises(CommandError):
                        self.backend._repair_school(self.backend.resolved())
                self.assertTrue(failed[0])
                self.assertEqual(self.school.read_bytes() if self.school.exists() else None, original)
                self.assertTrue(self.backend.school_guard(self.backend.resolved()))
                # Restore the fixture before the next fault injection.
                self.backend.run = fake
                if original is None:
                    self.school.write_text('[connection]\nuuid=' + uuid + '\n')
                    self.school.chmod(0o600)
                    fake.loaded.add(uuid)
                    fake.active.add(uuid)
