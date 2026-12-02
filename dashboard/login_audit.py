"""Private daily audit records containing verified identity, never tokens."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from itertools import islice
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time

RETENTION_DAYS = 90
MAX_FILE_BYTES = 8 * 1024 * 1024
REASONS = {'signed_in', 'not_collegium', 'provider_denied', 'verification_failed', 'provider_unavailable'}
ROLES = {None, 'admin', 'reader', 'student'}


class LoginAudit:
    label = 'Anmeldeprotokoll'
    fields = {'time', 'outcome', 'reason', 'account', 'name', 'role'}

    def __init__(self, directory, clock=time.time):
        self.directory, self.clock = Path(directory), clock
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(self.label + ' benötigt ein privates LAB-Verzeichnis.')
        self.lock = threading.Lock()
        self.purged_day = None

    def now(self):
        return datetime.fromtimestamp(self.clock(), timezone.utc)

    def verify(self, fd):
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > MAX_FILE_BYTES):
            raise ValueError(self.label + ' ist nicht privat oder zu groß.')

    def files(self):
        cutoff = (self.now().date() - timedelta(days=RETENTION_DAYS - 1)).isoformat()
        paths = sorted((path for path in self.directory.iterdir()
                        if re.fullmatch(r'\d{4}-\d{2}-\d{2}\.jsonl', path.name)), reverse=True)
        return paths, cutoff

    def append(self, outcome, reason, user=None):
        if outcome not in {'success', 'denied', 'failed'} or reason not in REASONS:
            raise ValueError('Unbekanntes Anmeldeereignis.')
        user = user or {}
        self.write(dict(time=self.now().isoformat(timespec='seconds'), outcome=outcome, reason=reason,
                        account=user.get('account'), name=user.get('name'), role=user.get('role')))

    def valid(self, row):
        return row['outcome'] in {'success', 'denied', 'failed'} and row['reason'] in REASONS

    def write(self, row):
        line = (json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n').encode()
        if len(line) > 2048:
            raise ValueError(self.label + ': Eintrag ist zu groß.')
        with self.lock:
            today = self.now().date().isoformat()
            fd = os.open(self.directory / (today + '.jsonl'), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                self.verify(fd)
                if os.write(fd, line) != len(line):
                    raise OSError(self.label + ' unvollständig geschrieben.')
                os.fsync(fd)
            finally:
                os.close(fd)
            if self.purged_day != today:
                self._purge_locked()

    def _purge_locked(self):
        paths, cutoff = self.files()
        for path in paths:
            if path.stem < cutoff:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    self.verify(fd)
                finally:
                    os.close(fd)
                path.unlink()
        self.purged_day = self.now().date().isoformat()

    def cleanup(self):
        with self.lock:
            self._purge_locked()

    @staticmethod
    def reverse_lines(source):
        position = source.seek(0, os.SEEK_END)
        pending = b''
        while position:
            amount = min(position, 65536)
            position -= amount
            source.seek(position)
            parts = (source.read(amount) + pending).split(b'\n')
            pending = parts[0]
            for line in reversed(parts[1:]):
                if line:
                    yield line.decode('utf-8')
        if pending:
            yield pending.decode('utf-8')

    def iter_records(self):
        with self.lock:
            paths, cutoff = self.files()
            for path in paths:
                if path.stem < cutoff:
                    continue
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    self.verify(fd)
                    with os.fdopen(fd, 'rb') as source:
                        fd = None
                        for line in self.reverse_lines(source):
                            row = json.loads(line)
                            if (not isinstance(row, dict) or set(row) != self.fields
                                    or row['role'] not in ROLES or not self.valid(row)):
                                raise ValueError(self.label + ' enthält einen ungültigen Eintrag.')
                            yield row
                finally:
                    if fd is not None:
                        os.close(fd)

    def records(self, limit=200):
        with closing(self.iter_records()) as records:
            return list(islice(records, limit))


GENERATORS = {'network': 'Netzplanung & Routing', 'linux': 'Fehlersuche im Netz'}
ACTIONS = {'preview', 'save', 'export_pdf', 'export_zip'}


class TaskAudit(LoginAudit):
    """Who generated, saved or exported which practice task; no task content."""
    label = 'Aufgabenprotokoll'
    fields = {'time', 'generator', 'action', 'task', 'account', 'name', 'role'}

    def __init__(self, directory, clock=time.time):
        super().__init__(directory, clock=clock)
        self.legacy_scrubbed = False

    def append(self, generator, action, task, user):
        if generator not in GENERATORS or action not in ACTIONS:
            raise ValueError('Unbekanntes Aufgabenereignis.')
        if not re.fullmatch(r'[a-f0-9]{32}', task):
            raise ValueError('Ungültige Aufgabenkennung im Protokoll.')
        self.write(dict(time=self.now().isoformat(timespec='seconds'), generator=generator, action=action,
                        task=task, account=user.get('account'), name=user.get('name'),
                        role=user.get('role')))

    def valid(self, row):
        return (row['generator'] in GENERATORS and row['action'] in ACTIONS
                and isinstance(row['task'], str))

    def _purge_locked(self):
        super()._purge_locked()
        if self.legacy_scrubbed:
            return
        # Legacy rows can contain free text. Replace each affected file atomically.
        paths, cutoff = self.files()
        for item in paths:
            if item.stem < cutoff:
                continue
            fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                self.verify(fd)
                with os.fdopen(fd, 'rb') as source:
                    fd = None
                    rows = [json.loads(line) for line in source if line.strip()]
            finally:
                if fd is not None:
                    os.close(fd)
            if not any('detail' in row for row in rows):
                continue
            for row in rows:
                row.pop('detail', None)
            tmp = item.with_name('.' + secrets.token_hex(16) + '.tmp')
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, 'wb') as target:
                    for row in rows:
                        target.write((json.dumps(row, ensure_ascii=False, separators=(',', ':')) + '\n').encode())
                    target.flush(); os.fsync(target.fileno())
                os.replace(tmp, item)
            finally:
                tmp.unlink(missing_ok=True)
        self.legacy_scrubbed = True
