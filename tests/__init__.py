"""Offline regression tests for FISI-LAB."""

from pathlib import Path as _Path

# Some tests place scratch data below fixed /tmp folders; recreate them after a cleanup.
for _name in ('fisi-dv', 'fisi-ka', 'fisi-kz', 'fisi-ll', 'fisi-sim', 'fisi-st', 'fisi-sz', 'fisi-v2', 'fisi-v3', 'fisi-v5', 'fisi-v7', 'fisi-v8'):
    _Path('/tmp', _name).mkdir(mode=0o700, exist_ok=True)

