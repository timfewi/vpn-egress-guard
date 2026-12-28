"""Offline negative cases for the same archive consumer used during staging."""

import io
from contextlib import redirect_stdout
from pathlib import Path
import runpy
import sys
import tempfile


reader = runpy.run_path('nix/bundle.py')
archive = Path(sys.argv[1])
raw = archive.read_bytes()
record, files = reader['inventory'](raw)
for name, data in files.items():
    if name.startswith('systemd/'):
        assert data == Path(name).read_bytes()
assert files[reader['EXAMPLE']] == Path('examples/profile.example.toml').read_bytes()


def rejects(operation, *args):
    try:
        operation(*args)
    except ValueError:
        return
    raise SystemExit('malformed archive was accepted')


for index in [0, 100, 156, 512, raw.index(b'\x7fELF') + 18, len(raw) - 1]:
    modified = bytearray(raw)
    modified[index] ^= 1
    rejects(reader['inventory'], bytes(modified))
for modified in (raw[:512], raw + bytes(10240), raw[:512] + raw, raw[:-512]):
    rejects(reader['inventory'], modified)
with tempfile.TemporaryDirectory() as work, redirect_stdout(io.StringIO()):
    path = Path(work) / 'copy.tar'
    path.write_bytes(raw)
    reader['main'](['compare', str(path), str(archive)])
    rejects(reader['main'], ['compare', str(path), str(path)])
    for key in ('sha256', 'members', 'target'):
        rejects(reader['stage'], record, files, {**record, key: None}, {}, Path(work) / 'rejected')
print('Canonical opt archive and member inventory checked, malformed cases rejected')
