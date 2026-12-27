"""Reject crate graph or public download drift between the two resolvers."""

import json
from pathlib import Path
import re
import tomllib


def toml(name):
    return tomllib.loads(Path(name).read_text())


root = toml('Cargo.toml')['package']
packages = toml('Cargo.lock')['package']
crates = json.loads(Path('Cargo.Bazel.lock').read_bytes())['crates']
if len(packages) < 2 or len(packages) != len(crates):
    raise SystemExit('Missing or inconsistent locked package inventory')

for package in packages:
    name, version = package['name'], package['version']
    entry = crates.pop(f'{name} {version}')
    if (entry['name'], entry['version']) != (name, version):
        raise SystemExit('Inconsistent crate identity')
    if (name, version) == (root['name'], root['version']):
        if 'source' in package or entry['repository'] is not None:
            raise SystemExit('Unexpected root source')
        continue
    checksum = package['checksum']
    download = {'url': f'https://static.crates.io/crates/{name}/{version}/download', 'sha256': checksum}
    if (package['source'] != 'registry+https://github.com/rust-lang/crates.io-index'
            or not re.fullmatch('[a-f0-9]{64}', checksum) or entry['repository'] != {'Http': download}):
        raise SystemExit(f'Unexpected source or checksum: {name} {version}')
print(f'Confirmed {len(packages) - 1} public crate pins')
