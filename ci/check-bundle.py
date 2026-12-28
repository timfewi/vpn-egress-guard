"""Verify the unsigned archive against tracked inputs and separately built binaries.

Use a clean checkout. Never extract or execute an archive member.
"""

from hashlib import file_digest, sha256
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def digest(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def inventory(data):
    doc = json.loads(data)
    require(doc['spdxVersion'] == 'SPDX-2.3', 'Unexpected SBOM version')
    packages = doc['packages']
    by_version = {(p['name'], p['versionInfo']): p for p in packages}
    ids = {p['SPDXID'] for p in packages}
    require(len(ids) == len(by_version) == len(packages), 'Duplicate package')
    project = tomllib.loads(Path('Cargo.toml').read_text())['package']
    root = by_version[(project['name'], project['version'])]
    require(
        root['SPDXID'] == 'SPDXRef-Guard'
        and root['licenseDeclared'] == project['license'] == 'PolyForm-Noncommercial-1.0.0'
        and root['licenseComments'] == 'https://polyformproject.org/licenses/noncommercial/1.0.0'
        and doc['dataLicense'] == 'CC0-1.0',
        'Incorrect project or document license',
    )
    require(doc['SPDXID'] == 'SPDXRef-DOCUMENT' and doc['SPDXID'] not in ids, 'Invalid document ID')
    ids.add(doc['SPDXID'])
    related = set()
    for link in doc['relationships']:
        pair = {link['spdxElementId'], link['relatedSpdxElement']}
        require(len(pair) == 2 and pair <= ids, 'Invalid SPDX reference')
        related.update(pair)
    require(related == ids, 'Unreferenced package')
    for entry in tomllib.loads(Path('Cargo.lock').read_text())['package']:
        package = by_version[(entry['name'], entry['version'])]
        if 'checksum' in entry:
            require(
                {'algorithm': 'SHA256', 'checksumValue': entry['checksum']} in package['checksums'],
                'Mismatched crate checksum',
            )
    names = {p['name'] for p in packages}
    require(
        {
            'AWS-LC',
            'aws-lc-sys',
            'ring',
            'glibc',
            'libgcc',
            'rust-std',
            'nftables',
            'iproute2',
            'systemd',
            'tailscale',
            'gcc',
            'binutils',
            'bazel',
            'cargo',
            'rustc',
            'cmake',
            'gnumake',
            'ninja',
            'pkg-config-wrapper',
            'perl',
            'python3',
        }
        <= names,
        'Incomplete native inventory',
    )
    print(len(ids) - 1, 'unique packages with resolved SPDX relationships')


def main(root):
    archive = root / 'release.tar'
    expected = {f'bin/{p}': root / p for p in ('vpn-egress-guard-daemon', 'vpn-egress-guard-init', 'vpnctl')}
    expected['policy/profile.example.toml'] = Path('examples/profile.example.toml')
    tracks = (
        subprocess.check_output(['git', 'ls-files', '-z', '--', 'systemd/']).decode().split('\0')
    )
    expected.update({p: Path(p) for p in tracks if p})
    require(
        not tomllib.loads(expected['policy/profile.example.toml'].read_text())['enabled'],
        'Enabled policy',
    )
    require(
        all(p.is_file() and not p.is_symlink() for p in expected.values()), 'Invalid source file'
    )
    names = sorted([*expected, 'sbom.spdx.json', 'SHA256SUMS'])
    sums = {}
    with tarfile.open(archive, 'r:') as tar:
        require(tar.getnames() == names, 'Unexpected archive inventory or order')
        for item in tar:
            mode = 0o755 if item.name.startswith('bin/') else 0o644
            require(
                item.type == tarfile.REGTYPE
                and item.mode == mode
                and not item.linkname
                and item.uid == item.gid == item.mtime == 0
                and not item.uname
                and not item.gname
                and not item.pax_headers
                and 0 < item.size <= 128 * 1024 * 1024,
                'Invalid tar metadata',
            )
            with tar.extractfile(item) as stream:
                if item.name in expected:
                    value = file_digest(stream, 'sha256').hexdigest()
                    require(value == digest(expected[item.name]), 'Bytes differ: ' + item.name)
                    sums[item.name] = value
                elif item.name == 'SHA256SUMS':
                    manifest = stream.read()
                else:
                    data = stream.read()
                    inventory(data)
                    sums[item.name] = sha256(data).hexdigest()
    require(
        manifest == ''.join(f'{sums[p]}  {p}\n' for p in sorted(sums)).encode(), 'Invalid checksums'
    )
    print(len(names), 'regular files verified. Unsigned archive SHA-256:', digest(archive))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
