"""Assemble an unsigned x86_64 Linux review artifact without staging a directory."""

from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import tarfile
import tomllib


PROGRAMS = {'vpnctl', 'vpn-egress-guard-daemon', 'vpn-egress-guard-init'}
ROOT = 'SPDXRef-Guard'
UNKNOWN = 'NOASSERTION'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode('utf-8')


def package(identifier, name, version, location=UNKNOWN, license_id=UNKNOWN):
    return {
        'SPDXID': identifier,
        'name': name,
        'versionInfo': version,
        'downloadLocation': location,
        'filesAnalyzed': False,
        'licenseDeclared': license_id,
        'licenseConcluded': UNKNOWN,
        'copyrightText': UNKNOWN,
    }


def relationship(subject, kind, target):
    return {'spdxElementId': subject, 'relationshipType': kind, 'relatedSpdxElement': target}


def inventory(manifest, lock, graph, flake, native, contents):
    """The complete locked graph is a superset, not a binary linkage report."""
    project = manifest['package']
    root = f"{project['name']} {project['version']}"
    components = {f"{p['name']} {p['version']}": p for p in lock['package']}
    require(
        len(components) == len(lock['package'])
        and components.keys() == graph['crates'].keys()
        and root in components,
        'inconsistent cargo graphs',
    )
    ids = {key: f'SPDXRef-Crate-{i}' for i, key in enumerate(sorted(components))}
    ids[root] = ROOT
    require(project['license'] == 'PolyForm-Noncommercial-1.0.0', 'unreviewed project license')
    primary = package(ROOT, project['name'], project['version'], license_id=project['license'])
    primary['licenseComments'] = 'https://polyformproject.org/licenses/noncommercial/1.0.0'
    packages = [primary]
    relations = [relationship('SPDXRef-DOCUMENT', 'DESCRIBES', ROOT)]
    short = {}
    for key, item in components.items():
        name = item['name']
        short[name] = key if name not in short else None
    for key, item in sorted(components.items()):
        for dep in sorted(item.get('dependencies', [])):
            target = dep if dep in ids else short[dep]
            if key == root and target in graph['direct_dev_deps']:
                relations.append(relationship(ids[target], 'TEST_DEPENDENCY_OF', ROOT))
            else:
                relations.append(relationship(ids[key], 'DEPENDS_ON', ids[target]))
        if key == root:
            continue
        crate = graph['crates'][key]
        http = crate['repository']['Http']
        name, version = item['name'], item['version']
        url = f'https://static.crates.io/crates/{name}/{version}/download'
        require(http == {'url': url, 'sha256': item['checksum']}, 'unreviewed crate source')
        declared = (crate['license'] or UNKNOWN).replace('MIT/Apache-2.0', 'MIT OR Apache-2.0')
        record = package(ids[key], name, version, url, declared)
        record['checksums'] = [{'algorithm': 'SHA256', 'checksumValue': item['checksum']}]
        record['externalRefs'] = [
            {
                'referenceCategory': 'PACKAGE-MANAGER',
                'referenceType': 'purl',
                'referenceLocator': f'pkg:cargo/{name}@{version}',
            }
        ]
        if name == 'ring':
            record['comment'] = (
                'Includes bundled native C and assembly. Enabled in the unified feature graph.'
            )
        packages.append(record)

    # Version inspected in the vendored aws-lc/include/openssl/base.h. A change
    # of the pinned source must prompt new native and attribution review.
    aws = 'aws-lc-sys 0.48.0'
    require(
        components[aws]['checksum']
        == '82ec955e13eec806cd038e664fd67b891ed5df90d973b525ce6b61464f0e2563',
        'review vendored AWS-LC before packaging',
    )
    packages.append(package('SPDXRef-AWS-LC', 'AWS-LC', '5.16.0'))
    relations.append(relationship(ids[aws], 'CONTAINS', 'SPDXRef-AWS-LC'))
    for kind, tools in sorted(native.items()):
        require(kind in {'BUILD_DEPENDENCY_OF', 'RUNTIME_DEPENDENCY_OF'}, 'unknown dependency role')
        for name, version in sorted(tools.items()):
            identifier = 'SPDXRef-Native-' + name
            packages.append(package(identifier, name, version))
            relations.append(relationship(identifier, kind, ROOT))

    pin = flake['nodes']['nixpkgs']['locked']
    created = datetime.fromtimestamp(pin['lastModified'], timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%SZ'
    )
    doc = {
        'spdxVersion': 'SPDX-2.3',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': 'vpn-egress-guard-x86_64-linux',
        'creationInfo': {
            'creators': ['Tool: vpn-egress-guard-bundler-1'],
            'created': created,
            'comment': 'Reproducible timestamp from the pinned environment revision.',
        },
        'comment': (
            'Full Cargo lock including development and other platforms. Native runtime '
            'prerequisites are not shipped. Nixpkgs revision ' + pin['rev']
        ),
        'packages': packages,
        'relationships': relations,
    }
    digest = sha256(canonical(doc) + manifest_bytes(contents)).hexdigest()
    doc['documentNamespace'] = 'https://spdx.invalid/vpn-egress-guard/' + digest
    return canonical(doc)


def manifest_bytes(contents):
    return ''.join(
        f'{sha256(data).hexdigest()}  {name}\n' for name, data in sorted(contents.items())
    ).encode()


def write_archive(path, contents):
    with tarfile.open(path, 'w:', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(contents.items()):
            member = tarfile.TarInfo(name)
            member.mode = 0o755 if name.startswith('bin/') else 0o644
            member.size = len(data)
            member.mtime = member.uid = member.gid = 0
            tar.addfile(member, BytesIO(data))


def main(mode, output, manifest, lock, graph, flake, native, example, *files):
    require(mode == 'opt', 'release_bundle requires -c opt')
    programs, units = files[:3], files[3:]
    require({p.name for p in programs} == PROGRAMS and units, 'incomplete bundle')
    contents = {'bin/' + p.name: p.read_bytes() for p in programs}
    for unit in units:
        name = unit.as_posix()
        require(
            name.startswith('systemd/')
            and not any(p.startswith('.') for p in unit.parts)
            and name.endswith(('.service', '.socket', '.slice', '.service.d/egress.conf'))
            and name not in contents,
            'invalid unit input',
        )
        contents[name] = unit.read_bytes()
    policy = example.read_bytes()
    require(tomllib.loads(policy.decode())['enabled'] is False, 'example must be disabled')
    contents['policy/profile.example.toml'] = policy
    require(all(contents.values()), 'empty input')
    contents['sbom.spdx.json'] = inventory(
        tomllib.loads(manifest.read_text()),
        tomllib.loads(lock.read_text()),
        json.loads(graph.read_bytes()),
        json.loads(flake.read_bytes()),
        json.loads(native.read_bytes()),
        contents,
    )
    contents['SHA256SUMS'] = manifest_bytes(contents)
    write_archive(output, contents)


if __name__ == '__main__':
    main(sys.argv[1], *map(Path, sys.argv[2:]))
