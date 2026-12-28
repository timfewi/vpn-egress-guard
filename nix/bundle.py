"""Bounded reader for the opt bundler's canonical USTAR, never tar extraction."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tomllib


PROGRAMS = {'bin/vpnctl', 'bin/vpn-egress-guard-daemon', 'bin/vpn-egress-guard-init'}
UNITS = {
    'systemd/sshd.service.d/egress.conf',
    'systemd/systemd-networkd.service.d/egress.conf',
    'systemd/tailscaled.service.d/egress.conf',
    'systemd/vpn-egress-guard-base.service',
    'systemd/vpn-egress-guard-init.service',
    'systemd/vpn-egress-guard-worker.service',
    'systemd/vpn-egress-guard.service',
    'systemd/vpn-egress-guard.socket',
    'systemd/vpnrecovery.slice',
    'systemd/vpntransport.slice',
}
EXAMPLE = 'policy/profile.example.toml'
NAMES = sorted(PROGRAMS | UNITS | {EXAMPLE, 'SHA256SUMS', 'sbom.spdx.json'})
MAX_BYTES = 128 * 1024 * 1024


def require(condition):
    if not condition:
        raise ValueError('incompatible artifact')


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_BYTES)
        data = stream.read(before.st_size + 1)
        after = os.fstat(fd)
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns)
        return data, (before.st_dev, before.st_ino)


def inventory(data):
    # Compare every header byte against an independently constructed regular
    # member. No link, extension, alternate name, directory or hidden tail.
    cursor = 0
    files = {}
    for name in NAMES:
        block = data[cursor : cursor + 512]
        header = tarfile.TarInfo(name)
        header.mode = 0o755 if name in PROGRAMS else 0o644
        header.size = int(block[124:135], 8)
        require(0 < header.size <= (MAX_BYTES if name in PROGRAMS else 2**21))
        require(block == header.tobuf(tarfile.USTAR_FORMAT))
        cursor += 512
        files[name] = data[cursor : cursor + header.size]
        cursor += header.size
        pad = -cursor % 512
        require(cursor <= len(data) and data[cursor : cursor + pad] == bytes(pad))
        cursor += pad
    trailer = 1024 + (-(cursor + 1024) % 10240)
    require(data[cursor:] == bytes(trailer))
    for name in PROGRAMS:
        elf = files[name]
        require(elf[:7] == b'\x7fELF\x02\x01\x01' and elf[18:20] == b'>\x00')
    require(tomllib.loads(files[EXAMPLE].decode())['enabled'] is False)
    doc = json.loads(files['sbom.spdx.json'].decode(), object_pairs_hook=unique)
    require(doc['spdxVersion'] == 'SPDX-2.3' and doc['name'] == 'vpn-egress-guard-x86_64-linux')
    sums = {name: sha256(value).hexdigest() for name, value in files.items()}
    require(
        files['SHA256SUMS']
        == ''.join(f'{sums[name]}  {name}\n' for name in NAMES if name != 'SHA256SUMS').encode()
    )
    return {'target': 'x86_64-linux', 'sha256': sha256(data).hexdigest(), 'members': sums}, files


def check_linkage(path, runtime):
    # readelf inspects data only. Do not execute the loader or use ldd.
    text = subprocess.check_output(
        ['readelf', '-Wld', path], text=True, env={'PATH': os.environ['PATH'], 'LC_ALL': 'C'}
    )
    libc = runtime['glibc'] + '/lib'
    gcc = runtime['libgcc'] + '/lib'
    require(
        re.findall(r'Requesting program interpreter: ([^\]]+)', text)
        == [libc + '/ld-linux-x86-64.so.2']
    )
    require(re.findall(r'\((?:RUNPATH|RPATH)\).*?\[([^\]]+)\]', text) == [libc + ':' + gcc])
    require(
        '(RPATH)' not in text
        and re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', text)
        == ['libgcc_s.so.1', 'libm.so.6', 'libc.so.6', 'ld-linux-x86-64.so.2']
    )


def stage(actual, files, approved, runtime, out):
    require(actual == approved)
    out.mkdir()
    for name in NAMES:
        dest = out / name  # from the allowlist, not the archive
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open('xb') as stream:
            stream.write(files[name])
        if name in PROGRAMS:
            check_linkage(dest, runtime)
        dest.chmod(0o755 if name in PROGRAMS else 0o644)


def main(args):
    match args:
        case ['inventory', path]:
            record, _ = inventory(regular(path)[0])
            print(json.dumps(record, sort_keys=True, indent=2))
        case ['compare', a, b]:
            left, one = regular(a)
            right, two = regular(b)
            require(one != two)
            first, _ = inventory(left)
            second, _ = inventory(right)
            for name in ['sha256', *NAMES]:
                x, y = (
                    (first['sha256'], second['sha256'])
                    if name == 'sha256'
                    else (first['members'][name], second['members'][name])
                )
                print(x, y, name)
            require(first == second and left == right)
        case ['stage', path, dest]:
            stage(
                *inventory(regular(path)[0]),
                json.loads(os.environ['approved']),
                json.loads(os.environ['runtime']),
                Path(dest),
            )
        case _:
            raise ValueError('expected inventory FILE or compare FILE FILE')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        OverflowError,
        subprocess.SubprocessError,
    ):
        sys.exit('invalid or inconsistent local artifact')
