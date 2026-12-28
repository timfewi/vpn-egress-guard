"""Bind both guest SSH listeners to the running service's main process."""

import json
import os
from pathlib import Path
import subprocess
import sys

if __name__ == '__main__':
    if (
        len(sys.argv) != 2
        or not Path('/run/lab-wire').is_file()
        or not Path(__file__).samefile('/etc/lab/listener.py')
    ):
        sys.exit('disposable guest only')
    sys.path.insert(0, '/etc/lab')  # Nix installs the scripts as separate symlinks.

from adapter import fields, integer, require, unique


SLICES = ('vpnrecovery.slice', 'system.slice')
TABLES = {'tcp': '00000000:0016', 'tcp6': '0' * 32 + ':0016'}


def check(proof, slice_name, expected_exe):
    require(slice_name in SLICES)
    require(
        type(expected_exe) is str
        and len(expected_exe) <= 1024
        and expected_exe.isascii()
        and expected_exe.isprintable()
        and expected_exe.startswith('/')
        and expected_exe.endswith('/sshd')
        and not set(expected_exe.split('/')[1:]) & {'', '.', '..'}
    )
    fields(proof, 'pid', 'start', 'exe', 'uids', 'slice', 'group', 'cgroup', 'tcp', 'tcp6')
    integer(proof['pid'], 2, 4194304)
    integer(proof['start'], 1)
    require(proof['exe'] == expected_exe and proof['slice'] == slice_name)
    group = f'/{slice_name}/sshd.service'
    require(proof['group'] == group and proof['cgroup'] == '0::' + group)
    require(type(proof['uids']) is list and len(proof['uids']) == 4)
    for uid in proof['uids']:
        integer(uid, 0, 0)
    for table, local in TABLES.items():
        row = proof[table]
        fields(row, 'local', 'state', 'uid', 'inode', 'owner')
        require(row['local'] == local and row['state'] == '0A')
        integer(row['uid'], 0, 0)
        integer(row['inode'], 1, 2**64 - 1)
        require(integer(row['owner']) == proof['pid'])
    require(proof['tcp']['inode'] != proof['tcp6']['inode'])


def listening(lines, pid, targets):
    # /proc/net/tcp{,6}: established sessions also have local port 22.
    found = None
    for line in lines:
        columns = line.split()
        require(len(columns) >= 10)
        local, state = columns[1], columns[3]
        if state == '0A' and local.endswith(':0016'):
            inode = int(columns[9])
            require(found is None and f'socket:[{inode}]' in targets)
            found = dict(local=local, state=state, uid=int(columns[7]), inode=inode, owner=pid)
    require(found is not None)
    return found


def service():
    keys = 'MainPID,Slice,ControlGroup,ActiveState,SubState,Id'
    output = subprocess.check_output(
        ['systemctl', 'show', '-p', keys, 'sshd.service'], timeout=3, text=True
    )
    unit = unique([line.split('=', 1) for line in output.splitlines()])
    fields(unit, *keys.split(','))
    require(
        unit['Id'] == 'sshd.service'
        and unit['ActiveState'] == 'active'
        and unit['SubState'] == 'running'
    )
    return dict(
        pid=integer(int(unit['MainPID']), 2, 4194304),
        slice=unit['Slice'],
        group=unit['ControlGroup'],
    )


def identity(proc):
    # Field 22, counting from state after the final ')' of comm.
    start = int((proc / 'stat').read_text().rsplit(')', 1)[1].split()[19])
    status = (proc / 'status').read_text().splitlines()
    (uid,) = [line.split()[1:] for line in status if line.startswith('Uid:')]
    (group,) = (proc / 'cgroup').read_text().splitlines()
    return dict(start=start, uids=list(map(int, uid)), cgroup=group, exe=os.readlink(proc / 'exe'))


def collect(slice_name):
    require(slice_name in SLICES)
    expected = Path('/etc/lab/sshd-path').read_text().removesuffix('\n')
    unit = service()
    proc = Path('/proc') / str(unit['pid'])
    process = identity(proc)
    require((proc / 'exe').samefile(expected))
    proof = unit | process
    targets = {os.readlink(fd) for fd in (proc / 'fd').iterdir()}
    for table in TABLES:
        with (Path('/proc/net') / table).open() as stream:
            stream.readline()  # header
            proof[table] = listening(stream, unit['pid'], targets)
    require(identity(proc) == process and service() == unit)
    check(proof, slice_name, expected)
    return proof


if __name__ == '__main__':
    try:
        result = json.dumps(collect(sys.argv[1]), sort_keys=True)
        require(len(result) < 4096)
    except (ValueError, OSError, IndexError, subprocess.SubprocessError):
        sys.exit('invalid SSH listener')
    print(result)
