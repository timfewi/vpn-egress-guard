"""Cause a bounded route burst while the lab worker cannot read its socket."""

import os
from pathlib import Path
import subprocess
import sys


pid = int(sys.argv[1])
proc = Path('/proc') / str(pid)
assert Path('/etc/lab/loss.py').is_file() and os.stat(proc).st_uid == 39802
assert 'T (stopped)' in (proc / 'status').read_text()
sockets = {os.readlink(fd) for fd in (proc / 'fd').iterdir()}


def drops():
    counts = []
    for line in Path('/proc/net/netlink').read_text().splitlines()[1:]:
        row = line.split()
        if row[1] == '0' and int(row[3], 16) and f'socket:[{row[-1]}]' in sockets:
            counts.append(int(row[-2]))
    assert counts
    return sum(counts)


initial = drops()
for _ in range(8):
    batch = 'route add blackhole 192.0.2.200/32\nroute del blackhole 192.0.2.200/32\n' * 1024
    subprocess.run(['ip', '-batch', '-'], input=batch.encode(), check=True, timeout=3)
    if drops() > initial:
        break
assert drops() > initial
print('observed netlink drops:', drops() - initial)
