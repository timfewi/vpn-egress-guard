"""Run the shipped controller unit on Debian and look up names while closed.

A lookup loop replaces the daemon. Everything else in the unit stays, and the
filter is the one that the product renders. No tunnel, provider or Internet.
"""

import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

LAB = Path('/lab')
UNITS = Path('/etc/systemd/system')
CONTROL = 'vpn-egress-guard.service'
RESULTS = Path('/var/lib/vpn-egress-guard/lookups')
RESOLVER = '100.100.100.100'
SELF = f'/usr/bin/python3 -IB {LAB}/guest.py'


def run(*command, check=True):
    done = subprocess.run(command, capture_output=True, check=False, text=True, timeout=30)
    if check and done.returncode:
        raise RuntimeError(f'{command}: {done.stderr.strip()}')
    return done.returncode == 0


def lookup():
    # A fresh name defeats the cache, a fresh process any remembered failure.
    try:
        return run('getent', 'ahostsv4', f'{uuid4().hex}.probe.test', check=False)
    except subprocess.TimeoutExpired:
        return False


def probe():
    with RESULTS.open('w', buffering=1) as stream:
        while True:
            print('passed' if lookup() else 'failed', file=stream)
            time.sleep(0.1)


def serve():
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind((RESOLVER, 53))
    while True:
        query, client = server.recvfrom(512)
        end = query.index(b'\0', 12) + 5
        kind = struct.unpack('!H', query[end - 4 : end - 2])[0]
        record = b'\xc0\x0c' + struct.pack('!HHIH4B', 1, 1, 1, 4, 1, 1, 1, 1)
        answer = record if kind == 1 else b''
        header = query[:2] + struct.pack('!5H', 0x8180, 1, bool(answer), 0, 0)
        server.sendto(header + query[12:end] + answer, client)


def observe(seconds=2):
    """Results of the running unit, without a lookup that began earlier."""
    skip = len(RESULTS.read_text().splitlines()) + 1
    time.sleep(seconds)
    return RESULTS.read_text().splitlines()[skip:]


def report(label, passed, detail=''):
    print('ok  ' if passed else 'FAIL', label, detail, flush=True)
    return passed


def expect(label, wanted):
    seen = observe()
    good = len(seen) >= 3 and set(seen) == {wanted}
    return report(label, good, f'({len(seen)} lookups, {seen.count("passed")} passed)')


def until(condition):
    deadline = time.monotonic() + 15
    while not condition():
        if time.monotonic() > deadline:
            raise RuntimeError('lab did not become ready')
        time.sleep(0.1)


def override(name, *lines):
    folder = UNITS / f'{CONTROL}.d'
    folder.mkdir(exist_ok=True)
    (folder / name).write_text('\n'.join(['[Service]', *lines, '']))
    run('systemctl', 'daemon-reload')


def restart():
    RESULTS.unlink(missing_ok=True)
    run('systemctl', 'restart', CONTROL)
    until(lambda: RESULTS.exists() and RESULTS.read_text())


def prepare():
    for group in ['vpnegress', 'vpnwriter', 'vpncontrol']:
        run('groupadd', '--system', group)
    run('useradd', '--uid', '39801', '--gid', 'vpnegress', '--no-create-home', 'vpnegress')
    Path('/etc/resolv.conf').write_text(f'nameserver {RESOLVER}\n')
    for source in (LAB / 'systemd').iterdir():
        if source.is_file():
            shutil.copyfile(source, UNITS / source.name)
    stub = '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
    for name in ['vpn-egress-guard-init', 'vpn-egress-guard-worker', 'tailscaled']:
        (UNITS / f'{name}.service').write_text(stub)
    (UNITS / 'vpnmanager.slice').write_text('[Slice]\n')
    (UNITS / 'resolver.service').write_text(
        f'[Service]\nNetworkNamespacePath=/run/netns/exit\nExecStart={SELF} serve\n'
    )
    override('lab.conf', 'ExecStart=', f'ExecStart={SELF} probe')
    for command in [
        'ip netns add exit',
        'ip link add tailscale0 type veth peer name far netns exit',
        'ip addr add 100.64.1.2/32 dev tailscale0',
        'ip link set tailscale0 up',
        f'ip route add {RESOLVER}/32 dev tailscale0',
        'ip -n exit link set lo up',
        'ip -n exit link set far up',
        f'ip -n exit addr add {RESOLVER}/32 dev far',
        'ip -n exit route add 100.64.1.2/32 dev far',
        'systemctl start resolver vpntransport.slice vpnmanager.slice',
        'systemctl restart nscd',
    ]:
        run(*command.split())
    until(lookup)
    run('nft', '-f', str(LAB / 'policy.nft'))


def scenarios():
    yield report('closed: another account cannot look up names', not lookup())
    restart()
    yield expect('closed: the controller unit looks up names', 'passed')
    run('systemctl', 'restart', 'nscd')
    yield expect('closed: also after nscd restarted', 'passed')
    run('systemctl', 'kill', '--signal=KILL', 'nscd')
    run('systemctl', 'restart', 'nscd')
    yield expect('closed: also after nscd crashed', 'passed')

    # Without this failure the lab would not notice a missing fix.
    override('unmasked.conf', 'TemporaryFileSystem=', 'BindPaths=')
    restart()
    yield expect('control: the same unit with nscd visible fails', 'failed')

    run('nft', 'add element inet vpn_guard lease { tailscale0 timeout 60s }')
    yield report('open: another account can look up names', lookup())


def main():
    try:
        prepare()
        passed = all(list(scenarios()))
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        passed = report('lab', False, str(error))
        subprocess.run(['journalctl', '-b', '-n', '60', '--no-pager'], check=False, timeout=30)
    print('RESULT', 'passed' if passed else 'failed', flush=True)


if __name__ == '__main__':
    {'probe': probe, 'serve': serve}.get(sys.argv[-1], main)()
