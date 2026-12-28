"""Exclusive disposable kernel experiment, never controller authorization."""

import fcntl
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from traffic import endpoint
from wire import APP, LAN, run, routes, setup


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def image():
    data = subprocess.check_output(['nft', '-ajn', 'list', 'table', 'inet', 'vpn_guard'], timeout=2)
    rows = json.loads(data)['nftables']
    lease, = [r['set'] for r in rows if 'set' in r]
    assert lease['name'] == 'lease' and lease['flags'] == ['timeout']
    entries = lease.pop('elem', [])
    return rows, entries


def batch(text, success=True):
    out = subprocess.run(['nft', '-f', '-'], input=text.encode(), timeout=2)
    assert (out.returncode == 0) == success


def grant(index, seconds):
    batch(f'add element inet vpn_guard lease {{ {index} timeout {seconds}s }}\n')
    _, entries = image()
    element, = entries
    row = element['elem']
    assert row['val'] == index and row['timeout'] in (seconds, seconds * 1000)
    assert 0 < row['expires'] <= row['timeout']
    print('observed timer', row['timeout'], row['expires'], flush=True)


def echo(sock, token):
    try:
        sock.sendall(token)
        reply = sock.recv(128)
    except (TimeoutError, PermissionError):
        return False
    assert token == reply
    return True


def expiry(base, index):
    start = now()
    wall_start = time.time_ns() // 1_000_000
    # Deliberately submit late. This measures a relative kernel timer, not
    # the controller's oldest provider observation or scheduling overhead.
    time.sleep(1.1)
    submitted = now()
    grant(index, 3)
    effective = now()
    assert effective - submitted < 2000
    sockets = []
    for i, addr in enumerate(APP):
        for protocol in ('tcp', 'udp'):
            sock = endpoint(addr, protocol)
            sock.settimeout(0.18)
            sock.bind(('::' if i else '0.0.0.0', 43000 + len(sockets)))
            sock.connect((addr, 8443))
            assert echo(sock, b'positive')
            sockets.append(sock)
    # A rejected transaction cannot count as close. The live element and
    # successful traffic after that rejection are both required evidence.
    batch('flush set inet vpn_guard lease\nflush set inet vpn_guard absent\n', False)
    assert image()[1] and all(echo(s, b'still-live') for s in sockets)
    last = now()
    detected = None
    while now() - start < 8000:
        if not echo(sockets[0], b'established'):
            detected = now()
            break
        last = now()
        time.sleep(0.035)
    assert detected is not None
    assert image() == (base, [])
    confirmed = now()
    assert start < submitted <= effective <= last <= detected <= confirmed <= start + 10000
    assert 2700 <= last - submitted and confirmed - effective < 4000
    while now() - start <= 10200:
        for sock in sockets:
            assert not echo(sock, b'after-expiry')
        time.sleep(0.08)
    for sock in sockets:
        sock.close()
    elapsed = now() - start
    assert abs(time.time_ns() // 1_000_000 - wall_start - elapsed) <= 5
    Path('/run/lab-timing').write_text(json.dumps(dict(
        oldest_ms=start, wall_ms=wall_start, submission_ms=submitted, effective_by_ms=effective,
        last_echo_ms=last, detected_ms=detected, confirmed_ms=confirmed)))


def changes(index):
    grant(index, 8)
    for i, addr in enumerate(APP):
        with endpoint(addr, 'udp') as sock:
            sock.bind(('::' if i else '0.0.0.0', 43100 + i))
            sock.settimeout(0.25)
            sock.connect((addr, 8443))
            assert echo(sock, b'initial')
    routes('uplink0', APP, LAN)
    for i, addr in enumerate(APP):
        with endpoint(addr, 'udp') as sock:
            sock.bind(('::' if i else '0.0.0.0', 43102 + i))
            sock.settimeout(0.25)
            sock.connect((addr, 8443))
            assert not echo(sock, b'wrong-route')
    setup('recreate', Path('/run/lab-wire').read_text())
    assert image()[1], 'stale-index test missed active window'
    for i, addr in enumerate(APP):
        with endpoint(addr, 'udp') as sock:
            sock.bind(('::' if i else '0.0.0.0', 43104 + i))
            sock.settimeout(0.25)
            sock.connect((addr, 8443))
            assert not echo(sock, b'wrong-index')
    assert image()[1]


def kernel(mode):
    for name in ('vpn-controller.socket', 'vpn-controller.service', 'vpn-controller-worker.service'):
        assert subprocess.check_output(['systemctl', 'show', '-p', 'ActiveState', '--value', name],
                                       text=True, timeout=2).strip() == 'inactive'
    with open('/run/vpn-guard.writer', 'rb') as fence:
        fcntl.flock(fence, fcntl.LOCK_EX | fcntl.LOCK_NB)
        base, entries = image()
        assert not entries and len([r for r in base if 'rule' in r]) == 27
        index = socket.if_nametoindex('tailscale0')
        try:
            if mode == 'expiry':
                expiry(base, index)
            elif mode == 'changes':
                changes(index)
            elif mode == 'window':
                grant(index, 8)
                run('touch /run/lab-window')
                while not Path('/run/lab-finish').exists() and image()[1]:
                    time.sleep(0.05)
                assert image()[1], 'active control ran beyond the timed window'
            else:
                raise ValueError('unknown experiment')
        finally:
            batch('flush set inet vpn_guard lease\n')
            assert image() == (base, [])
        if mode == 'window':
            Path('/run/lab-ok').touch()


if __name__ == '__main__':
    assert Path('/etc/lab/kernel.py').is_file() and Path('/run/lab-wire').is_file()
    kernel(sys.argv[1])
