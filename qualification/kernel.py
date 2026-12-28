"""Exclusive disposable kernel experiment, never controller authorization."""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

import adapter
import budget
import capture
from traffic import endpoint
from wire import APP, LAN, routes, setup


FLUSH = 'flush set inet vpn_guard lease\n'


def now():
    return capture.clock()[0]


class Experiment:
    def __init__(self, mode, trace, policy):
        self.trace = trace
        self.policy = policy
        self.nft = capture.Nft()
        self.grant = None
        self.readings = []
        print(mode, file=trace, flush=True)

    def observe(self, phase, monitor, seconds=None, oldest=None, flush=False):
        self.nft.begin_bracket(phase == 'install' or flush)
        start = capture.clock()
        lease = None
        if phase in ('install', 'audit', 'stale'):
            if phase == 'install':
                adapter.require(self.grant is None and type(seconds) is int and seconds in (3, 8))
                index = socket.if_nametoindex('tailscale0')
                self.grant = dict(
                    index=index, seconds=seconds, submitted=start, oldest=oldest or start
                )
            lease = self.grant.copy()
            index = lease['index']
            lease['pre'] = capture.identity(index, phase == 'stale')
            adapter.require(capture.quiet(monitor))
            if phase == 'install':
                adapter.require(adapter.elapsed(lease['oldest'], start) + seconds * 1000 <= 8000)
                adapter.require(adapter.elapsed(start, capture.clock()) < 2000)
                self.nft.batch(
                    f'add element inet vpn_guard lease {{ {index} timeout {seconds}s }}\n'
                )
        if flush:
            self.nft.batch(FLUSH)
        before = self.nft.listing(False)
        listing = self.nft.listing(True)
        after = self.nft.listing(False)
        self.nft.finish_bracket()
        if lease:
            lease['post'] = capture.identity(index, phase == 'stale')
        record = dict(
            phase=phase,
            lease=lease,
            start=start,
            before=before,
            listing=listing,
            after=after,
            continuity=capture.quiet(monitor),
            end=capture.clock(),
        )
        print(json.dumps(record), file=self.trace, flush=True)
        previous = self.readings[-1][1] if self.readings else None
        reading = adapter.check(record, self.policy, previous)
        finish = capture.clock()
        adapter.elapsed(reading.end, finish)
        adapter.require(capture.quiet(monitor) and adapter.elapsed(start, finish) < 2000)
        self.readings.append((phase, reading))

    def close(self):
        # Try the close even on loss of the observer, but never report an
        # unconfirmed result. Nft refuses further work if reap is uncertain.
        self.nft.finish_bracket()
        try:
            monitor = capture.links()
        except OSError:
            self.nft.batch(FLUSH)
            raise
        with monitor:
            self.observe('closed', monitor, flush=True)


def echo(sock, token):
    try:
        sock.sendall(token)
        reply = sock.recv(128)
    except (TimeoutError, PermissionError):
        return False
    assert token == reply
    return True


def expiry(exp, monitor):
    oldest = capture.clock()
    start = oldest[0]
    wall_start = time.time_ns() // 1_000_000
    # Deliberately submit late. This measures a relative kernel timer, not
    # the controller's oldest provider observation or scheduling overhead.
    time.sleep(1.1)
    exp.observe('install', monitor, seconds=3, oldest=oldest)
    submitted = exp.grant['submitted'][0]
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
    exp.nft.batch('flush set inet vpn_guard lease\nflush set inet vpn_guard absent\n', False)
    exp.observe('audit', monitor)
    assert all(echo(s, b'still-live') for s in sockets)
    last = now()
    detected = None
    while now() - start < 8000:
        if not echo(sockets[0], b'established'):
            detected = now()
            break
        last = now()
        time.sleep(0.035)
    assert detected is not None
    exp.observe('closed', monitor)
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
    Path('/run/lab-timing').write_text(
        json.dumps(
            dict(
                oldest_ms=start,
                wall_ms=wall_start,
                submission_ms=submitted,
                effective_by_ms=effective,
                last_echo_ms=last,
                detected_ms=detected,
                confirmed_ms=confirmed,
            )
        )
    )


def changes(exp, monitor):
    exp.observe('install', monitor, seconds=8)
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
    exp.observe('audit', monitor)
    # Deliberately invalidate the old identity. A fresh event interval can
    # witness an unresolved decimal index, never continuity of the live grant.
    setup('recreate', Path('/run/lab-wire').read_text())
    with capture.links() as replacement:
        exp.observe('stale', replacement)
        for i, addr in enumerate(APP):
            with endpoint(addr, 'udp') as sock:
                sock.bind(('::' if i else '0.0.0.0', 43104 + i))
                sock.settimeout(0.25)
                sock.connect((addr, 8443))
                assert not echo(sock, b'wrong-index')
        exp.observe('stale', replacement)


def inactive():
    adapter.require(Path('/run/lab-wire').is_file())
    for name in (
        'vpn-egress-guard.socket',
        'vpn-egress-guard.service',
        'vpn-egress-guard-worker.service',
    ):
        state = subprocess.check_output(
            ['systemctl', 'show', '-p', 'ActiveState', '--value', name], text=True, timeout=2
        ).strip()
        adapter.require(state == 'inactive')


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def environment():
    # Compare running system paths, not package names from the environment.
    tools = {
        name: str(Path('/run/current-system/sw/bin', name).resolve(strict=True))
        for name in ('nft', 'sshd', 'systemctl', 'vpn-egress-guard-init')
    }
    tools['kernel'] = os.uname().release
    adapter.exact(tools, adapter.decode(Path('/etc/lab/tools.json').read_bytes()))
    slices = {}
    for name, service in [('vpntransport.slice', 'tailscaled'), ('vpnrecovery.slice', 'sshd')]:
        cgroup = Path('/sys/fs/cgroup', name)
        pid = int(
            subprocess.check_output(
                [tools['systemctl'], 'show', '-p', 'MainPID', '--value', service + '.service'],
                timeout=2,
            )
        )
        adapter.integer(pid, 2, 4194304)
        group = Path(f'/proc/{pid}/cgroup').read_text().strip()
        adapter.require(group == f'0::/{name}/{service}.service')
        adapter.require(
            str(pid) in (cgroup / (service + '.service') / 'cgroup.procs').read_text().split()
        )
        if service == 'sshd':
            adapter.require(os.readlink(f'/proc/{pid}/exe') == tools['sshd'])
        slices[name] = dict(group=group, pid=pid, inode=cgroup.stat().st_ino)
    return dict(tools=tools, slices=slices, boot=boot_id())


def initialize(links):
    # Only the disposable lab. Use the installed guard's actual initialize
    # path: its own flock, verified total drop, then verified closed table.
    # A private mount supplies the synthetic count for this invocation only.
    # Do not change the installed links, units or manager credential.
    inactive()
    with tempfile.TemporaryDirectory(dir='/run', prefix='lab-wiring-') as directory:
        Path(directory, 'links').write_text(json.dumps(links, separators=(',', ':')))
        subprocess.run(
            [
                '/run/current-system/sw/bin/systemd-run',
                '--quiet',
                '--wait',
                '--pipe',
                '--collect',
                '--property=RuntimeMaxSec=8',
                '--property=NoNewPrivileges=yes',
                '--property=CapabilityBoundingSet=CAP_NET_ADMIN',
                '--property=TemporaryFileSystem=/run/credentials',
                f'--property=BindReadOnlyPaths={directory}:/run/credentials/vpn-egress-guard-init.service',
                '/run/current-system/sw/bin/vpn-egress-guard-init',
                'initialize',
            ],
            timeout=10,
            check=True,
        )


def measure(nft, monitor, policy, count):
    calls = []
    nft.begin_bracket(True)
    start = capture.clock_ns()

    def timed(name, fn, argument):
        begin = capture.clock_ns()
        result = fn(argument)
        end = capture.clock_ns()
        calls.append(dict(name=name, start=begin, end=end))
        # Do not continue the experiment on a missed helper or aggregate
        # deadline, even when the helper eventually returned successfully.
        budget.span(begin, end, 150)
        budget.span(start, end, 600)
        if name != 'close':
            budget.span(calls[1]['start'], end, 450)
        return result

    adapter.require(capture.quiet(monitor))
    timed('close', nft.batch, FLUSH)
    before = timed('before', nft.listing, False)
    listing = timed('listing', nft.listing, True)
    after = timed('after', nft.listing, False)
    nft.finish_bracket()
    record = dict(
        phase='closed',
        lease=None,
        start=[t // budget.MS for t in start],
        before=before,
        listing=listing,
        after=after,
        continuity=capture.quiet(monitor),
        end=capture.clock(),
    )
    reading = adapter.check(record, policy)
    adapter.require(not any(reading.observations) and capture.quiet(monitor))
    sample = dict(count=count, calls=calls, start=start, end=capture.clock_ns(), record=record)
    budget.timing(sample)
    return sample


def sizes(fixture, nonce):
    import fcntl

    inactive()
    installed = adapter.decode(Path('/etc/vpn-egress-guard/links.json').read_bytes())
    adapter.exact(installed, fixture['links'])
    identity = environment()
    samples = []
    for count in budget.COUNTS:
        links, policy = budget.scaled(fixture, count)
        initialize(links)
        inactive()
        with open('/run/vpn-guard.writer', 'rb') as fence, capture.links() as monitor:
            fcntl.flock(fence, fcntl.LOCK_EX | fcntl.LOCK_NB)
            adapter.exact(environment(), identity)
            samples.append(measure(capture.Nft(fence), monitor, policy, count))
            adapter.exact(environment(), identity)
    # On error never advance to another writer or restart services. The
    # experiment fails, and the isolated guests are stopped by the driver.
    budget.check(samples, fixture)
    initialize(installed)
    adapter.exact(environment(), identity)
    with tempfile.NamedTemporaryFile(
        mode='w', dir='/run', prefix='lab-cost-', delete=False
    ) as trace:
        json.dump(dict(nonce=nonce, samples=samples, **identity), trace)
    print(Path(trace.name).name)


def ssh_observation(mode, token, policy):
    # Never synthesize a key. The only possible source is the incoming SYN.
    with tempfile.NamedTemporaryFile(
        mode='w', dir='/run', prefix='lab-ssh-', delete=False
    ) as trace:
        exp = Experiment(json.dumps(dict(token=token, boot=boot_id())), trace, policy)
        with capture.links() as monitor:
            exp.observe('closed', monitor)
            if mode == 'witness':
                time.sleep(2.1)
                exp.observe('closed', monitor)
    print(Path(trace.name).name)


def kernel(mode, exp):
    import fcntl

    if mode in ('closed', 'boot'):
        with capture.links() as monitor:
            exp.observe(mode, monitor)
        return
    inactive()
    with open('/run/vpn-guard.writer', 'rb') as fence, capture.links() as monitor:
        fcntl.flock(fence, fcntl.LOCK_EX | fcntl.LOCK_NB)
        exp.nft = capture.Nft(fence)
        exp.observe('closed', monitor)
        try:
            if mode == 'expiry':
                expiry(exp, monitor)
            elif mode == 'changes':
                changes(exp, monitor)
            elif mode == 'window':
                exp.observe('install', monitor, seconds=8)
                Path('/run/lab-window').touch()
                while not Path('/run/lab-finish').exists():
                    adapter.require(now() - exp.grant['submitted'][0] < 8000)
                    exp.observe('audit', monitor)
                    time.sleep(0.05)
                exp.observe('audit', monitor)
            else:
                raise ValueError('unknown experiment')
        finally:
            exp.close()


if __name__ == '__main__':
    adapter.require(
        __debug__
        and Path('/etc/lab/kernel.py').samefile(__file__)
        and Path('/run/current-system').is_dir()
    )
    mode, *args = sys.argv[1:]
    fixture = adapter.decode(Path('/etc/lab/expected.json').read_bytes())
    policy = fixture['image']['nftables']
    if mode in ('witness', 'empty', 'budget'):
        (token,) = args
        adapter.require(Path('/run/lab-wire').is_file() and re.fullmatch('[a-z0-9-]{1,96}', token))
        if mode == 'budget':
            sizes(fixture, token)
        else:
            ssh_observation(mode, token, policy)
        sys.exit(0)
    adapter.require(not args and mode in adapter.PHASES)
    # Guest-private 0600 file, not stdout, the journal or a product input.
    with tempfile.NamedTemporaryFile(
        mode='w', dir='/run', prefix='lab-pair-', delete=False
    ) as trace:
        exp = Experiment(mode, trace, policy)
        kernel(mode, exp)
        adapter.complete(mode, exp.readings)
    if mode == 'window':
        Path('/run/lab-ok').touch()
