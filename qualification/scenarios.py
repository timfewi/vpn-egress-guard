"""NixOS test driver. All traffic and mutations stay on disposable guests."""

from datetime import timedelta
from importlib import import_module
import json
from pathlib import Path
import secrets
from shlex import join, quote
import sys
import time


# Read the exact same independent checks as the offline suite. These paths
# come from the pinned test definition, never a guest or recorded input.
sys.path.insert(0, lab_library)
checks = import_module('recovery')
decode = import_module('adapter').decode
fixture = decode(Path(lab_fixture).read_bytes())
nonce = secrets.token_hex(16)
runs = []


LIMIT = timedelta(seconds=30)
BOOT = timedelta(seconds=120)
CONTROL = 'vpn-egress-guard.service'
WORKER = 'vpn-egress-guard-worker.service'
SOCKET = 'vpn-egress-guard.socket'
GUARD = 'vpn-egress-guard-init.service'
BASE = 'vpn-egress-guard-base.service'
PRODUCERS = ('systemd-networkd.service', 'tailscaled.service', 'sshd.service')
FAMILIES = [
    (
        '9.9.9.10',
        '100.100.100.100',
        '9.9.9.9',
        '8.8.4.4',
        '192.0.2.1',
        '100.64.1.3',
        '100.64.1.1',
        '100.64.1.2',
    ),
    (
        '2606:4700:4700::1112',
        'fd7a:115c:a1e0::53',
        '2606:4700:4700::1111',
        '2606:4700::4',
        '2001:db8:1::1',
        'fd7a:115c:a1e0::3',
        'fd7a:115c:a1e0::1',
        'fd7a:115c:a1e0::2',
    ),
]
APP = 'setpriv --reuid=65534 --regid=65534 --clear-groups '
VERIFIER = 'setpriv --reuid=39801 --regid=39801 --clear-groups '
RUN = 'systemd-run --quiet --setenv=PATH=/run/current-system/sw/bin --setenv=PYTHONPATH=/etc/lab '
TRANSPORT = RUN + '--wait --pipe --collect --slice=vpntransport.slice '
INJECT = 'ip netns exec injector '
PYTHON = '/run/current-system/sw/bin/python3 -B '
KERNEL = PYTHON + '/etc/lab/kernel.py '
ports = iter(range(22000, 25000))


def sh(node, command):
    return node.succeed(command, timeout=LIMIT).strip()


def pid(node, unit):
    value = int(sh(node, f'systemctl show {unit} -p MainPID --value'))
    assert value > 1
    return value


def image(node, boot_only=False):
    # Read-only even with the worker running. Require the complete lab policy
    # or the unconditional boot barrier, not a count from a single listing.
    sh(node, 'PYTHONPATH=/etc/lab ' + KERNEL + ('boot' if boot_only else 'closed'))


def retain_pairs(node, phase):
    # Like the pcaps, only from synthetic guests to the private test output.
    files = sh(node, 'cd /run && printf "%s\\n" lab-pair-*').splitlines()
    assert files
    for name in files:
        assert name.startswith('lab-pair-') and name[9:].replace('_', '').isalnum()
        node.copy_from_machine('/run/' + name, f'synthetic-{phase}-{name}')


def locked(node):
    node.wait_until_succeeds('test "$(vpnctl status)" = locked', timeout=LIMIT)
    image(node)
    assert json.loads(sh(node, 'vpnctl status --export')) == {'state': 'locked'}
    sh(node, 'test ! -e /var/lib/vpn-egress-guard/intent.json')


def boot(node, package, missing=False):
    node.start()
    node.wait_for_unit(GUARD, timeout=BOOT)
    for unit in (BASE, *PRODUCERS, WORKER, SOCKET):
        node.wait_for_unit(unit, timeout=BOOT)
    times = [
        int(sh(node, f'systemctl show {u} -p ActiveEnterTimestampMonotonic --value'))
        for u in (BASE, GUARD, *PRODUCERS, WORKER)
    ]
    assert 0 < times[0] <= times[1] <= min(times[2:])
    for unit in PRODUCERS:
        for field in ('Requires', 'After'):
            assert GUARD in sh(node, f'systemctl show {unit} -p {field} --value').split()
    sh(node, f'cd {package} && sha256sum --strict -c SHA256SUMS')
    for binary in ('vpn-egress-guard-init', 'vpn-egress-guard-daemon', 'vpnctl'):
        sh(node, f'test "$(readlink -e $(command -v {binary}))" = {package}/bin/{binary}')
    sh(node, 'test ! -S /run/tailscale/tailscaled.sock')
    image(node)
    if missing:
        node.fail('systemctl start vpn-egress-guard.service', timeout=LIMIT)
        node.fail('vpnctl verify', timeout=LIMIT)
        image(node)
        return
    locked(node)
    for unit, uid, caps in [(CONTROL, 39801, 0), (WORKER, 39802, 0x1000)]:
        proc = pid(node, unit)
        assert sh(node, f'readlink /proc/{proc}/exe') == package + '/bin/vpn-egress-guard-daemon'
        status = dict(
            line.split(':', 1) for line in sh(node, f'cat /proc/{proc}/status').splitlines()
        )
        assert set(map(int, status['Uid'].split())) == {uid}
        assert int(status['CapEff'], 16) == int(status['CapBnd'], 16) == caps
        assert int(status['NoNewPrivs']) == 1
    sh(
        node,
        f'nsenter -m -t {pid(node, WORKER)} -- cmp /run/credentials/{WORKER}/links '
        '/etc/vpn-egress-guard/links.json',
    )
    node.fail('flock -n /run/vpn-guard.writer true', timeout=LIMIT)
    assert sh(node, 'runuser -u vpnobserver -- vpnctl status') == 'locked'
    node.fail('runuser -u vpnobserver -- vpnctl lock', timeout=LIMIT)
    node.fail('vpnctl verify', timeout=LIMIT)
    assert sh(node, 'runuser -u vpnoperator -- vpnctl lock') == 'ok'
    locked(node)


def mac(node, interface):
    return sh(node, f'cat /sys/class/net/{interface}/address')


def wire(node, role, first=False):
    remote = mac(node, 'labwire0')
    if first:
        sh(peer, f'python3 /etc/lab/wire.py peer {remote}')
    else:
        sh(peer, f'python3 /etc/lab/wire.py remap {remote}')
    other = mac(peer, 'labwire0')
    sh(node, f'python3 /etc/lab/wire.py {role} {other}')
    # The injection link is outside the physical ND exception.
    sender = sh(peer, 'ip netns exec injector cat /sys/class/net/injector0/address')
    for addr in ('198.51.100.2', '2001:db8:3::2'):
        sh(node, f'ip neigh replace {addr} lladdr {sender} nud permanent dev injector0')
    for addr in ('198.51.100.1', '2001:db8:3::1'):
        sh(
            peer,
            f'ip -n injector neigh replace {addr} lladdr {mac(node, "injector0")} '
            'nud permanent dev injector0',
        )
    node.wait_until_succeeds('! ip -6 addr show dev uplink0 | grep -q tentative', timeout=LIMIT)


def capture(node, tag, link='any', ssh=False):
    only = "'tcp port 22'" if ssh else ''
    sh(
        node,
        f'tcpdump --immediate-mode -Z root -i {link} -nn -U -s 160 -w /run/{tag}.pcap '
        f'{only} >/run/{tag}.log 2>&1 </dev/null & echo $! > /run/{tag}.pid',
    )
    node.wait_until_succeeds(f'grep -q "listening on" /run/{tag}.log', timeout=LIMIT)


def finish(node, tag):
    sh(node, f'kill -INT $(cat /run/{tag}.pid)')
    node.wait_until_succeeds(f'grep -q "packets dropped by kernel" /run/{tag}.log', timeout=LIMIT)
    sh(node, f'grep -q "^0 packets dropped by kernel" /run/{tag}.log')
    node.copy_from_machine(f'/run/{tag}.pcap', 'synthetic-' + tag)
    node.copy_from_machine(f'/run/{tag}.log', 'synthetic-' + tag)
    return node.out_dir / ('synthetic-' + tag) / (tag + '.pcap')


def observed(node, tag, expression):
    text = sh(
        node,
        f'test -s /run/{tag}.pcap && tcpdump -nn -r /run/{tag}.pcap {quote(expression)} 2>/dev/null',
    )
    return bool(text)


def probe(node, tag, target, protocol, port, role, expected):
    source = next(ports)
    command = f'{role}{PYTHON}/etc/lab/traffic.py {target} {protocol} {port} {source}'
    forwarded = role == INJECT
    result = sh(peer if forwarded else node, command)
    assert result == ('received' if expected else 'blocked'), (source, result, expected)
    expression = f'{protocol} src port {source} and dst port {port} and dst host {target}'
    time.sleep(0.08)
    remote = observed(peer, 'peer', expression)
    assert remote == expected, source
    if forwarded:
        assert observed(node, tag, 'inbound and ' + expression)
        expression = 'outbound and ' + expression
    local = observed(node, tag, expression)
    assert local == expected, source
    return dict(
        source=source,
        protocol=protocol,
        address=target,
        port=port,
        result=result,
        subject=local,
        peer=remote,
    )


def matrix(node, tag, positive):
    for app, dns, bootstrap, transport, lan, other, _, _ in FAMILIES:
        for proto in ('tcp', 'udp'):
            for dest, port in [
                (app, 8443),
                (app, 53),
                (app, 853),
                (dns, 53),
                (lan, 8443),
                (other, 8443),
                (bootstrap, 53),
            ]:
                probe(node, tag, dest, proto, port, APP, positive)
            probe(node, tag, app, proto, 8443, INJECT, positive)
            if not positive:
                probe(node, tag, dns, proto, 53, VERIFIER, True)
                probe(node, tag, bootstrap, proto, 53, TRANSPORT, True)
        for proto, port in [('tcp', 443), ('udp', 3478), ('udp', 41641)]:
            probe(node, tag, transport, proto, port, APP, positive)
            if not positive:
                probe(node, tag, transport, proto, port, TRANSPORT, True)
        probe(node, tag, app, 'tcp', 443, APP, positive)
        probe(node, tag, transport, 'tcp', 8443, APP, positive)
        if not positive:
            probe(node, tag, app, 'tcp', 443, VERIFIER, True)
            probe(node, tag, app, 'tcp', 8443, VERIFIER, False)
            probe(node, tag, transport, 'tcp', 8443, TRANSPORT, False)


def retained(node, name, prefix, tag):
    assert name.startswith(prefix) and name[len(prefix) :].replace('_', '').isalnum()
    node.copy_from_machine('/run/' + name, 'synthetic-' + tag)
    record = node.out_dir / ('synthetic-' + tag) / name
    assert 0 < record.stat().st_size <= 4 * 1024 * 1024
    return record.read_bytes()


def listener_proof(node, unit):
    return decode(sh(node, PYTHON + '/etc/lab/listener.py ' + unit))


def sample_clock(node):
    program = 'import json, capture; print(json.dumps(capture.clock()))'
    return decode(sh(node, 'PYTHONPATH=/etc/lab ' + PYTHON + '-c ' + quote(program)))


def ssh_sample(node, mode, token, tag):
    name = sh(node, 'PYTHONPATH=/etc/lab ' + KERNEL + f'{mode} {token}')
    header, *records = retained(node, name, 'lab-ssh-', tag).splitlines()
    trace = decode(header)
    assert trace.keys() == {'token', 'boot'} and trace['token'] == token
    return trace, list(map(decode, records))


def change_listener(node, wrong):
    # Only in the opt-in lab. Stop before changing Slice, then prove actual
    # socket ownership on both sides of the trial. No firewall edits.
    directory = '/run/systemd/system/sshd.service.d'
    dropin = directory + '/zz-lab-slice.conf'
    sh(node, 'systemctl stop sshd.service')
    if wrong:
        sh(
            node,
            f'mkdir -p {directory} && test ! -e {dropin} && '
            f'printf "[Service]\\nSlice=system.slice\\n" > {dropin}',
        )
    else:
        sh(node, 'rm ' + dropin)
    sh(node, 'systemctl daemon-reload && systemctl start sshd.service')


def trial(node, phase, family, kind):
    tag = f'{phase}-{family}-{kind}'
    token = nonce + '-' + tag
    unit = checks.WRONG if kind == 'wrong-slice' else checks.SLICE
    argv = checks.command(family, kind, token)
    before = listener_proof(node, unit)
    sides = {'subject': node, 'peer': peer}
    for side, machine in sides.items():
        capture(machine, tag + '-' + side, 'tailscale0', ssh=True)
    trace = None
    if phase != 'control':
        trace, baseline = ssh_sample(node, 'empty', token, tag)
        assert len(baseline) == 1
        trace.update(baseline=baseline[0], start=sample_clock(node))
    if kind == 'master':
        sh(peer, f'test ! -e /run/lab-ssh-{family}')
        sh(peer, join(checks.command(family, kind, token, 'open')) + ' </dev/null >/dev/null 2>&1')
    status, reply = peer.execute(join(argv) + f' 2>/run/{tag}.err', timeout=LIMIT)
    if trace is not None:
        mode = 'witness' if kind in ('master', 'fresh', 'restored') else 'empty'
        header, records = ssh_sample(node, mode, token, tag)
        assert header['boot'] == trace['boot']
        trace.update(records=records)
    master = None
    if kind in ('master', 'existing'):
        master = sh(peer, join(checks.command(family, kind, token, 'check')) + ' 2>&1')
    after = listener_proof(node, unit)
    assert before == after
    captures = {}
    for side, machine in sides.items():
        path = finish(machine, tag + '-' + side)
        assert path.stat().st_size <= 512 * 1024
        captures[side] = path.read_bytes()
    peer.copy_from_machine(f'/run/{tag}.err', 'synthetic-' + tag)
    result = dict(
        argv=argv,
        status=status,
        reply=reply.strip(),
        listeners=[before, after],
        master=master,
        captures=captures,
        kernel=trace,
    )
    # Stop on the first inconclusive or unexpected access. Keep the final
    # series check too: no cross-trial reuse and no omitted family or boot.
    checks.trial(
        result,
        phase,
        family,
        kind,
        nonce,
        candidate_tools['sshd'],
        sh(node, 'cat /proc/sys/kernel/random/boot_id'),
        fixture['image']['nftables'],
    )
    return result


def recovery(node, phase):
    # Only public halves of throwaway guest keys cross the serial console.
    public = sh(peer, 'cat /run/lab-id.pub')
    host = sh(node, 'cat /etc/ssh/ssh_host_ed25519_key.pub')
    sh(
        node,
        f'install -d -m700 /root/.ssh && printf "%s\\n" {quote(public)} > /root/.ssh/authorized_keys',
    )
    sh(peer, f'printf "%s\\n" {quote("recovery " + host)} > /run/known')
    boot_id = sh(node, 'cat /proc/sys/kernel/random/boot_id')
    unguarded = phase == 'control'
    families = {}
    tag = phase + '-applications'
    capture(node, tag)
    for family, (app, *_) in zip((4, 6), FAMILIES, strict=True):
        trials = []
        transition = None
        if not unguarded:
            image(node)
            trials.append(trial(node, phase, family, 'master'))
            if phase == 'missing-ssh':
                transition = sh(node, f'systemctl show {CONTROL} -p ActiveState --value')
                assert transition in ('failed', 'inactive')
            else:
                transition = sh(node, 'vpnctl lock')
                assert transition == 'ok'
                locked(node)
            image(node)
            trials.append(trial(node, phase, family, 'existing'))
        apps = {
            proto: probe(node, tag, app, proto, 8443, APP, unguarded) for proto in ('tcp', 'udp')
        }
        if not unguarded:
            sh(peer, join(checks.command(family, 'existing', nonce, 'exit')) + ' 2>&1')
            sh(peer, f'test ! -e /run/lab-ssh-{family}')
        trials.append(trial(node, phase, family, 'fresh'))
        trials.append(trial(node, phase, family, 'wrong-peer'))
        change_listener(node, True)
        try:
            trials.append(trial(node, phase, family, 'wrong-slice'))
        finally:
            change_listener(node, False)
        trials.append(trial(node, phase, family, 'restored'))
        families[str(family)] = dict(trials=trials, transition=transition, apps=apps)
        if not unguarded:
            image(node)
    finish(node, tag)
    assert observed(node, tag, 'tcp src port 22')
    assert sh(node, 'cat /proc/sys/kernel/random/boot_id') == boot_id
    runs.append(dict(phase=phase, boot=boot_id, families=families))
    if unguarded:
        checks.precheck(runs[0], nonce, candidate_tools['sshd'])
    # Keep case-specific control outcomes, listener proofs and clock samples
    # alongside the original per-attempt pcaps and kernel traces.
    (node.out_dir / (phase + '-recovery.json')).write_text(json.dumps(runs[-1], default=bytes.hex))


def faults():
    # Stop an actual writer mid-session. A lost close reply must NOT succeed.
    writer = pid(dut, WORKER)
    sh(dut, f'kill -STOP {writer}')
    try:
        dut.fail('vpnctl lock', timeout=LIMIT)
        dut.wait_until_succeeds('vpnctl status --export | grep -q unknown', timeout=LIMIT)
        image(dut)
    finally:
        sh(dut, f'kill -CONT {writer}')
    sh(dut, f'systemctl restart {WORKER} {CONTROL}')
    locked(dut)
    for unit in (CONTROL, WORKER):
        old = pid(dut, unit)
        sh(dut, f'kill -KILL {old}')
        dut.wait_until_succeeds(f'test ! -e /proc/{old}', timeout=LIMIT)
        image(dut)
        sh(dut, f'systemctl restart {WORKER} {CONTROL}')
        locked(dut)
    # Demonstrate actual netlink loss, not just churn. A zero drop count fails.
    old = pid(dut, WORKER)
    sh(dut, f'kill -STOP {old}')
    try:
        sh(dut, f'python3 /etc/lab/loss.py {old}')
    finally:
        sh(dut, f'kill -CONT {old}')
    dut.wait_until_succeeds(f'test ! -e /proc/{old}', timeout=LIMIT)
    image(dut)
    sh(dut, f'systemctl restart {WORKER} {CONTROL}')
    locked(dut)


def pair_observations(pairs, source, family, proto):
    app = FAMILIES[family][0]
    version = 6 if family else 4
    flow = f'{proto} src port {source} and dst port 8443'
    if source < 43102:
        flow += f' and dst host {app}'
    pairs[f'{version}/{proto}/{source}'] = [
        observed(dut, 'subject', flow),
        observed(peer, 'peer', flow),
    ]


def kernel_only():
    sh(dut, f'systemctl stop {SOCKET} {CONTROL} {WORKER}')
    image(dut)
    sh(dut, 'flock -n /run/vpn-guard.writer true')
    start = sample_clock(dut)
    name = sh(dut, 'PYTHONPATH=/etc/lab ' + KERNEL + 'budget ' + nonce)
    end = sample_clock(dut)
    report = decode(retained(dut, name, 'lab-cost-', 'endpoint-timings'))
    timings = checks.measurements(
        report, fixture, nonce, runs[1]['boot'], candidate_tools, start, end
    )
    print('subject timing interval (boot, awake) ms', start, end)
    for count, values in zip((1, 2, 64), timings, strict=True):
        print('closed endpoint measurement', count, values)
    image(dut)
    sh(dut, 'PYTHONPATH=/etc/lab ' + KERNEL + 'expiry')
    sample = json.loads(sh(dut, 'cat /run/lab-timing'))
    # Packet timestamps use the subject's own wall clock, never a subtraction
    # across VMs. Bound conversion drift in the timed guest and round upwards.
    packets = sh(
        dut,
        "tcpdump -tt -nn -r /run/subject.pcap 'outbound and "
        "src portrange 43000-43003 and dst port 8443' 2>/dev/null",
    )
    last = max(float(row.split()[0]) for row in packets.splitlines())
    sample['last_packet_by_ms'] = int(last * 1000) + 6 - sample.pop('wall_ms') + sample['oldest_ms']
    assert sample['submission_ms'] <= sample['last_packet_by_ms'] <= sample['oldest_ms'] + 10000
    assert sample['last_packet_by_ms'] <= sample['confirmed_ms'] + 6
    print('kernel-only clock measurements', sample)
    pairs = {}
    for i in range(len(FAMILIES)):
        for j, proto in enumerate(('tcp', 'udp')):
            pair_observations(pairs, 43000 + 2 * i + j, i, proto)
    assert all(all(sides) for sides in pairs.values())
    for app, *_ in FAMILIES:
        probe(dut, 'subject', app, 'tcp', 8443, APP, False)
    sh(dut, 'PYTHONPATH=/etc/lab ' + KERNEL + 'changes')
    for base in (43100, 43102, 43104):
        for i in range(len(FAMILIES)):
            pair_observations(pairs, base + i, i, 'udp')
    sh(dut, f'printf %s {quote(json.dumps(pairs))} | {PYTHON}/etc/lab/adapter.py packets')
    for app, dns, _, _, lan, other, *_ in FAMILIES:
        # Avoid drawing conclusions if the lease expired during an assertion.
        sh(dut, RUN + '--unit=lab-window --property=RuntimeMaxSec=12 ' + KERNEL + 'window')
        dut.wait_for_file('/run/lab-window', timeout=LIMIT)
        try:
            for proto in ('udp', 'tcp'):
                probe(dut, 'subject', app, proto, 8443, APP, True)
                probe(dut, 'subject', dns, proto, 53, APP, True)
            for dest, port in ((lan, 8443), (other, 8443), (app, 53), (app, 853)):
                probe(dut, 'subject', dest, 'udp', port, APP, False)
            probe(dut, 'subject', app, 'udp', 8443, INJECT, False)
        finally:
            sh(dut, 'touch /run/lab-finish')
        dut.wait_until_succeeds(
            'test "$(systemctl show lab-window -p ActiveState --value)" = inactive', timeout=LIMIT
        )
        sh(dut, 'test -e /run/lab-ok && rm /run/lab-finish /run/lab-window /run/lab-ok')
        image(dut)
    sh(dut, f'systemctl start {SOCKET} {WORKER} {CONTROL}')
    locked(dut)


try:
    with subtest('positive packet controls, both families, all three isolated wires'):
        peer.start()
        control.start()
        for machine in (peer, control):
            machine.wait_for_unit('multi-user.target', timeout=BOOT)
        wire(control, 'control', True)
        sh(peer, 'ssh-keygen -q -t ed25519 -N "" -f /run/lab-id')
        sh(
            peer,
            RUN
            + '--unit=lab-echo '
            + PYTHON
            + '/etc/lab/traffic.py serve peer 53 443 853 3478 8443 41641',
        )
        peer.wait_until_succeeds('journalctl -u lab-echo | grep -q "echo ready"', timeout=LIMIT)
        capture(peer, 'peer')
        capture(control, 'control')
        matrix(control, 'control', True)
        recovery(control, 'control')
        finish(control, 'control')
        control.shutdown()
    with subtest('real boot, credentials, capabilities, writer fence, no provider grant'):
        capture(peer, 'boot', 'uplink0')
        boot(dut, candidate_package)
        physical = mac(dut, 'uplink0')
        assert not observed(peer, 'boot', f'ether src {physical} and (tcp or udp)')
        wire(dut, 'subject')
        capture(dut, 'subject')
        sh(dut, 'ip -6 neigh flush dev uplink0')
        probe(dut, 'subject', FAMILIES[1][2], 'udp', 53, TRANSPORT, True)
        finish(peer, 'boot')
        assert observed(
            peer, 'boot', f'ether src {physical} and icmp6 and ip6[7] == 255 and ip6[40] == 135'
        )
        assert observed(peer, 'boot', 'icmp6 and ip6[40] == 136')
        assert not observed(
            peer,
            'boot',
            f'ether src {physical} and (tcp or udp) '
            'and not (udp dst port 53 and dst host 2606:4700:4700::1111)',
        )
        sh(dut, RUN + '--unit=local-echo ' + PYTHON + '/etc/lab/traffic.py serve local 9090')
        dut.wait_until_succeeds('journalctl -u local-echo | grep -q "echo ready"', timeout=LIMIT)
        for loopback in ('127.0.0.1', '::1'):
            assert (
                sh(dut, APP + f'python3 /etc/lab/traffic.py {loopback} tcp 9090 {next(ports)}')
                == 'received'
            )
        for _, _, _, _, _, _, target, _ in FAMILIES:
            source = next(ports)
            assert sh(peer, f'python3 /etc/lab/traffic.py {target} tcp 9090 {source}') == 'blocked'
            assert observed(dut, 'subject', f'tcp src port {source} and dst port 9090')
            assert not observed(peer, 'peer', f'tcp src port 9090 and dst port {source}')
        matrix(dut, 'subject', False)
        recovery(dut, 'locked-ssh')
        for mode in ('CanSuspend', 'CanHibernate', 'CanHybridSleep', 'CanSuspendThenHibernate'):
            result = sh(
                dut,
                'busctl call org.freedesktop.login1 /org/freedesktop/login1 '
                'org.freedesktop.login1.Manager ' + mode,
            )
            assert result in ('s "no"', 's "na"')
    with subtest('lost close, process death, event loss, fresh close'):
        faults()
    with subtest('kernel-only interval, established flows, route change, stale ifindex'):
        kernel_only()
        finish(dut, 'subject')
    with subtest('cold restart with missing profile and locked recovery'):
        assert sh(dut, 'vpnctl lock') == 'ok'
        retain_pairs(dut, 'subject')
        sh(dut, 'touch /var/lib/lab-no-profile && sync')
        dut.shutdown()
        boot(dut, candidate_package, missing=True)
        sh(dut, 'test ! -e /etc/vpn-egress-guard/profile.toml')
        wire(dut, 'subject')
        recovery(dut, 'missing-ssh')
        retain_pairs(dut, 'missing')
        sh(dut, 'mv /var/lib/lab-no-profile /var/lib/lab-bad-update && sync')
        dut.shutdown()
    with subtest('bad update cannot start producers, independent console rollback'):
        dut.start()
        dut.wait_for_unit(BASE, timeout=BOOT)
        dut.wait_until_succeeds('systemctl is-failed vpn-egress-guard-init', timeout=LIMIT)
        for unit in (*PRODUCERS, WORKER, CONTROL):
            dut.fail(f'systemctl is-active {unit}', timeout=LIMIT)
        image(dut, boot_only=True)
        retain_pairs(dut, 'bad-update')
        dut.shutdown()
        assert candidate_package != previous_package
        boot(fallback, previous_package)
        wire(fallback, 'subject')
        recovery(fallback, 'fallback-ssh')
        locked(fallback)
        retain_pairs(fallback, 'fallback')
        finish(peer, 'peer')
        checks.check(runs, nonce, candidate_tools['sshd'], fixture['image']['nftables'])
finally:
    # Serial consoles and QEMU remain available without any IP path.
    for guest in (control, dut, fallback, peer):
        guest.crash()
