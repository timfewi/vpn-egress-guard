"""Pure checks shared by the opt-in driver and synthetic recovery tests."""

from ipaddress import ip_address
import re
from uuid import UUID

import adapter
from adapter import exact, fields, integer, require
import budget
import listener
import packets
from wire import APP, HOST, OTHER, SSH


PHASES = ('control', 'locked-ssh', 'missing-ssh', 'fallback-ssh')
FRESH = ('fresh', 'wrong-peer', 'wrong-slice', 'restored')
GUARDED = ('master', 'existing', *FRESH)
SLICE = 'vpnrecovery.slice'
WRONG = 'system.slice'


def addresses(family, trial):
    require(integer(family) in (4, 6) and trial in GUARDED)
    i = int(family == 6)
    return (OTHER if trial == 'wrong-peer' else SSH)[i], HOST[i]


def command(family, trial, token, operation=None):
    """The master is deliberate and used only across the lock checkpoint."""
    client, server = addresses(family, trial)
    require(re.fullmatch('[a-z0-9-]{1,96}', token))
    session = trial in ('master', 'existing')
    path = f'/run/lab-ssh-{family}' if session else 'none'
    argv = [
        '/run/current-system/sw/bin/ssh',
        f'-{family}',
        '-F',
        '/dev/null',
        '-i',
        '/run/lab-id',
        '-S',
        path,
        '-b',
        client,
    ]
    for option in (
        'BatchMode=yes',
        'IdentitiesOnly=yes',
        'IdentityAgent=none',
        'ConnectionAttempts=1',
        'ConnectTimeout=1',
        'HostKeyAlias=recovery',
        'HostKeyAlgorithms=ssh-ed25519',
        'UserKnownHostsFile=/run/known',
        'GlobalKnownHostsFile=/dev/null',
        'StrictHostKeyChecking=yes',
        'ControlPersist=no',
    ):
        argv.extend(('-o', option))
    if operation == 'open':
        require(trial == 'master')
        return [*argv, '-MNf', 'root@' + server]
    argv.extend(('-o', 'ControlMaster=no'))
    if operation is not None:
        require(session and operation in ('check', 'exit'))
        return [*argv, '-O', operation, 'root@' + server]
    return [*argv, 'root@' + server, f'id -u && echo "{token} $SSH_CONNECTION"']


def within(start, end, lower, upper):
    boot = adapter.elapsed(start, end)
    awake = end[1] - start[1]
    require(lower <= min(boot, awake) and max(boot, awake) < upper)


def kernel(trace, policy, token, boot, server, port, witnessed):
    # These are quiet, single-flow experiments. Require positive observation
    # in all three views, then natural disappearance on unchanged handles.
    fields(trace, 'token', 'boot', 'baseline', 'start', 'records')
    require(trace['token'] == token and trace['boot'] == boot)
    rows = trace['records']
    require(type(rows) is list and len(rows) == (2 if witnessed else 1))
    baseline = trace['baseline']
    previous = adapter.check(baseline, policy)
    require(baseline['phase'] == 'closed' and not any(previous.observations))
    within(baseline['start'], previous.end, 1, 2000)
    within(previous.end, trace['start'], 0, 2000)
    for i, record in enumerate(rows):
        reading = adapter.check(record, policy, previous)
        require(record['phase'] == 'closed')
        within(record['start'], reading.end, 1, 2000)
        if i == 0:
            # Start on the subject just before invoking SSH on the peer.
            within(trace['start'], record['start'], 1, 2000)
            within(trace['start'], reading.end, 1, 2000)
        else:
            within(previous.end, record['start'], 2000, 4000)
        if witnessed and i == 0:
            first, middle, last = reading.observations
            require(len(first) == 1 and first == middle == last)
            local, source_port, _ = next(iter(first))
            require(local == ip_address(server) and source_port == port)
        else:
            require(not any(reading.observations))
        previous = reading
    return previous.end


def trial(result, phase, family, kind, nonce, exe, boot, policy):
    _trial(result, phase, family, kind, nonce, exe, boot, policy, set(), {})


def _trial(result, phase, family, trial, nonce, exe, boot, policy, seen, clocks):
    fields(result, 'argv', 'status', 'reply', 'master', 'listeners', 'captures', 'kernel')
    token = f'{nonce}-{phase}-{family}-{trial}'
    exact(result['argv'], command(family, trial, token))
    slice_name = WRONG if trial == 'wrong-slice' else SLICE
    proofs = result['listeners']
    require(type(proofs) is list and len(proofs) == 2)
    for proof in proofs:
        listener.check(proof, slice_name, exe)
    exact(proofs[0], proofs[1])
    denied = phase != 'control' and trial in ('wrong-peer', 'wrong-slice')
    existing = trial == 'existing'
    client, server = addresses(family, trial)
    fields(result['captures'], 'subject', 'peer')
    flow = None
    for side in ('subject', 'peer'):
        capture = result['captures'][side]
        key, start, end = packets.exchange(capture, client, server, existing, denied)
        require(start > clocks.get(side, 0) and (flow is None or flow == key))
        require(capture not in seen)
        seen.add(capture)
        clocks[side] = end
        flow = key
    port, syn, _ = flow
    if not existing:
        # Peer stays up throughout. Never substitute a previous boot's flow.
        identity = (client, port, server, syn)
        require(identity not in seen)
        seen.add(identity)
    exact(result['status'], 255 if denied else 0)
    exact(result['reply'], '' if denied else f'0\n{token} {client} {port} {server} 22')
    if trial in ('master', 'existing'):
        require(re.fullmatch(r'Master running \(pid=[1-9][0-9]{0,6}\)', result['master']))
    else:
        require(result['master'] is None)
    if phase == 'control':
        require(result['kernel'] is None)
    else:
        trace = result['kernel']
        end = kernel(trace, policy, token, boot, server, port, not denied and not existing)
        if 'kernel' in clocks:
            adapter.elapsed(clocks['kernel'], trace['baseline']['start'])
        clocks['kernel'] = end
    return port, result['master'], proofs[0]


def check(runs, nonce, exe, policy):
    """Require positive prechecks and every closed boot, not a bag of passes."""
    require(type(runs) is list and len(runs) == len(PHASES))
    _series(runs, nonce, exe, policy)


def precheck(control, nonce, exe):
    _series([control], nonce, exe, None)


def _series(runs, nonce, exe, policy):
    try:
        require(re.fullmatch(r'[0-9a-f]{32}', nonce) and int(nonce, 16))
        seen = set()
        clocks = {}
        for phase, run in zip(PHASES, runs):
            fields(run, 'phase', 'boot', 'families')
            require(run['phase'] == phase)
            boot = run['boot']
            require(type(boot) is str and str(UUID(boot)) == boot and UUID(boot).version == 4)
            require(boot not in seen)
            seen.add(boot)
            clocks = {'peer': clocks.get('peer', 0)}  # no cross-host wall clock arithmetic
            fields(run['families'], '4', '6')
            for i, family in enumerate((4, 6)):
                group = run['families'][str(family)]
                allowed = phase == 'control'
                order = FRESH if allowed else GUARDED
                fields(group, 'trials', 'apps', 'transition')
                if phase == 'missing-ssh':
                    require(group['transition'] in ('failed', 'inactive'))
                else:
                    exact(group['transition'], None if allowed else 'ok')
                trials = group['trials']
                require(type(trials) is list and len(trials) == len(order))
                proof = {
                    kind: _trial(
                        result, phase, family, kind, nonce, exe, boot, policy, seen, clocks
                    )
                    for kind, result in zip(order, trials, strict=True)
                }
                if not allowed:
                    require(proof['master'] == proof['existing'])
                    require(proof['fresh'][2] == proof['master'][2])
                require(proof['fresh'][2] == proof['wrong-peer'][2])
                require(
                    len({proof[k][2]['pid'] for k in ('fresh', 'wrong-slice', 'restored')}) == 3
                )
                require(
                    len({proof[k][0] for k in order if k != 'existing' and k != 'wrong-peer'})
                    == len(order) - (1 if allowed else 2)
                )
                fields(group['apps'], 'tcp', 'udp')
                for proto, app in group['apps'].items():
                    source = integer(app['source'], 22000, 24999)
                    require(source not in seen)
                    seen.add(source)
                    exact(
                        app,
                        dict(
                            source=source,
                            protocol=proto,
                            address=APP[i],
                            port=8443,
                            result='received' if allowed else 'blocked',
                            subject=allowed,
                            peer=allowed,
                        ),
                    )
    except (TypeError, KeyError, AttributeError, IndexError, RecursionError) as error:
        raise ValueError('malformed recovery observations') from error


def measurements(report, fixture, nonce, boot, pins, start, end):
    fields(report, 'nonce', 'boot', 'tools', 'slices', 'samples')
    require(report['nonce'] == nonce and report['boot'] == boot)
    require(re.fullmatch(r'[0-9a-f]{32}', nonce) and int(nonce, 16))
    fields(pins, 'kernel', 'nft', 'sshd', 'systemctl', 'vpn-egress-guard-init')
    exact(report['tools'], pins)
    fields(report['slices'], 'vpntransport.slice', SLICE)
    ids = set()
    for name in report['slices']:
        value = report['slices'][name]
        fields(value, 'group', 'inode', 'pid')
        service = 'sshd' if name == SLICE else 'tailscaled'
        require(value['group'] == f'0::/{name}/{service}.service')
        ids.add(integer(value['inode'], 1, 2**64 - 1))
        integer(value['pid'], 2, 4194304)
    require(len(ids) == 2 and len({v['pid'] for v in report['slices'].values()}) == 2)
    budget.check(report['samples'], fixture)
    within(start, end, 1, 30000)
    adapter.elapsed(start, report['samples'][0]['record']['start'])
    adapter.elapsed([x // budget.MS for x in report['samples'][-1]['end']], end)
    return [budget.timing(sample) for sample in report['samples']]
