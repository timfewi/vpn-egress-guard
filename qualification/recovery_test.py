"""Synthetic recovery controls. No host capabilities, helper execution or guests."""

from copy import deepcopy
from ipaddress import ip_address
from itertools import count
from pathlib import Path
from struct import pack
import sys
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapter_test
import budget_test
import capture
import kernel
import listener_test
import packets
import recovery


NONCE = 'badcafe1' * 4
EXE = listener_test.EXE
POLICY = adapter_test.POLICY
BOOTS = [f'bbbbbbbb-cccc-4000-8000-{i:012}' for i in range(4)]


def load_tests(loader, tests, _):
    # Exercise the actual listener proof and every serial deadline in this gate.
    for module in (listener_test, budget_test):
        tests.addTests(loader.loadTestsFromModule(module))
    return tests


def pcap(client, server, port, second, *, existing=False, denied=False, sequence=150):
    """Independent, header-only inputs for the private capture reader."""
    data = pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 160, 1)
    frames = [] if existing else [(False, 2, sequence, 0, 0)]
    if not denied:
        if not existing:
            frames.append((True, 18, 110, sequence + 1, 0))
        frames.extend(
            [
                (False, 16, sequence + 1, 111, 0),
                (False, 24, sequence + 1, 111, 41),
                (True, 24, 111, sequence + 42, 212),
            ]
        )
    for i, (reply, flags, seq, ack, length) in enumerate(frames):
        src, sport, dst, dport = (server, 22, client, port) if reply else (client, port, server, 22)
        addresses = ip_address(src).packed + ip_address(dst).packed
        tcp = pack('!HHIIBBHHH', sport, dport, seq, ack, 80, flags, 100, 0, 0) + bytes(length)
        if ':' in client:
            ip = pack('!HIHBB', 0x86DD, 6 << 28, len(tcp), 6, 64)
        else:
            ip = pack('!HBBHHHBBH', 0x0800, 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0)
        frame = bytes(12) + ip + addresses + tcp
        data += pack('<IIII', second, i, min(160, len(frame)), len(frame)) + frame[:160]
    return data


def reading(start, family, server, port, present):
    record = adapter_test.pair('closed')
    record.update(start=[start, start], end=[start + 90, start + 90])
    if present:
        key = adapter_test.element(server, port, 7284, 1)
        for side in ('before', 'after'):
            adapter_test.populate(record, side, [key], family)
        header = f'    set recovery{family} {{'
        prefix, block = record['listing'].split(header)
        text = f'elements = {{ {server} . {port} . 7284 expires 1s }}'
        record['listing'] = (
            prefix + header + block.replace('timeout 2s', 'timeout 2s\n        ' + text, 1)
        )
    return record


def cases():
    trials = count(1)
    sources = count(22000)
    result = []
    for boot, phase in zip(
        BOOTS, ('control', 'locked-ssh', 'missing-ssh', 'fallback-ssh'), strict=True
    ):
        families = {}
        control = phase == 'control'
        for i, family in enumerate((4, 6)):
            records = []
            apps = {
                proto: dict(
                    source=next(sources),
                    protocol=proto,
                    address=recovery.APP[i],
                    port=8443,
                    result='received' if control else 'blocked',
                    subject=control,
                    peer=control,
                )
                for proto in ('tcp', 'udp')
            }
            roles = ['fresh', 'wrong-peer', 'wrong-slice', 'restored']
            if not control:
                roles[:0] = ['master', 'existing']
            for kind in roles:
                number = next(trials)
                token = f'{NONCE}-{phase}-{family}-{kind}'
                existing = kind == 'existing'
                denied = not control and kind in ('wrong-peer', 'wrong-slice')
                client, server = recovery.addresses(family, kind)
                port = 30000 + number - int(existing)
                captures = {
                    side: pcap(
                        client,
                        server,
                        port,
                        number * 4 + j,
                        existing=existing,
                        denied=denied,
                        sequence=number + 11,
                    )
                    for j, side in enumerate(('subject', 'peer'))
                }
                wrong = kind == 'wrong-slice'
                pid = 550 if wrong else 660 if kind == 'restored' else 440
                unit = 'system.slice' if wrong else 'vpnrecovery.slice'
                proof = listener_test.proof(unit, EXE, pid)
                trace = None
                if not control:
                    start = number * 4000
                    witnessed = not denied and not existing
                    pairs = [reading(start + 450, family, server, port, witnessed)]
                    if witnessed:
                        pairs.append(reading(start + 2700, family, server, port, False))
                    baseline = reading(start - 200, family, server, port, False)
                    trace = dict(
                        token=token,
                        boot=boot,
                        baseline=baseline,
                        start=[start, start],
                        records=pairs,
                    )
                records.append(
                    dict(
                        argv=recovery.command(family, kind, token),
                        status=255 if denied else 0,
                        master='Master running (pid=34)'
                        if kind in ('master', 'existing')
                        else None,
                        reply='' if denied else f'0\n{token} {client} {port} {server} 22',
                        listeners=[proof, deepcopy(proof)],
                        captures=captures,
                        kernel=trace,
                    )
                )
            transition = None if control else 'failed' if phase == 'missing-ssh' else 'ok'
            families[str(family)] = dict(trials=records, apps=apps, transition=transition)
        result.append(dict(phase=phase, boot=boot, families=families))
    return result


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = cases()

    def reject(self, runs):
        self.assertRaises(ValueError, recovery.check, runs, NONCE, EXE, POLICY)

    def test_complete_control_lock_missing_and_rollback(self):
        recovery.precheck(self.runs[0], NONCE, EXE)
        recovery.check(self.runs, NONCE, EXE, POLICY)
        self.assertRaises(ValueError, recovery.check, self.runs, 'e' * 32, EXE, POLICY)
        self.assertRaises(ValueError, recovery.precheck, self.runs[1], NONCE, EXE)
        self.assertRaises(ValueError, recovery.precheck, self.runs[0], NONCE, '/unrelated/sshd')

    def test_no_missing_or_stale_controls(self):
        for i in range(4):
            self.reject(self.runs[:i] + self.runs[i + 1 :])
        for i, k in [(0, 1), (0, 2), (1, 3), (2, 5), (3, 0)]:
            broken = deepcopy(self.runs)
            del broken[i]['families']['6']['trials'][k]
            self.reject(broken)
        broken = deepcopy(self.runs)
        broken[2]['boot'] = broken[1]['boot']
        self.reject(broken)
        broken = deepcopy(self.runs)
        del broken[3]['families']['4']
        self.reject(broken)
        self.reject([*self.runs[:3], self.runs[1]])

    def test_application_denials_require_both_ends_and_a_control(self):
        for index, key, wrong in [
            (0, 'peer', False),
            (0, 'result', 'blocked'),
            (1, 'subject', True),
            (1, 'peer', 0),
            (1, 'result', 'received'),
            (2, 'port', 53),
            (3, 'source', 22000),
        ]:
            broken = deepcopy(self.runs)
            broken[index]['families']['4']['apps']['tcp'][key] = wrong
            self.reject(broken)
        broken = deepcopy(self.runs)
        broken[1]['families']['4']['transition'] = 'locked'
        self.reject(broken)

    def test_session_identity_and_no_fresh_multiplexing(self):
        for family in (4, 6):
            for name in ('fresh', 'restored', 'wrong-peer', 'wrong-slice'):
                argv = recovery.command(family, name, NONCE)
                self.assertEqual(argv[argv.index('-S') + 1], 'none')
                self.assertEqual(argv[argv.index('-F') + 1], '/dev/null')
                self.assertIn('ControlMaster=no', argv)
                self.assertIn('ControlPersist=no', argv)
                self.assertNotIn('-M', argv)
        for i, key, value in [
            (0, 'master', None),
            (1, 'master', 'Master running (pid=37)'),
            (2, 'master', 'Master running (pid=34)'),
            (2, 'status', False),
            (3, 'status', 1),
            (4, 'status', 0),
            (5, 'reply', '0'),
        ]:
            broken = deepcopy(self.runs)
            broken[1]['families']['4']['trials'][i][key] = value
            self.reject(broken)
        broken = deepcopy(self.runs)
        trials = broken[1]['families']['4']['trials']
        trials[2]['argv'] = trials[1]['argv']
        self.reject(broken)
        broken = deepcopy(self.runs)
        trials = broken[1]['families']['4']['trials']
        trials[2]['captures'] = trials[0]['captures']
        self.reject(broken)

    def test_listener_missing_replaced_or_wrong_control(self):
        for proofs in ([], [None, None], [listener_test.proof(recovery.SLICE, EXE)] * 2):
            broken = deepcopy(self.runs)
            broken[0]['families']['6']['trials'][2]['listeners'] = proofs
            self.reject(broken)
        broken = deepcopy(self.runs)
        broken[1]['families']['4']['trials'][2]['listeners'][1]['start'] += 1
        self.reject(broken)
        broken = deepcopy(self.runs)
        trials = broken[1]['families']['4']['trials']
        trials[5]['listeners'] = trials[2]['listeners']
        self.reject(broken)

    def test_no_denial_from_silence_unrelated_flow_or_partial_capture(self):
        for side in ('peer', 'subject'):
            for k, borrow in [(1, 0), (2, 1), (3, 2), (4, 3)]:
                broken = deepcopy(self.runs)
                trials = broken[1]['families']['4']['trials']
                trials[k]['captures'][side] = trials[borrow]['captures'][side]
                self.reject(broken)
            broken = deepcopy(self.runs)
            broken[1]['families']['4']['trials'][3]['captures'][side] = b''
            self.reject(broken)
        broken = deepcopy(self.runs)
        capture_pair = broken[0]['families']['4']['trials'][0]['captures']
        capture_pair['peer'] = capture_pair['subject']
        self.reject(broken)

    def test_raw_packet_shape_and_denied_reply(self):
        for family in (4, 6):
            client, server = recovery.addresses(family, 'fresh')
            trace = pcap(client, server, 30555, 33)

            def validate(data):
                packets.exchange(data, client, server, False, False)

            validate(trace)
            self.assertRaises(ValueError, packets.exchange, trace, client, server, False, True)
            for data in (trace[:-1], trace[:24], trace + b'x', trace[::-1], bytes(512 * 1024 + 1)):
                self.assertRaises(ValueError, validate, data)
            offset = 40 + 14 + (20 if family == 4 else 40)
            for flag in (0x12, 0x03, 0x42, 0xC2):
                bad = bytearray(trace)
                bad[offset + 13] = flag
                self.assertRaises(ValueError, validate, bytes(bad))
            # First TCP header is 20 bytes, followed by another record,
            # Ethernet and IP header. Corrupt port, sequence and ACK.
            second_header = offset + 20 + (offset - 24)
            for index in (3, 7, 11):
                bad = bytearray(trace)
                bad[second_header + index] ^= 1
                self.assertRaises(ValueError, validate, bytes(bad))

    def test_three_matching_keys_then_real_absence(self):
        for family in (4, 6):
            trial = self.runs[1]['families'][str(family)]['trials'][2]
            first, final = trial['kernel']['records']

            def reject(trace):
                self.assertRaises(
                    ValueError,
                    recovery.trial,
                    dict(trial, kernel=trace),
                    'locked-ssh',
                    family,
                    'fresh',
                    NONCE,
                    EXE,
                    BOOTS[1],
                    POLICY,
                )

            reject(None)
            baseline = trial['kernel']['baseline']
            for change in (
                dict(boot=BOOTS[0]),
                dict(token=NONCE),
                dict(records=[first]),
                dict(baseline=None),
                dict(baseline=final),
                dict(baseline=dict(baseline, end=baseline['start'])),
                dict(records=[dict(first, end=first['start']), final]),
                dict(records=[first, dict(final, end=final['start'])]),
                dict(baseline=dict(first, start=[10, 10], end=[110, 110])),
                dict(records=[final, first]),
                dict(records=[first, first]),
                dict(start=[0, 0]),
                dict(records=[first, dict(final, continuity=False)]),
            ):
                reject(dict(trial['kernel'], **change))
            for field in ('before', 'listing', 'after'):
                reject(dict(trial['kernel'], records=[dict(first, **{field: final[field]}), final]))
                reject(dict(trial['kernel'], records=[first, dict(final, **{field: first[field]})]))
                changed = first[field].replace('7284', '7285')
                reject(dict(trial['kernel'], records=[dict(first, **{field: changed}), final]))
            for address, port in [
                (recovery.HOST[int(family == 6)], 5555),
                (recovery.OTHER[int(family == 6)], int(trial['reply'].split()[3])),
            ]:
                wrong = reading(first['start'][0], family, address, port, True)
                reject(dict(trial['kernel'], records=[wrong, final]))
            early = [first['end'][0] + 1999] * 2
            late = dict(trial['kernel']['baseline'])
            for side in ('before', 'after', 'listing'):
                late[side] = first[side]
            reject(dict(trial['kernel'], baseline=late))
            reject(dict(trial['kernel'], records=[first, dict(final, start=early)]))
            reject(dict(trial['kernel'], records=[first, dict(final, lease={})]))
            reject(dict(trial['kernel'], records=[first, dict(final, after='{}')]))


class MeasurementTests(unittest.TestCase):
    def test_costs_bound_to_actual_inputs_and_current_boot(self):
        pins = dict(kernel='test', nft='nft', systemctl='systemctl', sshd=EXE)
        pins['vpn-egress-guard-init'] = 'guard'
        slices = {
            f'vpn{role}.slice': dict(
                group=f'0::/vpn{role}.slice/{service}.service', inode=i, pid=i + 70
            )
            for i, (role, service) in enumerate(
                [('transport', 'tailscaled'), ('recovery', 'sshd')], 1
            )
        }
        report = dict(
            nonce=NONCE,
            boot=BOOTS[1],
            tools=pins,
            slices=slices,
            samples=[budget_test.sample(n, i * 2000) for i, n in enumerate((1, 2, 64), 1)],
        )

        def check(data, start=1000, end=8500):
            return recovery.measurements(
                data,
                budget_test.FIXTURE,
                NONCE,
                BOOTS[1],
                pins,
                [start, start - 100],
                [end, end - 100],
            )

        self.assertEqual(len(check(report)), 3)
        for change in (
            dict(nonce='f' * 32),
            dict(boot=BOOTS[2]),
            dict(samples=[]),
            dict(slices={}),
            dict(tools=dict(pins, nft='other')),
            dict(tools={}),
            dict(ready=True),
        ):
            self.assertRaises(ValueError, check, dict(report, **change))
        for key, value in [
            ('inode', 2),
            ('group', '0::/system.slice/tailscaled.service'),
            ('pid', 72),
        ]:
            bad = deepcopy(report)
            bad['slices']['vpntransport.slice'][key] = value
            self.assertRaises(ValueError, check, bad)
        self.assertRaises(ValueError, check, report, 2001)
        self.assertRaises(ValueError, check, report, 1000, 7998)

    def test_actual_measurement_path_with_inert_helpers(self):
        fixture = budget_test.FIXTURE
        ms = budget_test.MS
        for n in (1, 2, 64):
            sample = budget_test.sample(n, 2000)
            nft = Mock()
            nft.listing.side_effect = [
                sample['record'][key] for key in ('before', 'listing', 'after')
            ]
            clocks = [sample['start']]
            for call in sample['calls']:
                clocks.extend([call['start'], call['end']])
            clocks.extend([sample['calls'][-1]['end'], sample['end']])
            with (
                patch.object(capture, 'quiet', return_value=True),
                patch.object(capture, 'clock_ns', side_effect=clocks),
            ):
                measured = kernel.measure(nft, Mock(), kernel.budget.scaled(fixture, n)[1], n)
            self.assertEqual(measured, sample)
            nft.batch.assert_called_once_with(kernel.FLUSH)
        nft = Mock()
        with (
            patch.object(capture, 'quiet', return_value=True),
            patch.object(
                capture, 'clock_ns', side_effect=[[ms, ms], [ms, ms], [151 * ms, 151 * ms]]
            ),
        ):
            self.assertRaises(ValueError, kernel.measure, nft, Mock(), POLICY, 2)
        nft.listing.assert_not_called()


if __name__ == '__main__':
    unittest.main()
