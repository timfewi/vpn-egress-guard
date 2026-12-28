"""Portable synthetic lab checks. No external commands, host reads or devices."""

from copy import deepcopy
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, call, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapter
import capture
import kernel


class CaptureInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.sock = self.enterContext(patch.object(capture, 'socket'))
        self.sock.if_nametoindex.return_value = 7
        self.sock.if_indextoname.return_value = 'tailscale0'
        self.sock.if_nameindex.return_value = [(7, 'tailscale0')]

    def test_identity(self):
        self.assertEqual(capture.identity(7, False), [7, 'tailscale0', 0])
        self.sock.if_nameindex.assert_not_called()
        self.assertEqual(capture.identity(5, True), [7, 'tailscale0', 5])
        for expected, stale in [(5, False), (7, True), (1, True), (2**31, True)]:
            with self.assertRaises((ValueError, RuntimeError)):
                capture.identity(expected, stale)

    def test_stale_reuse(self):
        self.sock.if_nameindex.return_value.append((5, 'other'))
        with self.assertRaises(RuntimeError):
            capture.identity(5, True)

    def test_reverse_and_loss(self):
        self.sock.if_indextoname.return_value = 'other'
        with self.assertRaises(RuntimeError):
            capture.identity(7, False)
        self.sock.if_nametoindex.side_effect = OSError()
        with self.assertRaises(OSError):
            capture.identity(7, False)

    def test_monitor(self):
        monitor = capture.links()
        monitor.bind.assert_called_once_with((0, 1))
        monitor.setblocking.assert_called_once_with(False)
        monitor.recv.side_effect = [BlockingIOError(), b'x', OSError(), b'']
        self.assertTrue(capture.quiet(monitor))
        for _ in range(3):
            self.assertFalse(capture.quiet(monitor))

    def test_bind_failure(self):
        monitor = self.sock.socket.return_value
        monitor.bind.side_effect = OSError()
        with self.assertRaises(OSError):
            capture.links()
        monitor.close.assert_called_once_with()


class CaptureCommandTests(unittest.TestCase):
    def setUp(self):
        self.launch = self.enterContext(patch.object(capture.subprocess, 'Popen'))
        self.proc = self.launch.return_value
        self.nft = capture.Nft(Mock())
        self.nft.fence.fileno.return_value = 31
        self.proc.wait.return_value = 0
        self.io = self.enterContext(patch.object(capture, 'os'))
        self.io.write.return_value = 1
        self.poll = self.enterContext(patch.object(capture, 'select')).poll.return_value
        self.time = self.enterContext(patch.object(capture, 'time'))
        self.time.monotonic.return_value = 1.0

    def test_clock(self):
        self.time.clock_gettime_ns.side_effect = [2999999, 1000000]
        self.assertEqual(capture.clock(), [2, 1])

    def test_listing(self):
        for text, flags in [(True, ['-a']), (False, ['-a', '-j'])]:
            self.io.read.side_effect = [b'a', b'b\n', b'']
            self.assertEqual(self.nft.listing(text), 'ab\n')
            self.assertEqual(
                self.launch.call_args.args[0],
                [
                    '/run/current-system/sw/bin/nft',
                    *flags,
                    '-n',
                    'list',
                    'table',
                    'inet',
                    'vpn_guard',
                ],
            )

    def test_limits(self):
        with self.assertRaises(ValueError):
            self.nft.batch('x' * 524289)
        self.launch.assert_not_called()
        self.io.read.side_effect = lambda fd, size: b'x' * size
        with self.assertRaises(ValueError):
            self.nft.listing(True)
        self.assertEqual(self.io.read.call_args.args[1], 1)
        self.assertEqual(self.proc.method_calls[-2:], [call.kill(), call.wait(timeout=0.150)])

    def test_negative_requires_positive_exit(self):
        self.proc.wait.return_value = 1
        self.nft.batch('x', success=False)
        for code in (0, -9):
            self.proc.wait.return_value = code
            with self.assertRaises(RuntimeError):
                self.nft.batch('x', success=False)

    def test_fence(self):
        with self.assertRaises(RuntimeError):
            capture.Nft().batch('x')
        self.nft.batch('x')
        self.assertEqual(self.launch.call_args.kwargs['pass_fds'], (31,))
        self.assertFalse(self.nft.busy)

    def test_unreaped_helper_blocks_cleanup(self):
        self.poll.poll.return_value = []
        self.proc.wait.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            self.nft.batch('x')
        with self.assertRaises(RuntimeError):
            self.nft.batch('cleanup')
        self.launch.assert_called_once()

    def test_timeout_reaps(self):
        self.poll.poll.return_value = []
        with self.assertRaises(TimeoutError):
            self.nft.batch('x', success=False)
        self.assertEqual(self.proc.method_calls[-2:], [call.kill(), call.wait(timeout=0.150)])

    def test_slow_kill_and_late_reap_fence(self):
        self.poll.poll.return_value = []
        self.proc.kill.side_effect = lambda: setattr(self.time.monotonic, 'return_value', 1.100)
        self.proc.wait.side_effect = lambda **_: setattr(self.time.monotonic, 'return_value', 1.150)
        with self.assertRaises(TimeoutError):
            self.nft.batch('x')
        self.assertAlmostEqual(self.proc.wait.call_args.kwargs['timeout'], 0.050)
        self.assertTrue(self.nft.busy)
        with self.assertRaises(RuntimeError):
            self.nft.batch('cleanup')
        self.launch.assert_called_once()

    def test_expired_brackets_prevent_spawn(self):
        for mutation, horizon in ((False, 1.450), (True, 1.600)):
            self.time.monotonic.return_value = 1.0
            self.nft.begin_bracket(mutation)
            self.time.monotonic.return_value = horizon
            with self.assertRaises(TimeoutError):
                self.nft.listing(False)
        self.launch.assert_not_called()

    def test_bracket_shortens_last_helper(self):
        self.nft.begin_bracket(True)
        self.io.read.return_value = b''
        self.proc.wait.return_value = 0
        self.time.monotonic.return_value = 1.12
        self.nft.listing(False)
        self.time.monotonic.return_value = 1.55
        self.nft.listing(True)
        self.assertAlmostEqual(self.proc.wait.call_args.kwargs['timeout'], 0.020)


_FIXTURES = HERE.parent / 'tests/fixtures'
POLICY = json.loads((_FIXTURES / 'native.json').read_text())['image']['nftables']


def pair(phase='install', *, milliseconds=False):
    rows = deepcopy(POLICY)
    text = (_FIXTURES / 'native.nft').read_text()
    for source, target in [
        ('100.72.4.5', '100.64.1.2'),
        ('fd7a:115c:a1e0::45', 'fd7a:115c:a1e0::2'),
        ('1.1.1.1', '9.9.9.9'),
        ('2620:fe::9', '2606:4700:4700::1111'),
        ('1.0.0.8', '8.8.4.4'),
        ('2606:4700::8', '2606:4700::4'),
    ]:
        for field in ('daddr', 'saddr'):
            text = text.replace(f' {field} {source} ', f' {field} {target} ')

    lease = None
    if phase != 'closed':
        stale = phase == 'stale'
        value = '73' if stale else 'tailscale0'
        device = [81, 'tailscale0', 73] if stale else [73, 'tailscale0', 0]
        lease = dict(
            index=73,
            seconds=7,
            oldest=[600, 500],
            submitted=[1000, 900],
            pre=device,
            post=device.copy(),
        )
        expires = '6s950ms' if milliseconds else '6s'
        line = f'elements = {{ "{value}" timeout 7s expires {expires} }}'
        text = text.replace('flags timeout\n', f'flags timeout\n        {line}\n')

    def snapshot(residual):
        if lease:
            timer = dict(
                val=value,
                timeout=7000 if milliseconds else 7,
                expires=residual if milliseconds else 6,
            )
            named_set(rows, 'lease')['elem'] = [dict(elem=timer)]
        return json.dumps(dict(nftables=rows))

    delay = 100 if phase in ('audit', 'stale') else 0
    return dict(
        phase=phase,
        before=snapshot(6980),
        listing=text,
        after=snapshot(6920),
        continuity=True,
        start=[1000 + delay, 900 + delay],
        end=[1100 + delay, 1000 + delay],
        lease=lease,
    )


def named_set(rows, name):
    return next(row['set'] for row in rows if row.get('set', {}).get('name') == name)


def element(address='fd00::1', port=1, identifier=0, expires=0):
    return dict(elem=dict(val=dict(concat=[address, port, identifier]), expires=expires))


def populate(record, side, entries, family=6):
    image = json.loads(record[side])
    named_set(image['nftables'], f'recovery{family}')['elem'] = entries
    record[side] = json.dumps(image)


def text_elements(record, body):
    header = '    set recovery6 {'
    prefix, block = record['listing'].split(header)
    record['listing'] = (
        prefix
        + header
        + block.replace('timeout 2s', 'timeout 2s\n        elements = { ' + body + ' }', 1)
    )


class PairTests(unittest.TestCase):
    def test_dynamic_counts_are_bounded_and_can_lag_expiry(self):
        record = pair('closed')
        populate(record, 'before', [element(identifier=7)])
        text_elements(record, 'fd00::1 . 1 . 7 expires 0s')
        record['listing'] = record['listing'].replace('size 128', 'size 128\t# count 1')
        for side, count in [('before', 2), ('after', 1)]:
            data = json.loads(record[side])
            named_set(data['nftables'], 'recovery6')['count'] = count
            record[side] = json.dumps(data)
        adapter.check(record, POLICY)
        for count in (0, 129, -1, True, None, '1'):
            data = json.loads(record['before'])
            named_set(data['nftables'], 'recovery6')['count'] = count
            self.reject(record | dict(before=json.dumps(data)))
        for value in ('0', '129', '01', '-1', '1 extra', '1\t# count 1'):
            self.reject(
                record | dict(listing=record['listing'].replace('# count 1', '# count ' + value))
            )
        self.reject(
            record
            | dict(
                listing=record['listing'].replace(
                    'expires 0s }', 'expires 0s, fd00::1 . 2 . 8 expires 0s }'
                )
            )
        )
        populate(record, 'after', [element(identifier=7), element(identifier=8)])
        self.reject(record)

    def test_independent_witnesses(self):
        for separator in (', ', ',\n            '):
            record = pair()
            populate(record, 'before', [element('192.0.2.1', 65535, 2**32 - 1, 2)], 4)
            populate(record, 'after', [element(identifier=i) for i in range(128)])
            text_elements(
                record,
                separator.join(f'fd00::2 . 65535 . {i} expires {i % 3}s' for i in range(128)),
            )
            reading = adapter.check(record, POLICY)
            self.assertEqual(list(map(len, reading.observations)), [1, 128, 128])
            self.assertTrue(reading.observations[1].isdisjoint(reading.observations[2]))
            adapter.check(pair('audit'), POLICY, reading)
            record['after'] = record['after'].replace('"expires": 6', '"expires": 0')
            self.reject(record)

    def test_invalid_witnesses(self):
        for entries in [
            None,
            [element('192.0.2.1')],
            [element('fe80::1%lo')],
            [element(port=0)],
            [element(port=65536)],
            [element(port=True)],
            [element(identifier=-1)],
            [element(identifier=2**32)],
            [element(expires=-1)],
            [element(expires=3)],
            [element(expires=False)],
            [element() | dict(flags=[])],
            [dict(elem=element()['elem'] | dict(timeout=2))],
            [dict(elem=dict(val=dict(concat=['::1', 22]), expires=1))],
            [element(), element('FD00:0::1', expires=1)],
            [element(identifier=i) for i in range(129)],
        ]:
            for side in ('before', 'after'):
                record = pair('closed')
                populate(record, side, entries)
                self.reject(record)

    def test_invalid_witness_text(self):
        valid = 'fd00::1 . 1 . 0 expires 0s'
        for body in [
            '192.0.2.1 . 1 . 0 expires 0s',
            '::1 . 0 . 1 expires 1s',
            '::1 . 65536 . 1 expires 1s',
            '::1 . 1 . 4294967296 expires 2s',
            valid + ',\n FD00:0::1 . 1 . 0 expires 2s',
            valid + ' flags timeout',
            valid[:-2] + '3s',
            valid[:-2] + '1ms',
            valid + ',',
            ', '.join(f'::1 . 1 . {i} expires 0s' for i in range(129)),
        ]:
            record = pair('closed')
            text_elements(record, body)
            self.reject(record)

    def test_native_pairs(self):
        for phase in ('closed', 'install', 'audit', 'stale'):
            with self.subTest(phase=phase):
                self.assertIsNotNone(adapter.check(pair(phase), POLICY))
        self.assertIsNotNone(adapter.check(pair(milliseconds=True), POLICY))

    def reject(self, record):
        with self.assertRaises(ValueError):
            adapter.check(record, POLICY)

    def test_missing_views(self):
        for key in ('before', 'listing', 'after', 'continuity', 'lease'):
            with self.subTest(key=key):
                record = pair()
                del record[key]
                self.reject(record)

    def test_native_disagreement(self):
        for view, old, new in [
            ('before', '"size": 128', '"size": 129'),
            ('after', '"timeout", "dynamic"', '"timeout"'),
            ('after', '"op": "add"', '"op": "update"'),
            ('before', '"handle": 16,', '"handle": 916,'),
            ('listing', 'hook input', 'hook output'),
            ('listing', 'flags dynamic,timeout', 'flags timeout'),
            ('listing', 'tcp flags == 0x12', 'tcp flags == 0x10'),
            ('listing', 'add @recovery6', 'update @recovery6'),
            ('listing', 'level 1 "vpnrecovery.slice" add', 'level 2 "vpnrecovery.slice" add'),
            ('listing', 'tcp dport . ct id', 'ct id . tcp dport'),
            ('before', '"handle": 101', '"handle": 901'),
            ('after', '"key": "cgroupv2"', '"key": "mark"'),
            ('listing', 'jump transport', 'goto transport'),
            ('after', '"jump"', '"goto"'),
            ('listing', 'level 1', 'level 2'),
            ('listing', 'level 1 ', ''),
            ('listing', 'level 1', 'level ?'),
            ('listing', '# handle 101', '# handle 201'),
            ('after', '"handle": 101', '"handle": 101, "handle": 101'),
            ('after', '"right": 1}', '"right": true}'),
            ('listing', 'vpnrecovery.slice', 'vpntransport.slice'),
            ('listing', 'policy drop', 'policy accept'),
            ('listing', '"tailscale0" timeout', '"uplink0" timeout'),
            ('after', '"val": "tailscale0"', '"val": 73'),
            ('listing', 'expires 6s', 'expires 6000ms'),
            ('before', '"expires": 6', '"expires": 0'),
            ('after', '"expires": 6', '"expires": 8'),
            ('after', '"timeout": 7', '"timeout": 7000'),
        ]:
            with self.subTest(view=view, change=new):
                record = pair()
                self.assertIn(old, record[view])
                record[view] = record[view].replace(old, new, 1)
                self.reject(record)

    def test_swapped_handles(self):
        record = pair()
        image = json.loads(record['after'])
        a, b = [row['rule'] for row in image['nftables'] if 'rule' in row][:2]
        a['handle'], b['handle'] = b['handle'], a['handle']
        record['after'] = json.dumps(image)
        self.reject(record)

    def test_consistent_but_wrong_policy(self):
        record = pair()
        for side in ('before', 'after', 'listing'):
            record[side] = record[side].replace('9.9.9.9', '192.0.2.1')
        self.reject(record)

    def test_identity_and_time(self):
        for change in [
            dict(continuity=False),
            dict(continuity=1),
            dict(phase='closed'),
            dict(start=[999, 899]),
            dict(end=[1100, 899]),
            dict(end=[99000, 98900]),
        ]:
            with self.subTest(change=change):
                self.reject(pair() | change)
        for change in [
            dict(index=81),
            dict(pre=[73, 'uplink0', 0]),
            dict(post=[81, 'tailscale0', 0]),
            dict(seconds=0),
            dict(seconds=8),
            dict(oldest=[1100, 1000]),
            dict(submitted=[1200, 1100]),
        ]:
            with self.subTest(change=change):
                record = pair()
                record['lease'].update(change)
                self.reject(record)

    def test_stale_is_not_live(self):
        self.reject(pair('stale') | dict(phase='audit'))
        self.reject(pair('audit') | dict(phase='stale'))
        record = pair('stale')
        record['lease']['post'] = [81, 'tailscale0', 0]
        self.reject(record)

    def test_millisecond_bracket(self):
        for expiry in ('6s900ms', '6s990ms'):
            with self.subTest(expiry=expiry):
                record = pair(milliseconds=True)
                record['listing'] = record['listing'].replace('6s950ms', expiry)
                self.reject(record)

    def test_duplicate_selectors_and_ambiguity(self):
        for suffix in ('\nsocket cgroupv2 level 1 "vpntransport.slice"', '\x00', 'é'):
            record = pair()
            record['listing'] += suffix
            self.reject(record)
        for field in ('before', 'listing', 'after'):
            self.reject(pair() | {field: 'x' * (adapter.LIMIT + 1)})

    def test_budget_and_expiry(self):
        self.reject(pair() | dict(end=[3000, 2900]))  # no acknowledgment at 2000 ms
        self.reject(pair() | dict(end=[1201, 1000]))  # 101 ms of clock divergence
        record = pair()
        for key in ('before', 'after'):
            record[key] = record[key].replace('"expires": 6', '"expires": 5')
        record['listing'] = record['listing'].replace('expires 6s', 'expires 5s')
        self.reject(record)  # internally agreeing but only a partial duration
        self.reject(pair() | dict(phase='audit', start=[3600, 3500], end=[3601, 3501]))

    def test_unconditional_drop(self):
        r = pair('closed')
        r['phase'] = 'boot'
        self.reject(r)
        rows = POLICY[:4] + [dict(set=named_set(POLICY, 'lease'))]
        r['before'] = r['after'] = json.dumps(dict(nftables=rows))
        r['listing'] = (
            r['listing'].split('    set recovery4 {')[0]
            + '    chain output {'
            + r['listing'].split('    chain output {')[1]
        )
        lines = r['listing'].split('    chain transport {')[0].splitlines() + ['}']
        r['listing'] = '\n'.join(line for line in lines if ' comment ' not in line)
        self.assertIsNone(adapter.check(r, POLICY).timer)
        self.reject(r | dict(phase='closed'))


class LabTraceTests(unittest.TestCase):
    def test_loss_before_or_after_install(self):
        self.enterContext(patch.object(kernel.socket, 'if_nametoindex', return_value=73))
        self.enterContext(patch.object(capture, 'identity', return_value=[73, 'tailscale0', 0]))
        self.enterContext(patch.object(capture, 'clock', return_value=[1100, 1000]))
        for quiet in ([False], [True, False]):
            exp = kernel.Experiment('window', StringIO(), POLICY)
            exp.nft = Mock()
            r = pair()
            exp.nft.listing.side_effect = [r['before'], r['listing'], r['after']]
            with patch.object(capture, 'quiet', side_effect=quiet), self.assertRaises(ValueError):
                exp.observe('install', Mock(), seconds=8)
            self.assertEqual(exp.nft.batch.call_count, int(quiet[0]))
            with patch.object(capture, 'links', side_effect=OSError()), self.assertRaises(OSError):
                exp.close()
            exp.nft.batch.assert_called_with('flush set inet vpn_guard lease\n')
            self.assertFalse(exp.readings)

    def test_preflight_delay_never_submits(self):
        exp = kernel.Experiment('expiry', StringIO(), POLICY)
        exp.nft = Mock()
        self.enterContext(patch.object(kernel.socket, 'if_nametoindex', return_value=73))
        self.enterContext(patch.object(capture, 'identity', return_value=[73, 'tailscale0', 0]))
        self.enterContext(patch.object(capture, 'quiet', return_value=True))
        self.enterContext(patch.object(capture, 'clock', return_value=[6000, 6000]))
        with self.assertRaises(ValueError):
            exp.observe('install', Mock(), seconds=3, oldest=[999, 999])
        exp.nft.batch.assert_not_called()

    def test_expiry_trace_deadlines(self):
        def sample(phase, start):
            r = pair(phase)
            r.update(start=[start, start], end=[start + 100, start + 100])
            if r['lease']:
                r['lease'].update(seconds=3, oldest=[500, 500], submitted=[1600, 1600])
                for key in ('before', 'after', 'listing'):
                    r[key] = (
                        r[key]
                        .replace('"timeout": 7', '"timeout": 3')
                        .replace('"expires": 6', '"expires": 2')
                        .replace('7s expires 6s', '3s expires 2s')
                    )
            return r

        def stream(confirmation, last):
            records = [
                sample('closed', 300),
                sample('install', 1600),
                sample('audit', 1800),
                sample('closed', confirmation),
                sample('closed', last),
            ]
            return BytesIO(('expiry\n' + ''.join(json.dumps(r) + '\n' for r in records)).encode())

        self.assertEqual(adapter.replay(stream(4700, 10750), POLICY), 'expiry')
        for broken in (stream(10401, 10750), stream(4700, 10600)):
            with self.assertRaises(ValueError):
                adapter.replay(broken, POLICY)

    def test_capture_sequence_and_round_trip(self):
        # Drive the actual guest recording path with inert reads and clocks.
        stream = StringIO()
        exp = kernel.Experiment('window', stream, POLICY)
        exp.nft = Mock()
        self.enterContext(patch.object(kernel.socket, 'if_nametoindex', return_value=73))
        identity = self.enterContext(
            patch.object(capture, 'identity', return_value=[73, 'tailscale0', 0])
        )
        self.enterContext(patch.object(capture, 'quiet', return_value=True))
        clock = self.enterContext(patch.object(capture, 'clock'))
        for i, phase in enumerate(('closed', 'install', 'audit', 'audit', 'closed')):
            tick = 800 + i * 200
            start = [[tick, tick]] * (2 if phase == 'install' else 1)
            clock.side_effect = start + [[tick + 100, tick + 100], [tick + 101, tick + 101]]
            record = pair(phase)
            exp.nft.listing.side_effect = [
                record[k]
                .replace('"timeout": 7', '"timeout": 8')
                .replace('"expires": 6', '"expires": 7')
                .replace('7s expires 6s', '8s expires 7s')
                for k in ('before', 'listing', 'after')
            ]
            exp.observe(phase, Mock(), seconds=8, flush=i == 4)
        adapter.complete('window', exp.readings)
        self.assertEqual(exp.nft.listing.call_args_list, [call(False), call(True), call(False)] * 5)
        self.assertEqual(
            exp.nft.batch.call_args_list,
            [
                call('add element inet vpn_guard lease { 73 timeout 8s }\n'),
                call('flush set inet vpn_guard lease\n'),
            ],
        )
        self.assertEqual(identity.call_args_list, [call(73, False)] * 6)
        raw = stream.getvalue().encode('ascii')
        self.assertEqual(adapter.replay(BytesIO(raw), POLICY), 'window')
        for broken in (
            raw[:-1],
            raw + raw,
            raw.replace(b'window', b'expiry'),
            raw.replace(b'"phase":', b'"phase":"closed","phase":', 1),
        ):
            with self.assertRaises(ValueError):
                adapter.replay(BytesIO(broken), POLICY)

    def test_renewal_or_changed_baseline(self):
        first = adapter.check(pair(), POLICY)
        for change in ('index', 'handles', 'origin', 'residual'):
            audit = pair('audit')
            if change == 'index':
                audit['lease'].update(
                    index=90, pre=[90, 'tailscale0', 0], post=[90, 'tailscale0', 0]
                )
            elif change == 'handles':
                for key in ('before', 'after', 'listing'):
                    audit[key] = (
                        audit[key]
                        .replace('handle 101', 'handle 303')
                        .replace('"handle": 101', '"handle": 303')
                    )
            elif change == 'origin':
                audit['lease']['oldest'] = [700, 600]
            else:
                for key in ('before', 'after'):
                    audit[key] = audit[key].replace('"expires": 6', '"expires": 7')
                audit['listing'] = audit['listing'].replace('expires 6s', 'expires 7s')
            adapter.check(audit, POLICY)  # internally consistent, but not this installation
            with self.assertRaises(ValueError):
                adapter.check(audit, POLICY, first)

    def test_packet_controls_and_both_peers(self):
        pairs = {
            key: [True, True]
            for key in (
                '4/tcp/43000',
                '4/udp/43001',
                '6/tcp/43002',
                '6/udp/43003',
                '4/udp/43100',
                '6/udp/43101',
            )
        }
        pairs.update(
            {
                key: [False, False]
                for key in ('4/udp/43102', '6/udp/43103', '4/udp/43104', '6/udp/43105')
            }
        )
        adapter.packets(pairs)
        for key, sides in pairs.items():
            missing = pairs.copy()
            del missing[key]
            for broken in (
                missing,
                pairs | {key: sides[:1]},
                pairs | {key: [False, True]},
                pairs | {key: [True, False]},
                pairs | {key: [0, 0]},
                pairs | {key: [not sides[0]] * 2},
            ):
                with self.assertRaises(ValueError):
                    adapter.packets(broken)


if __name__ == '__main__':
    unittest.main()
