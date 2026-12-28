"""Synthetic trace checks only, not guest qualification."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapter_test
import budget


FIXTURE = json.loads((HERE.parent / 'tests/fixtures/native.json').read_text())
MS = 1_000_000


def sample(count, origin):
    links, rows = budget.scaled(FIXTURE, count)
    record = adapter_test.pair('closed')
    text = record['listing']
    for number in (25, 26):
        text = text.replace(f'guard-{number}"', f'guard-{number + 3 * (count - 2)}"')
    # Supply independent rule lines and synthetic handles unlike the template.
    first = text.index('        ip6 daddr 2606:4700::4 ')
    last = text.index('\n', text.index('"guard-24"'))
    lines = []
    for address in links['transport'][1:]:
        for service in ('tcp dport 443', 'udp dport 3478', 'udp dport 41641'):
            label = 22 + len(lines)
            rule = next(
                row['rule']
                for row in rows
                if row.get('rule', {}).get('comment') == f'guard-{label}'
            )
            rule['handle'] = 5000 + label
            lines.append(
                f'ip6 daddr {address} {service} accept comment "guard-{label}" # handle {5000 + label}'
            )
    record['listing'] = text[:first] + '\n'.join(lines) + text[last:]
    record['before'] = record['after'] = json.dumps(dict(nftables=rows))

    def point(offset):
        return [t * MS + offset for t in (origin, origin - 100)]

    calls = [
        dict(name=name, start=point(i * 150 * MS), end=point((i + 1) * 150 * MS - 1))
        for i, name in enumerate(('close', 'before', 'listing', 'after'))
    ]
    record.update(start=[origin, origin - 100], end=[origin + 599, origin + 499])
    return dict(count=count, calls=calls, record=record, start=point(0), end=point(2000 * MS - 1))


class BudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = [sample(n, i * 2000) for i, n in enumerate((1, 2, 64), 1)]

    def test_inventory(self):
        source = deepcopy(FIXTURE)
        for count in (1, 2, 64):
            links, rows = budget.scaled(source, count)
            self.assertEqual(len(set(links['transport'])), count)
            self.assertEqual(links['transport'][0], '8.8.4.4')
            self.assertEqual(len(rows), len(FIXTURE['image']['nftables']) + 3 * (count - 2))
        self.assertEqual(links['transport'][-1], '2606:4700:abcd:aaaa:bbbb:cccc:dddd:103f')
        self.assertEqual(budget.scaled(source, 2), (FIXTURE['links'], FIXTURE['image']['nftables']))
        self.assertEqual(source, FIXTURE)
        for count in (True, 2.0, 0, 3, 65):
            self.assertRaises(ValueError, budget.scaled, source, count)

    def test_just_inside_all_bounds(self):
        budget.check(self.samples, FIXTURE)
        self.assertEqual(
            budget.timing(self.samples[0]),
            dict(
                mutation_ns=150 * MS - 1,
                json_before_ns=150 * MS - 1,
                text_ns=150 * MS - 1,
                json_after_ns=150 * MS - 1,
                bracket_ns=450 * MS - 1,
                through_read_ns=600 * MS - 1,
                total_ns=2000 * MS - 1,
            ),
        )

    def test_strict_bounds_each_clock(self):
        for clock in (0, 1):
            for i in range(4):
                trace = deepcopy(self.samples[0])
                trace['calls'][i]['end'][clock] += 1
                self.assertRaises(ValueError, budget.timing, trace)
            trace = deepcopy(self.samples[0])
            trace['end'][clock] += 1
            self.assertRaises(ValueError, budget.timing, trace)
            for index in (0, 1):
                trace = deepcopy(self.samples[0])
                # Separate the two aggregate limits without exceeding any helper limit.
                trace['calls'][0]['end'][clock] -= 2
                trace['calls'][1]['end'][clock] -= 2
                if index:
                    trace['calls'][1]['start'][clock] -= 1
                else:
                    trace['calls'][3]['start'][clock] += 2
                    trace['calls'][3]['end'][clock] += 1
                    trace['calls'][1]['start'][clock] += 1
                    trace['record']['end'][clock] += 1
                self.assertRaises(ValueError, budget.timing, trace)

    def test_order_and_shape(self):
        a, b, c = self.samples
        for bad in (
            [a, b],
            [a, b, c, c],
            [b, a, c],
            [a, b, b],
            (a, b, c),
            [a, sample(2, 3999), c],
            [dict(a, count=True), b, c],
        ):
            self.assertRaises(ValueError, budget.check, bad, FIXTURE)
        calls = a['calls']
        for bad in (
            calls[:-1],
            calls[::-1],
            calls * 2,
            tuple(calls),
            [dict(calls[0], extra=1), *calls[1:]],
            [None] * 4,
        ):
            self.assertRaises(ValueError, budget.timing, dict(a, calls=bad))
        for bad in (dict(a, extra=1), dict(a, start=[False, 0]), dict(a, end=[1]), {}):
            self.assertRaises(ValueError, budget.timing, bad)

    def test_retrograde_zero_overlap_and_cumulative_skew(self):
        trace = deepcopy(self.samples[0])
        trace['end'] = trace['calls'][-1]['end']
        self.assertRaises(ValueError, budget.timing, trace)
        for boundary in (0, 1):
            # Contiguous calls but opposite clocks give the longer spans.
            # Neither clock exceeds a deadline in isolation.
            trace = deepcopy(self.samples[0])
            for i, call in enumerate(trace['calls']):
                call['start'] = [t + i * MS for t in trace['start']]
                call['end'] = [t + MS for t in call['start']]
            trace['calls'][boundary]['end'][0] += 1
            trace['calls'][boundary + 1]['start'][0] += 1
            self.assertRaises(ValueError, budget.timing, trace)
        for delta in (-1, 0):
            trace = deepcopy(self.samples[0])
            call = trace['calls'][0]
            call['end'][1] = call['start'][1] + delta
            self.assertRaises(ValueError, budget.timing, trace)
        trace = deepcopy(self.samples[0])
        trace['calls'][1]['start'][0] -= 2
        trace['calls'][1]['end'][0] -= 2
        self.assertRaises(ValueError, budget.timing, trace)
        trace = deepcopy(self.samples[0])
        for i, call in enumerate(trace['calls']):
            call['start'][0] -= i * 30 * MS
            call['end'][0] -= (i + 1) * 30 * MS
        trace['end'][0] -= 120 * MS
        trace['record']['end'][0] -= 120
        self.assertRaises(ValueError, budget.timing, trace)

    def test_stale_partial_and_unclosed(self):
        a, b, c = self.samples
        record = c['record']
        for change in (
            dict(start=[6000, 5901]),
            dict(end=[6598, 6499]),
            dict(end=[8000, 7900]),
            dict(phase='install'),
            dict(lease={}),
            dict(after='{}'),
            dict(listing=record['listing'].replace('guard-210', 'guard-211')),
            {k: b['record'][k] for k in ('before', 'listing', 'after')},
        ):
            bad = dict(c, record=dict(record, **change))
            self.assertRaises(ValueError, budget.check, [a, b, bad], FIXTURE)


if __name__ == '__main__':
    unittest.main()
