"""Pure checks for ordered closed-policy measurements. No helper execution."""

from copy import deepcopy
from ipaddress import ip_address

import adapter
from adapter import fields, integer, require


COUNTS = (1, 2, 64)
MS = 1_000_000
CALLS = ('close', 'before', 'listing', 'after')


def scaled(fixture, count):
    """Expand the public policy's IPv6 service triplet, not a measured image."""
    require(integer(count) in COUNTS)
    try:
        links = deepcopy(fixture['links'])
        rows = deepcopy(fixture['image']['nftables'])
        require(type(rows) is list and type(links['transport']) is list)
        v4, v6 = links['transport']
        require(ip_address(v4).version == 4 and ip_address(v6).version == 6)
        labels = [row.get('rule', {}).get('comment') for row in rows]
        start = labels.index('guard-22')
        require(labels[start : start + 3] == ['guard-22', 'guard-23', 'guard-24'])
        if count == 2:
            return links, rows
        for label in (25, 26):
            rule = rows[labels.index(f'guard-{label}')]['rule']
            rule['comment'] = f'guard-{label + 3 * (count - 2)}'
        links['transport'] = [v4]
        peers = []
        for i in range(1, count):
            address = f'2606:4700:abcd:aaaa:bbbb:cccc:dddd:{0x1000 + i:x}'
            links['transport'].append(address)
            for row in deepcopy(rows[start : start + 3]):
                label = 22 + len(peers)
                rule = row['rule']
                rule['comment'] = f'guard-{label}'
                rule['handle'] = 1000 + label  # placeholder, replaced by adapter.image
                rule['expr'][0]['match']['right'] = address
                peers.append(row)
        rows[start : start + 3] = peers
        return links, rows
    except (AttributeError, TypeError, KeyError, IndexError, RecursionError) as error:
        raise ValueError('invalid policy template') from error


def span(start, end, limit=None):
    for pair in (start, end):
        require(type(pair) is list and len(pair) == 2)
    boot, awake = (integer(b) - integer(a) for a, b in zip(start, end))
    require(min(boot, awake) >= 0 and abs(boot - awake) <= 100 * MS)
    if limit is not None:
        require(min(boot, awake) > 0 and max(boot, awake) < limit * MS)
    return max(boot, awake)


def _millis(pair):
    return [value // MS for value in pair]


def timing(sample):
    """Check one serial trace and report the slower clock for each span in ns."""
    fields(sample, 'count', 'start', 'calls', 'record', 'end')
    require(integer(sample['count']) in COUNTS)
    start, calls, end = sample['start'], sample['calls'], sample['end']
    require(type(calls) is list and len(calls) == len(CALLS))
    last = start
    durations = []
    for call, name in zip(calls, CALLS):
        fields(call, 'name', 'start', 'end')
        require(type(call['name']) is str and call['name'] == name)
        span(last, call['start'])
        durations.append(span(call['start'], call['end'], 150))
        # Check both fixed windows at every boundary, not just at completion.
        for now in (call['start'], call['end']):
            span(start, now)
            if name != 'close':
                span(calls[1]['start'], now)
        last = call['end']
    span(last, end, 2000)  # validation cannot have taken zero time
    total = span(start, end, 2000)
    record = sample['record']
    require(type(record) is dict and record.get('phase') == 'closed')
    require(record.get('start') == _millis(start))
    adapter.elapsed(record['start'], record.get('end'))
    adapter.elapsed(_millis(last), record['end'])
    adapter.elapsed(record['end'], _millis(end))
    bracket = span(calls[1]['start'], last, 450)
    through = span(start, last, 600)
    require(sum(durations[1:]) <= bracket and durations[0] + bracket <= through < total)
    return dict(
        mutation_ns=durations[0],
        json_before_ns=durations[1],
        text_ns=durations[2],
        json_after_ns=durations[3],
        bracket_ns=bracket,
        through_read_ns=through,
        total_ns=total,
    )


def check(samples, fixture):
    require(type(samples) is list and len(samples) == len(COUNTS))
    previous = None
    for sample, count in zip(samples, COUNTS):
        timing(sample)
        require(sample['count'] == count)
        if previous is not None:
            span(previous, sample['start'])
        _, policy = scaled(fixture, count)
        require(not any(adapter.check(sample['record'], policy).observations))
        previous = sample['end']
