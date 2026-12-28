"""Pure checks for disposable lab records. No helper, IPC or authorization path."""

from copy import deepcopy
from dataclasses import dataclass
from ipaddress import ip_address
import json
from pathlib import Path
import re
import sys


LIMIT = 512 * 1024
MAX_AUDITS = 8_000 // 50 + 1  # one per 50 ms plus the final confirmation
PHASES = {
    'boot': ('boot',),
    'closed': ('closed',),
    'expiry': ('closed', 'install', 'audit', 'closed', 'closed'),
    'changes': ('closed', 'install', 'audit', 'stale', 'stale', 'closed'),
    'window': ('closed', 'install', 'audit', 'closed'),
}


def require(ok):
    if not ok:
        raise ValueError('inconsistent lab evidence')


def unique(items):
    obj = dict(items)
    require(len(items) == len(obj))
    return obj


def invalid_number(_):
    raise ValueError('integer required')


def decode(text):
    return json.loads(
        text, object_pairs_hook=unique, parse_float=invalid_number, parse_constant=invalid_number
    )


def exact(actual, expected):
    # Python otherwise treats booleans as integers, including in nested objects.
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True))


def fields(obj, *keys):
    require(type(obj) is dict and obj.keys() == set(keys))


def integer(value, low=0, high=2**63 - 1):
    require(type(value) is int and low <= value <= high)
    return value


def witness(family, address, port, identifier, expires):
    require(type(address) is str and '%' not in address)
    address = ip_address(address)
    require(address.version == family)
    integer(expires, 0, 2)
    return address, integer(port, 1, 65535), integer(identifier, 0, 2**32 - 1)


def witnesses(family, entries):
    require(type(entries) is list and len(entries) <= 128)
    seen = set()
    for entry in entries:
        fields(entry, 'elem')
        item = entry['elem']
        fields(item, 'val', 'expires')
        fields(item['val'], 'concat')
        key = item['val']['concat']
        require(type(key) is list and len(key) == 3)
        seen.add(witness(family, *key, item['expires']))
    require(len(seen) == len(entries))
    return seen


def image(text, policy, boot):
    data = decode(text)
    fields(data, 'nftables')
    rows = data['nftables']
    expected = deepcopy(policy)
    if boot:
        expected = [
            item
            for item in expected
            if 'rule' not in item
            and item.get('chain', {}).get('name') not in ('transport', 'recovery_observe')
            and item.get('set', {}).get('name') not in ('recovery4', 'recovery6')
        ]
    require(type(rows) is list and len(rows) == len(expected))
    release = rows[0]['metainfo']['release_name']
    require(type(release) is str and release.isprintable() and 0 < len(release) <= 80)
    expected[0]['metainfo']['release_name'] = release
    handles = set()
    observed = set()
    for actual, wanted in zip(rows[1:], expected[1:], strict=True):
        (kind,) = wanted
        handle = integer(actual[kind]['handle'], 1, 2**64 - 1)
        require((kind, handle) not in handles)
        handles.add((kind, handle))
        wanted[kind]['handle'] = handle
        if kind == 'set':
            name = wanted[kind]['name']
            elements = actual[kind].pop('elem', [])
            if name == 'lease':
                exact(wanted[kind].pop('elem'), [])
                entries = elements
            else:
                observed.update(witnesses({'recovery4': 4, 'recovery6': 6}[name], elements))
                # Expired keys disappear before the kernel reclaims their slots.
                allocated = integer(actual[kind].pop('count', 128), 1, 128)
                require(len(elements) <= allocated)
    exact(rows, expected)
    return rows, entries, observed


def operand(value):
    if type(value) is not dict:
        return str(value)
    if 'set' in value:
        return '{ ' + ', '.join(map(operand, value['set'])) + ' }'
    p = value['prefix']
    return f"{p['addr']}/{p['len']}"


def concat(value):
    return ' . '.join(
        'ct ' + part['ct']['key']
        if 'ct' in part
        else '{protocol} {field}'.format(**part['payload'])
        for part in value['concat']
    )


def expression(expr):
    if 'set' in expr:
        operation = expr['set']
        return f"{operation['op']} {operation['set']} {{ {concat(operation['elem'])} }}"
    if 'accept' in expr:
        return 'accept'
    if 'jump' in expr:
        return 'jump ' + expr['jump']['target']
    test = expr['match']
    left, right = test['left'], test['right']
    if 'concat' in left:
        return concat(left) + ' ' + right
    if 'socket' in left:
        return 'socket cgroupv2 level 1 ' + json.dumps(right)
    if 'ct' in left:
        return 'ct state ' + hex(right) if left['ct']['key'] == 'state' else f'ct direction {right}'
    if 'meta' in left:
        key = left['meta']['key']
        if key in ('iifname', 'oifname'):
            return key + ' ' + json.dumps(right)
        name = key if key == 'oif' else 'meta ' + key
    else:
        name = '{protocol} {field}'.format(**left['payload'])
        if name == 'tcp flags':
            return name + ' == ' + hex(right)
    return name + (' != ' if test['op'] == '!=' else ' ') + operand(right)


def witness_listing(lines, expected, family):
    start = len(expected)
    if not lines[start].startswith('elements = { '):
        return set()
    end = start
    while lines[end].endswith(','):
        end += 1
    block = lines[start : end + 1]
    require(block[-1].endswith(' }'))
    body = ' '.join(block).removeprefix('elements = { ').removesuffix(' }')
    entries = body.split(', ', 128)
    require(len(entries) <= 128)
    seen = set()
    for entry in entries:
        match = re.fullmatch(
            r'([a-fA-F0-9:.]+) \. ([1-9][0-9]{0,4}) \. '
            r'(0|[1-9][0-9]{0,9}) expires ([0-2])s',
            entry,
        )
        require(match)
        seen.add(witness(family, match[1], int(match[2]), int(match[3]), int(match[4])))
    require(len(seen) == len(entries))
    expected.extend(block)
    return seen


def listing(text, rows, timer):
    # Whole lines, not selector substrings. A comment or another rule cannot
    # supply a missing level. Each exact predicate stays on its own handle.
    handles = {
        row['name']: row['handle']
        for item in rows[1:]
        if 'rule' not in item
        for row in item.values()
    }
    lines = [line.strip(' \t') for line in text.split('\n') if line.strip(' \t')]
    expected = [
        f"table inet vpn_guard {{ # handle {handles['vpn_guard']}",
        f"set lease {{ # handle {handles['lease']}",
        'type iface_index',
        'flags timeout',
    ]
    if timer:
        element = lines[len(expected)]
        timer.corroborate(element)
        expected.append(element)
    expected.append('}')
    observed = set()
    for family in (4, 6):
        name = f'recovery{family}'
        if name in handles:
            protocol = 'ip' if family == 4 else 'ip6'
            expected.extend(
                [
                    f'set {name} {{ # handle {handles[name]}',
                    f'typeof {protocol} daddr . tcp sport . ct id',
                ]
            )
            size = lines[len(expected)]
            match = re.fullmatch(r'size 128(?:\t# count ([1-9][0-9]{0,2}))?', size)
            require(match)
            allocated = integer(int(match[1] or '128'), 1, 128)
            expected.extend([size, 'flags dynamic,timeout', 'timeout 2s'])
            keys = witness_listing(lines, expected, family)
            require(len(keys) <= allocated)
            observed.update(keys)
            expected.append('}')
    for item in rows:
        if 'chain' not in item:
            continue
        chain = item['chain']['name']
        expected.append(f'chain {chain} {{ # handle {handles[chain]}')
        if 'hook' in item['chain']:
            expected.append(
                'type filter hook {hook} priority {prio}; policy {policy};'.format(**item['chain'])
            )
        for row in rows:
            if 'rule' in row and row['rule']['chain'] == chain:
                rule = row['rule']
                body = ' '.join(map(expression, rule['expr']))
                expected.append(
                    f"{body} comment {json.dumps(rule['comment'])} # handle {rule['handle']}"
                )
        expected.append('}')
    require(lines == expected + ['}'])
    return observed


def elapsed(first, last):
    for pair in (first, last):
        require(type(pair) is list and len(pair) == 2)
        for value in pair:
            integer(value)
    boot, awake = (b - a for a, b in zip(first, last, strict=True))
    require(min(boot, awake) >= 0 and abs(boot - awake) <= 100)
    return boot


def residual(entries, name, seconds):
    require(type(entries) is list and len(entries) == 1)
    fields(entries[0], 'elem')
    item = entries[0]['elem']
    fields(item, 'val', 'timeout', 'expires')
    require(item['val'] == name)
    timeout = integer(item['timeout'])
    left = integer(item['expires'], 1, timeout)
    if timeout == seconds:
        return left * 1000, 1000
    require(timeout == seconds * 1000 and left > 20)
    return left, 20


@dataclass(frozen=True)
class Timer:
    grant: tuple
    actual: int
    name: str
    first: int
    last: int
    margin: int
    earliest: int
    latest: int

    def corroborate(self, line):
        seconds = self.grant[1]
        prefix = f'elements = {{ "{self.name}" timeout {seconds}s expires '
        if self.actual != self.grant[0] and not line.startswith(prefix):
            # Only in the deliberate stale negative can the unresolved
            # number also be printed without quotes in the text view.
            prefix = f'elements = {{ {self.name} timeout {seconds}s expires '
        require(line.startswith(prefix) and line.endswith(' }'))
        match = re.fullmatch(r'(?:([1-8])s)?(?:([1-9][0-9]{0,2})ms)?', line[len(prefix) : -2])
        require(match and (self.margin == 20 or not match[2]))
        left = 1000 * int(match[1] or 0) + int(match[2] or 0)
        require(self.last <= left <= self.first)


def active(record, before, after, duration, prior):
    lease = record['lease']
    fields(lease, 'index', 'seconds', 'oldest', 'submitted', 'pre', 'post')
    index = integer(lease['index'], 2, 2**31 - 1)
    seconds = integer(lease['seconds'], 1, 8)
    stale = record['phase'] == 'stale'
    actual = integer(lease['pre'][0], 2, 2**31 - 1)
    require((actual != index) == stale)
    exact(lease['pre'], [actual, 'tailscale0', index if stale else 0])
    exact(lease['post'], lease['pre'])
    # An unresolved old index is required only in the deliberate negative.
    name = str(index) if stale else 'tailscale0'
    first, margin = residual(before, name, seconds)
    last, other = residual(after, name, seconds)
    require(margin == other and 0 <= first - last <= duration + margin)
    origin, submitted = lease['oldest'], lease['submitted']
    start, end = record['start'], record['end']
    ttl = seconds * 1000
    require(elapsed(origin, submitted) + ttl <= 8000)
    elapsed(submitted, start)
    elapsed(origin, end)
    if record['phase'] == 'install':
        exact(start, submitted)
    require(start[0] + last - margin > end[0])
    earliest = max(submitted[0] + ttl, start[0] + first - margin)
    latest = end[0] + last + margin
    require(latest <= origin[0] + 10000)
    grant = (index, seconds, origin, submitted)
    if prior:
        require(grant == prior.grant and margin == prior.margin and first <= prior.last)
        if prior.name == name:
            require(prior.actual == actual)
        earliest, latest = max(earliest, prior.earliest), min(latest, prior.latest)
    require(earliest <= latest and end[0] < latest)
    return Timer(grant, actual, name, first, last, margin, earliest, latest)


@dataclass(frozen=True)
class Reading:
    base: list
    end: list
    timer: Timer | None
    observations: tuple


def check(record, policy, previous=None):
    try:
        fields(record, 'phase', 'before', 'listing', 'after', 'start', 'end', 'lease', 'continuity')
        require(record['continuity'] is True)
        for key in ('before', 'listing', 'after'):
            text = record[key]
            require(type(text) is str and text.isascii() and 0 < len(text) <= LIMIT)
        duration = elapsed(record['start'], record['end'])
        require(duration < 2000)
        phase = record['phase']
        base, before, first = image(record['before'], policy, phase == 'boot')
        second, after, last = image(record['after'], policy, phase == 'boot')
        exact(base, second)
        if previous:
            elapsed(previous.end, record['start'])
            exact(base, previous.base)
        if phase in ('closed', 'boot'):
            require(record['lease'] is None and before == after == [])
            timer = None
        else:
            require(phase in ('install', 'audit', 'stale'))
            timer = active(record, before, after, duration, previous.timer if previous else None)
        middle = listing(record['listing'], base, timer)
        # Only the dedicated, isolated SSH trial needs the actual keys.
        # Ordinary audits permit independent churn across the three views.
        return Reading(base, record['end'], timer, (first, middle, last))
    except (TypeError, KeyError, IndexError, RecursionError) as error:
        raise ValueError('malformed lab evidence') from error


def packets(pairs):
    # Per-flow capture presence [subject, peer]. The source port binds each
    # family and protocol to the corresponding echo or denial experiment.
    expected = {}
    for i, family in enumerate((4, 6)):
        for j, proto in enumerate(('tcp', 'udp')):
            expected[f'{family}/{proto}/{43000 + 2 * i + j}'] = [True, True]
        for base in (43100, 43102, 43104):
            expected[f'{family}/udp/{base + i}'] = [base == 43100] * 2
    exact(pairs, expected)


def complete(mode, readings):
    expected = PHASES[mode]
    if mode == 'window':
        count = len(readings) - 3
        require(1 <= count <= MAX_AUDITS)
        expected = ('closed', 'install') + ('audit',) * count + ('closed',)
    require(tuple(phase for phase, _ in readings) == expected)
    if mode in ('closed', 'boot'):
        return
    baseline, install = readings[0][1], readings[1][1]
    _, seconds, origin, submitted = install.timer.grant
    elapsed(baseline.end, origin)
    if mode == 'expiry':
        require(seconds == 3 and elapsed(origin, submitted) >= 1100)
        require(elapsed(submitted, readings[-2][1].end) >= 2700)
        require(elapsed(origin, readings[-2][1].end) <= 10000)
        require(elapsed(origin, readings[-1][1].end) > 10200)
    else:
        require(seconds == 8 and origin == submitted)
    elapsed(origin, readings[-1][1].end)


def replay(stream, policy):
    mode = stream.readline(32).decode('ascii').removesuffix('\n')
    readings = []
    require(mode in PHASES)
    limit = MAX_AUDITS + 3 if mode == 'window' else len(PHASES[mode])
    while len(readings) < limit:
        raw = stream.readline(4 * 1024 * 1024)
        if not raw:
            break
        require(raw.endswith(b'\n'))
        record = decode(raw.decode('ascii'))
        previous = readings[-1][1] if readings else None
        readings.append((record['phase'], check(record, policy, previous)))
    require(not stream.read(1))
    complete(mode, readings)
    return mode


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['packets']:
            raw = sys.stdin.buffer.read(4097)
            require(len(raw) <= 4096)
            packets(decode(raw.decode('ascii')))
            result = 'packets'
        else:
            require(len(sys.argv) == 1)
            source = Path(__file__).resolve().parents[1] / 'tests/fixtures/native.json'
            result = replay(sys.stdin.buffer, decode(source.read_bytes())['image']['nftables'])
    except (ValueError, KeyError, TypeError, RecursionError, OSError):
        sys.exit('invalid lab record')
    print('consistent lab record only:', result)
