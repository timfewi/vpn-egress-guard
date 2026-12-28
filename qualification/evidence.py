"""Offline consistency gate. No deployment, network, or report-selected lookups."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]
LIMIT = 256 * 1024
UTC = timezone.utc


def require(condition):
    if not condition:
        raise ValueError('inconsistent evidence')


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def invalid_number(_):
    raise ValueError('not an integer')


def decode(raw):
    require(0 < len(raw) <= LIMIT)
    # Bound work before invoking the decoder, regardless of Python's recursion
    # limit. The parser still checks the grammar and matching delimiters.
    quoted = escaped = False
    depth = 0
    for byte in raw:
        if escaped:
            escaped = False
        elif quoted and byte == 92:
            escaped = True
        elif byte == 34:
            quoted = not quoted
        elif not quoted and byte in b'[{':
            depth += 1
            require(depth <= 32)
        elif not quoted and byte in b']}':
            depth -= 1
            require(depth >= 0)
    return json.loads(
        raw.decode('utf-8'),
        object_pairs_hook=unique,
        parse_float=invalid_number,
        parse_constant=invalid_number,
    )


def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= LIMIT)
        data = stream.read(before.st_size + 1)
        require(len(data) == before.st_size and before.st_ctime_ns == os.fstat(fd).st_ctime_ns)
    return decode(data)


def resolve(schema, rule):
    if '$ref' not in rule:
        return rule
    require(list(rule) == ['$ref'] and rule['$ref'].startswith('#/$defs/'))
    return schema['$defs'][rule['$ref'][8:]]


def shape(schema, rule, value):
    # Only the closed vocabulary in the local schema. Unknown constraints
    # must not silently become no-ops. In particular, true is NOT integer 1.
    rule = resolve(schema, rule)
    if 'const' in rule:
        require(
            list(rule) == ['const']
            and type(value) is type(rule['const'])
            and value == rule['const']
        )
    elif rule['type'] == 'integer':
        require(
            rule.keys() == {'type', 'minimum', 'maximum'}
            and type(value) is int
            and rule['minimum'] <= value <= rule['maximum']
        )
    elif rule['type'] == 'string':
        require(
            rule.keys() == {'type', 'pattern'}
            and type(value) is str
            and re.fullmatch(rule['pattern'], value)
        )
    else:
        keys = {'type', 'required', 'properties', 'additionalProperties'}
        if rule is schema:
            keys.update(('$schema', '$defs'))
        require(
            rule.keys() == keys
            and rule['type'] == 'object'
            and type(value) is dict
            and rule['additionalProperties'] is False
            and rule['required'] == list(rule['properties'])
            and value.keys() == rule['properties'].keys()
        )
        for key, child in rule['properties'].items():
            shape(schema, child, value[key])


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('ascii')


def checkout():
    # Trusted clean local clone. Never pass a report field to Git, even as a ref.
    def git(*args):
        return (
            subprocess.check_output(
                [
                    'git',
                    '--no-optional-locks',
                    '--no-lazy-fetch',
                    '-c',
                    'core.fsmonitor=false',
                    '-c',
                    'core.hooksPath=/dev/null',
                    *args,
                ],
                cwd=ROOT,
                timeout=4,
                env={
                    'PATH': os.environ['PATH'],
                    'GIT_CONFIG_NOSYSTEM': '1',
                    'GIT_CONFIG_GLOBAL': '/dev/null',
                    'GIT_ALLOW_PROTOCOL': '',
                },
                stderr=subprocess.DEVNULL,
            )
            .decode('ascii')
            .strip()
        )

    require(git('rev-parse', '--show-toplevel') == str(ROOT))
    require(not git('status', '--porcelain=v1', '--untracked-files=normal'))
    return git('rev-parse', '--verify', 'HEAD'), git('rev-parse', '--verify', 'HEAD^{tree}')


def pinned(revision, tree):
    def file(name):
        return digest((ROOT / name).read_bytes())

    locks = ('Cargo.lock', 'Cargo.Bazel.lock', 'MODULE.bazel.lock', 'flake.lock')
    source = dict(
        revision=revision,
        tree=tree,
        target='x86_64-linux',
        version=tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version'],
        locks={name: file(name) for name in locks},
    )
    integration = {
        name: file('nix/' + name)
        for name in ('artifact.nix', 'bundle.py', 'module.nix', 'units.nix')
    }
    files = {
        str(p.relative_to(ROOT)): file(p) for p in (ROOT / 'systemd').rglob('*') if p.is_file()
    }
    files['policy/profile.example.toml'] = file('examples/profile.example.toml')
    lab_links = decode((ROOT / 'tests/fixtures/native.json').read_bytes())['links']
    return source, integration, files, digest(canonical(lab_links))


def manifest(members):
    return digest(
        ''.join(f'{members[k]}  {k}\n' for k in sorted(members) if k != 'SHA256SUMS').encode(
            'ascii'
        )
    )


def distinct(items):
    values = list(items)
    require(len(values) == len(set(values)))


def identities(record, pins):
    source, integration, files, lab_links = pins
    require(record['source'] == source and record['approved'] == record['observed'])
    new, old = (record['approved'][key] for key in ('candidate', 'previous'))
    review = new['review']
    require(review['revision'] == source['revision'] and new['nar'] == old['nar'])
    for key in ('revision', 'sha256'):
        require(review[key] != old['review'][key])
    require(
        new['generation'] != old['generation'] and review['members'] != old['review']['members']
    )
    for pair in (new, old):
        item = pair['review']
        members = item['members']
        require(item['integration'] == integration and files.items() <= members.items())
        require(members['SHA256SUMS'] == manifest(members))
        require(
            item['policy']['profile'] != files['policy/profile.example.toml']
            and item['policy']['links'] != lab_links
        )
        for name, value in item['policy'].items():
            require(value != digest(name.encode()))  # inert Nix evaluation input
        for table in (members, item['policy'], pair['nar'], pair['rendered_units']):
            distinct(table.values())
    first, second = (record['builds'][key] for key in ('first', 'second'))
    for build in (first, second):
        require(
            build['source'] == source
            and build['members'] == review['members']
            and build['sha256'] == review['sha256']
        )
    distinct(
        build[key] for build in (first, second) for key in ('builder', 'store', 'output', 'receipt')
    )
    require(
        record['lab']['candidate'] == review['sha256']
        and record['lab']['previous'] == old['review']['sha256']
    )
    require(record['recovery']['restored_generation'] == old['generation'])


def interval(record, now):
    def date(value):
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)

    start, end, review, expires = (
        date(record[k]) for k in ('started_at', 'finished_at', 'reviewed_at', 'expires_at')
    )
    require(start + timedelta(hours=2) <= end <= review <= now < expires)
    for build in record['builds'].values():
        built = date(build['built_at'])
        require(built <= start and expires - built <= timedelta(days=30))


def observations(record):
    # Separate evidence on both sides, with positive controls per family.
    evidence = [event['trace'] for event in record['timings'].values()]
    for phase in ('lab', 'hardware'):
        for case in record[phase]['cases'].values():
            evidence.extend(
                case[key] for key in ('subject_capture', 'peer_capture', 'observations')
            )
        for sample in record[phase]['endpoint_timings'].values():
            evidence.append(sample['trace'])
            reads = sample['json_before_ns'] + sample['text_ns'] + sample['json_after_ns']
            require(reads <= sample['bracket_ns'])
            require(
                sample['mutation_ns'] + sample['bracket_ns']
                <= sample['through_read_ns']
                < sample['total_ns']
            )  # validation after the final read
    distinct(evidence)
    for event in record['timings'].values():
        origin = event['oldest_ms']
        ceiling = origin + 10_000
        error = event['error_ms']
        require(
            origin
            < event['submission_ms']
            <= event['effective_by_ms']
            <= event['last_allowed_ms']
            <= event['effective_expiry_ms']
            <= event['confirmed_ms']
            < event['through_ms']
        )
        require(origin <= event['detected_ms'] <= event['confirmed_ms'])
        require(
            event['effective_expiry_ms'] + error <= ceiling
            and event['confirmed_ms'] <= ceiling
            and event['through_ms'] - error > ceiling
        )
    costs = record['costs']
    for mode in ('locked', 'measured'):
        require(all(v <= costs['budget'][k] for k, v in costs[mode].items()))
    # One uninterrupted active hour, no manual probes. Allow one round
    # straddling a sample boundary. Six challenge names per complete round.
    complete = 3_600_000 // 3000 - 1
    require(
        costs['measured']['https_per_hour'] >= complete * 11
        and costs['measured']['dns_per_hour'] >= complete * 6
    )


def validate(report, pins, now):
    data = report['record']
    require(report['record_sha256'] == digest(canonical(data)))
    distinct(report['receipts'].values())
    identities(data, pins)
    interval(data, now)
    observations(data)


def check(schema, report):
    shape(schema, schema, report)
    validate(report, pinned(*checkout()), datetime.now(UTC))


def main(args):
    schema = read(ROOT / 'qualification/schema.json')
    match args:
        case ['--self-test']:
            import runpy

            tests = runpy.run_path(str(ROOT / 'qualification/evidence_test.py'))
            tests['run'](sys.modules[__name__], schema)
        case ['check', path]:
            check(schema, read(path))
            print('structurally consistent only, authenticate provenance separately')
        case _:
            raise ValueError('invalid arguments')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        sys.exit('invalid or unavailable evidence')
