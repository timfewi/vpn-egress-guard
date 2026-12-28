"""Internal fixtures only. There is deliberately no report writer or CLI bypass."""

from copy import deepcopy
from datetime import datetime
import itertools


def fixture(api, schema, pins):
    n = itertools.count()

    def example(rule):
        if rule == {'$ref': '#/$defs/timestamp'}:
            return '2030-01-02T00:00:00Z'
        rule = api.resolve(schema, rule)
        if 'const' in rule:
            return rule['const']
        if rule['type'] == 'integer':
            return rule['minimum']
        if rule['type'] == 'string':
            text = api.digest(f'fixture {next(n)}'.encode())
            return text[:40] if '{40}' in rule['pattern'] else text
        return {key: example(child) for key, child in rule['properties'].items()}

    report = example(schema)
    record = report['record']
    source, integration, files, _ = pins
    record.update(
        source=source,
        finished_at='2030-01-02T03:00:00Z',
        reviewed_at='2030-01-02T04:00:00Z',
        expires_at='2030-01-10T00:00:00Z',
    )
    record['costs']['samples'] = 3600
    # Just inside each strict deadline so each limit is tested independently.
    for phase in ('lab', 'hardware'):
        for sample in record[phase]['endpoint_timings'].values():
            sample.update(
                mutation_ns=149_999_999,
                json_before_ns=149_999_999,
                text_ns=149_999_999,
                json_after_ns=149_999_999,
                bracket_ns=449_999_999,
                through_read_ns=599_999_999,
                total_ns=1_999_999_999,
            )
    for table in ('measured', 'budget'):
        record['costs'][table]['https_per_hour'] = 13200
        record['costs'][table]['dns_per_hour'] = 26400
    for event in record['timings'].values():
        event.update(
            oldest_ms=50,
            submission_ms=1050,
            effective_by_ms=1100,
            last_allowed_ms=4040,
            effective_expiry_ms=4050,
            detected_ms=4070,
            confirmed_ms=4120,
            through_ms=10200,
            error_ms=6,
        )
    for key, install in record['approved'].items():
        review = install['review']
        record['lab'][key] = review['sha256']
        review['integration'] = integration
        review['members'].update(files)
        review['members']['SHA256SUMS'] = api.manifest(review['members'])
    candidate = record['approved']['candidate']
    old = record['approved']['previous']
    old['nar'] = candidate['nar']
    record['recovery']['restored_generation'] = old['generation']
    new = candidate['review']
    new['revision'] = source['revision']
    record['observed'] = record['approved']
    for build in record['builds'].values():
        build.update(source=source, members=new['members'], sha256=new['sha256'])
    report['record_sha256'] = api.digest(api.canonical(record))
    return api.decode(api.canonical(report))  # independent nested values


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, RecursionError):
        return
    raise AssertionError('unexpected acceptance')


def run(api, schema):
    now = datetime(2030, 1, 3, tzinfo=api.UTC)
    pins = api.pinned('1' * 40, '2' * 40)
    report = fixture(api, schema, pins)
    api.shape(schema, schema, report)
    api.validate(report, pins, now)
    reject(api.validate, report, api.pinned('3' * 40, '2' * 40), now)
    reject(api.validate, report, pins, datetime(2030, 1, 10, tzinfo=api.UTC))
    for raw in (
        b'',
        b'\xff',
        b'{"a":{"b":1,"\\u0062":0}}',
        b'NaN',
        b'-Infinity',
        b'1.0',
        b'1e9',
        b'0' + b' ' * api.LIMIT,
        b'[' * 5000 + b']' * 5000,
    ):
        reject(api.decode, raw)

    # Walk the *complete* object, not just one instance of each schema type.
    # Omit and corrupt every required value and try an extension at every level.
    def mutations(obj):
        obj['ready'] = True
        reject(api.shape, schema, schema, report)
        del obj['ready']
        total = 0
        for key in list(obj):
            original = obj.pop(key)
            reject(api.shape, schema, schema, report)
            obj[key] = (
                int(original)
                if type(original) is bool
                else False
                if type(original) is int
                else None
            )
            reject(api.shape, schema, schema, report)
            obj[key] = original
            total += 1
            if type(original) is dict:
                total += mutations(original)
        return total

    fields = mutations(report)
    api.validate(report, pins, now)
    # Re-seal the record to exercise semantic checks, not just digest failure.
    bad = api.digest(b'mismatch')
    data = report['record']
    pair = data['approved']['candidate']
    first = data['builds']['first']
    cases = (
        ('kind', 'synthetic'),
        ('format', True),
        ('exceptions', 1),
        ('pending', 1),
        ('source.target', 'aarch64-linux'),
        ('source.revision', '0' * 40),
        ('source.locks.Cargo.lock', bad),
        ('builds.first.tools.rustc', '1.2.3'),
        ('builds.first.builder', data['builds']['second']['builder']),
        ('builds.second.store', first['store']),
        ('builds.second.output', first['output']),
        ('builds.second.shared_outputs', True),
        ('builds.first.clean', False),
        ('builds.first.sha256', bad),
        ('builds.second.members.bin/vpnctl', bad),
        ('builds.second.built_at', '2030-01-02T03:00:00Z'),
        ('approved.previous.review.revision', pair['review']['revision']),
        ('observed.previous.nar.glibc', bad),
        ('observed.candidate.review.policy.profile', bad),
        ('observed.candidate.review.helpers.kernel', '/unknown'),
        ('observed.candidate.rendered_units.systemd/vpn-egress-guard.socket', bad),
        ('reviewed_at', '2030-02-29T00:00:00Z'),
        ('reviewed_at', '2030-01-09T00:00:00Z'),
        ('expires_at', '2030-02-02T00:00:00Z'),
        ('lab.candidate', bad),
        ('hardware.cases.browser_namespace.result', 'skipped'),
        ('lab.cases.boot.positive6', 0),
        ('lab.cases.boot.leaks', 1),
        ('lab.cases.dns.capture_drops', 1),
        ('hardware.cases.verifier.result', 'failed'),
        ('hardware.cases.verifier.peer_capture', data['lab']['cases']['dns']['peer_capture']),
        ('lab.cases.recovery_fresh.trials6', 0),
        ('hardware.cases.recovery_preexisting.trials4', 0),
        ('lab.cases.recovery_wrong_listener_slice.positive4', 0),
        ('hardware.cases.recovery_wrong_peer.positive6', 0),
        ('lab.cases.recovery_expiry.result', 'simulated'),
        ('hardware.cases.recovery_restored.result', 'skipped'),
        ('hardware.cases.recovery_application_closed.leaks', 1),
        ('lab.cases.recovery_rollback.leaks', 1),
        ('lab.endpoint_timings.1.mutation_ns', 150_000_000),
        ('hardware.endpoint_timings.2.json_before_ns', 150_000_000),
        ('lab.endpoint_timings.64.text_ns', 150_000_000),
        ('hardware.endpoint_timings.64.json_after_ns', 150_000_000),
        ('lab.endpoint_timings.2.text_ns', 0),
        ('hardware.endpoint_timings.1.bracket_ns', 450_000_000),
        ('lab.endpoint_timings.64.through_read_ns', 600_000_000),
        ('hardware.endpoint_timings.64.total_ns', 2_000_000_000),
        ('lab.endpoint_timings.1.bracket_ns', 449_999_996),
        ('hardware.endpoint_timings.2.through_read_ns', 599_999_997),
        ('lab.endpoint_timings.64.total_ns', 599_999_999),
        ('hardware.endpoint_timings.64.trace', data['lab']['endpoint_timings']['1']['trace']),
        ('lab.endpoint_timings.2.trace', data['timings']['expiry']['trace']),
        (
            'hardware.endpoint_timings.1.trace',
            data['hardware']['cases']['recovery_fresh']['observations'],
        ),
        ('timings.expiry.through_ms', 10050),
        ('timings.expiry.detected_ms', 4200),
        ('timings.expiry.last_allowed_ms', 4100),
        ('costs.max_recheck_ms', 3001),
        ('costs.locked.https_per_hour', 1),
        ('costs.locked_samples', 3599),
        ('costs.measured.dns_per_hour', 20),
        ('costs.locked.peak_rss_kib', 2),
        ('finished_at', '2030-01-02T01:59:59Z'),
        ('costs.measured.cpu_millicores', 2),
        ('recovery.direct', True),
        ('recovery.restored_generation', pair['generation']),
        ('recovery.restored_grants', 1),
    )

    def invalid(changed):
        changed['record_sha256'] = api.digest(api.canonical(changed['record']))
        api.shape(schema, schema, changed)
        api.validate(changed, pins, now)

    for path, value in cases:
        changed = deepcopy(report)
        obj = changed['record']
        while path not in obj:
            key, path = path.split('.', 1)
            obj = obj[key]
        obj[path] = value
        reject(invalid, changed)
    for table, key, wrong in [
        ('policy', 'links', pins[3]),
        ('integration', 'units.nix', bad),
        ('members', 'SHA256SUMS', bad),
    ]:
        changed = deepcopy(report)
        for name in ('approved', 'observed'):
            changed['record'][name]['previous']['review'][table][key] = wrong
        reject(invalid, changed)
    changed = deepcopy(report)
    changed['record']['timings']['late_write'].update(effective_expiry_ms=10045, confirmed_ms=10050)
    reject(invalid, changed)
    changed = deepcopy(report)
    changed['receipts']['owner'] = changed['receipts']['source']
    reject(invalid, changed)
    changed = deepcopy(report)
    changed['record_sha256'] = bad
    reject(api.validate, changed, pins, now)
    print(f'Evidence self-test passed: {fields} required fields removed and corrupted individually')
