"""Check real test inventories and run the documented examples on both builds."""

import json
from pathlib import Path
import re
import subprocess
import sys


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def passed(text, suite, integration=True):
    announced = re.findall(r'^running (\d+) tests?$', text, re.MULTILINE)
    results = [line for line in text.splitlines() if line.startswith('test result:')]
    names = re.findall(r'^test (\S+) \.\.\. ok$', text, re.MULTILINE)
    count = len(names)
    summary = (
        f'test result: ok. {count} passed; 0 failed; 0 ignored; '
        '0 measured; 0 filtered out; finished in '
    )
    require(
        announced == [str(count)]
        and len(results) == 1
        and results[0].startswith(summary)
        and len(set(names)) == count
        and (count > 0) == integration,
        f'Empty, skipped, duplicate or incomplete tests in {suite}',
    )
    return sorted(names)


def cargo_inventory(text):
    # Cargo writes harness boundaries to stderr and results to stdout. Capture
    # both on one pipe so identical case names in different suites cannot hide
    # swaps, omissions or duplicate harness runs.
    sections = re.split(
        r'^ +Running (?:unittests )?([\w./-]+\.rs) \(.+\)$', text, flags=re.MULTILINE
    )
    require('test result:' not in sections[0], 'Missing Cargo harness header')
    inventory = {}
    for path, block in zip(sections[1::2], sections[2::2], strict=True):
        source = Path(path)
        integration = source.parent == Path('tests')
        names = passed(block, path, integration)
        if integration:
            label = f'//:{source.stem}_test'
            require(label not in inventory, 'Repeated Cargo suite')
            inventory[label] = names
    return inventory


def self_test():
    log = (
        '     Running tests/a.rs (bin/a)\nrunning 1 test\ntest one ... ok\n'
        'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n'
    )
    other = log.replace('a.rs', 'b.rs').replace('one', 'two')
    require(
        cargo_inventory(log + other) == {'//:a_test': ['one'], '//:b_test': ['two']},
        'Suite names lost',
    )
    for bad in (
        log + log,
        log.split('\n', 1)[1],
        log.replace('0 ignored', '1 ignored'),
        log.replace('0 filtered', '1 filtered'),
        log.replace('ok\n', 'ignored\n'),
        log.replace('1 test', '2 tests'),
        log.replace('1 passed', '0 passed'),
    ):
        try:
            cargo_inventory(bad)
        except SystemExit:
            continue
        raise SystemExit('Malformed test output accepted')


def demo(cli, simulator, expired):
    def run(*args, data=b''):
        return subprocess.check_output(args, input=data, timeout=30, env={})

    require(
        run(cli, 'explain', '--offline', 'examples/evidence.json') == b'ready\n', 'Expected ready'
    )
    require(run(cli, 'explain', '--offline', expired) == b'locked\n', 'Expected locked')
    require(
        run(cli, 'profile', 'validate', '--offline', 'examples/profile.example.toml') == b'valid\n',
        'Invalid disabled example',
    )
    trace = {'kind': 'trace', 'events': ['select', 'begin', 'pass', 'lock', 'late']}
    states = json.loads(run(simulator, data=json.dumps(trace).encode()))
    require(
        states == ['selecting', 'verifying', 'ready', 'locked', 'locked'], 'Replayed observation'
    )


def main(tmp, bazel, logs):
    self_test()
    suites = (tmp / 'suites').read_text().splitlines()
    expected = {f'//:{source.stem}_test' for source in Path('tests').glob('*.rs')}
    require(
        suites and len(suites) == len(expected) and set(suites) == expected,
        'Missing or repeated Bazel integration suite',
    )
    cargo_cases = cargo_inventory((tmp / 'cargo.log').read_text())
    require(cargo_cases.keys() == expected, 'Missing Cargo integration suite')
    for label in suites:
        text = (logs / label.removeprefix('//:') / 'test.log').read_text()
        require(f'Executing tests from {label}' in text.splitlines(), 'Wrong Bazel log')
        require(passed(text, label) == cargo_cases[label], f'Cargo/Bazel mismatch in {label}')
        print(f'{label}: {len(cargo_cases[label])} matching cases')
    count = sum(map(len, cargo_cases.values()))
    build = json.loads(Path('qualification/schema.json').read_text())['$defs']['build'][
        'properties'
    ]
    require(
        build['suites']['const'] == len(suites)
        and build['cargo_passed']['const'] == build['bazel_passed']['const'] == count,
        'Review qualification inventory for the new suite or case count',
    )

    metadata = json.loads(
        subprocess.check_output(
            ['cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1']
        )
    )
    cargo = Path(metadata['target_directory']) / 'debug'
    expired = tmp / 'expired.json'
    report = json.loads(Path('examples/evidence.json').read_bytes())
    report['age_ms'] = 10_000
    expired.write_text(json.dumps(report))
    demo(cargo / 'vpnctl', cargo / 'examples/guard-sim', expired)
    demo(bazel / 'vpnctl', bazel / 'guard-sim', expired)
    print(f'{len(suites)} suites, {count} passing cases per build, offline examples passed')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
