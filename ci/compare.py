"""Check real test inventories and run the documented examples on both builds."""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def passed(log):
    text = log.read_text()
    names = re.findall(r"^test (\S+) \.\.\. ok$", text, re.MULTILINE)
    counts = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", text, re.MULTILINE)
    require(names and sum(map(int, counts)) == len(names), f"Empty or incomplete tests in {log.name}")
    return Counter(names)


def demo(cli, simulator, expired):
    def run(*args, data=b''):
        return subprocess.check_output(args, input=data, timeout=30, env={})

    require(run(cli, 'explain', '--offline', 'examples/evidence.json') == b'ready\n', 'Expected ready')
    require(run(cli, 'explain', '--offline', expired) == b'locked\n', 'Expected locked')
    require(run(cli, 'profile', 'validate', '--offline', 'examples/profile.example.toml') == b'valid\n',
            'Invalid disabled example')
    trace = {'kind': 'trace', 'events': ['select', 'begin', 'pass', 'lock', 'late']}
    states = json.loads(run(simulator, data=json.dumps(trace).encode()))
    require(states == ['selecting', 'verifying', 'ready', 'locked', 'locked'], 'Replayed observation')


def main(tmp, bazel, logs):
    suites = (tmp / 'suites').read_text().splitlines()
    expected = {f'//:{source.stem}_test' for source in Path('tests').glob('*.rs')}
    require(suites and set(suites) == expected, 'Missing Bazel integration suite')
    actual = Counter()
    for label in suites:
        actual.update(passed(logs / label.removeprefix('//:') / 'test.log'))
    require(actual == passed(tmp / 'cargo.log'), 'Cargo/Bazel test case mismatch')

    metadata = json.loads(subprocess.check_output([
        'cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1'
    ]))
    cargo = Path(metadata['target_directory']) / 'debug'
    expired = tmp / 'expired.json'
    report = json.loads(Path('examples/evidence.json').read_bytes())
    report['age_ms'] = 10_000
    expired.write_text(json.dumps(report))
    demo(cargo / 'vpnctl', cargo / 'examples/guard-sim', expired)
    demo(bazel / 'vpnctl', bazel / 'guard-sim', expired)
    print(f'{len(suites)} suites, {actual.total()} passing cases per build, offline examples passed')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
