"""Synthetic listener evidence only. No process or socket inspection."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import listener


SLICE = 'vpnrecovery.slice'
EXE = '/synthetic/bin/sshd'


def proof(slice_name, expected_exe, pid=234):
    group = f'/{slice_name}/sshd.service'
    return dict(
        pid=pid,
        slice=slice_name,
        start=123,
        exe=expected_exe,
        uids=[0] * 4,
        group=group,
        cgroup='0::' + group,
        tcp=dict(local='00000000:0016', state='0A', uid=0, inode=77, owner=pid),
        tcp6=dict(
            local='00000000000000000000000000000000:0016', state='0A', uid=0, inode=78, owner=pid
        ),
    )


class ListenerTests(unittest.TestCase):
    def reject(self, record):
        with self.assertRaises(ValueError):
            listener.check(record, SLICE, EXE)

    def test_explicit_slice(self):
        listener.check(proof(SLICE, EXE), SLICE, EXE)
        other = proof('system.slice', EXE, 567)
        listener.check(other, 'system.slice', EXE)
        self.reject(other)
        with self.assertRaises(ValueError):
            listener.check(proof('other.slice', EXE), 'other.slice', EXE)

    def test_missing(self):
        record = proof(SLICE, EXE)
        for key in record:
            with self.subTest(key=key):
                self.reject({k: v for k, v in record.items() if k != key})

    def test_process_identity(self):
        for key, value in [
            ('pid', 1),
            ('pid', 235),
            ('start', True),
            ('start', 0),
            ('exe', '/other/sshd'),
            ('uids', [0, False, 0, 0]),
            ('uids', [0, 0, 1, 0]),
            ('uids', [0]),
            ('slice', 'system.slice'),
            ('group', '/system.slice/sshd.service'),
            ('extra', None),
            ('cgroup', '0::/vpnrecovery.slice/sshd.service/child'),
        ]:
            with self.subTest(key=key, value=value):
                self.reject(proof(SLICE, EXE) | {key: value})

    def test_socket_identity(self):
        for table in ('tcp', 'tcp6'):
            for key, value in [
                ('owner', 235),
                ('inode', 0),
                ('inode', True),
                ('uid', 1),
                ('uid', False),
                ('state', '01'),
                ('local', '0100007F:0016'),
                ('local', '00000000:0017'),
                ('extra', []),
            ]:
                with self.subTest(table=table, key=key, value=value):
                    record = proof(SLICE, EXE)
                    record[table][key] = value
                    self.reject(record)
        record = proof(SLICE, EXE)
        record['tcp6']['inode'] = 77
        self.reject(record)

    def test_listener_selection(self):
        row = '0: 00000000:0016 00000000:0000 0A 0:0 00:0 0 0 0 77'
        session = row.replace('0A', '01')
        other = row.replace('0016', '0017')
        targets = {'socket:[77]'}
        self.assertEqual(
            listener.listening([session, other, row], 234, targets), proof(SLICE, EXE)['tcp']
        )
        for lines in ([], [session, other], [row, row], [row, 'short'], [row.replace('77', '78')]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                listener.listening(lines, 234, targets)


if __name__ == '__main__':
    unittest.main()
