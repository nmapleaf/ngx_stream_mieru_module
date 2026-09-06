#!/usr/bin/env python3
"""Unit tests for multiudp migration sampling and codec identity cleanup.

The sampling routine is deliberately independent of live sockets, so the
"all attempts land on the home worker" outcome (SKIP + warning) is reachable
through injected landings instead of waiting for a real kernel fluke, and
the bound of sixteen attempts is verified rather than assumed.
"""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from multiworker_udp import Experiment, MIGRATION_ATTEMPT_CAP, migration_sampling
from pidfd_sig import read_starttime

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = ROOT / 'tests/e2e'


def shell_function(text, name):
    start = text.index(name + '() {')
    return text[start:text.index('\n}', start) + 2]


class CodecIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'build')
        self.addCleanup(self.temp.cleanup)
        self.run_dir = Path(self.temp.name)
        self.script = (SCRIPT_DIR / 'run_e2e.sh').read_text()

    def stop(self, identities=None, script=None, mock=''):
        if identities is not None:
            (self.run_dir / 'multiudp.codec').write_text(identities)
        # The leader is gone. pgrep simulates a reused numeric PGID containing
        # unrelated Python; kill is intercepted, NEVER sent to that process.
        body = '\n'.join([
            'set -u',
            f'RUN_DIR={shlex.quote(str(self.run_dir))}',
            f'REPO_ROOT={shlex.quote(str(ROOT))}',
            f'SCRIPT_DIR={shlex.quote(str(SCRIPT_DIR))}',
            'MULTIUDP_PID=2147483647; MULTIUDP_PGID=2147483647; MULTIUDP_ST=1',
            'log() { echo "$*"; }; bad() { echo "BAD: $*"; }',
            shell_function(self.script, 'pid_alive'),
            'kill() { echo "WOULD_SIGNAL $*"; }',
            f'pgrep() {{ echo {os.getpid()}; }}',
            shell_function(script or self.script, 'multiudp_stop'),
            mock,
            'multiudp_stop',
        ])
        return subprocess.run(['bash', '-c', body], capture_output=True,
                              text=True, timeout=8)

    def test_old_pgid_mock_red_new_identity_green(self):
        old = subprocess.check_output(
            ['git', 'show', 'ac9c6f1:tests/e2e/run_e2e.sh'], cwd=ROOT, text=True)
        stale = f'{os.getpid()} {int(read_starttime(os.getpid())) + 1}\n'
        red = self.stop(stale, script=old)
        self.assertEqual(red.returncode, 0, red.stderr)
        self.assertIn(f'WOULD_SIGNAL -KILL {os.getpid()}', red.stdout)
        green = self.stop(stale)
        self.assertEqual(green.returncode, 0, green.stderr)
        self.assertNotIn('WOULD_SIGNAL', green.stdout)
        self.assertIn('身份已变', green.stdout)
        print('RED old PGID mock: WOULD_SIGNAL unrelated python; '
              'GREEN current: stale identity refused', flush=True)

    def test_missing_identity_never_enumerates_or_signals(self):
        result = self.stop()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('身份文件缺失', result.stdout)
        self.assertNotIn('WOULD_SIGNAL', result.stdout)

    def test_exited_identity_is_not_signaled(self):
        child = subprocess.Popen([sys.executable, '-c', 'pass'])
        st = read_starttime(child.pid)
        child.wait(timeout=3)
        result = self.stop(f'{child.pid} {int(st) + 1}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('WOULD_SIGNAL', result.stdout)

    def test_matching_starttime_wrong_exe_is_not_signaled(self):
        result = self.stop(f'{os.getpid()} {read_starttime(os.getpid())}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('身份已变', result.stdout)
        self.assertNotIn('WOULD_SIGNAL', result.stdout)

    def test_internal_pidfd_error_is_failure_not_bare_kill(self):
        result = self.stop(f'{os.getpid()} 1\n', mock='python3() { return 2; }')
        self.assertEqual(result.returncode, 1)
        self.assertIn('BAD: multiudp：pidfd_sig 内部错误', result.stdout)
        self.assertNotIn('WOULD_SIGNAL', result.stdout)

    def codec_child(self):
        codec = ROOT / 'tests/bin/udp_codec'
        if not codec.exists():
            self.skipTest('build tests/bin/udp_codec before live codec identity tests')
        child = subprocess.Popen([str(codec), 'decode', 'alice', 'secret', '1'],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
        def cleanup():
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=3)
        self.addCleanup(cleanup)
        return child

    def test_live_codec_wrong_starttime_is_not_signaled(self):
        child = self.codec_child()
        result = self.stop(f'{child.pid} {int(read_starttime(child.pid)) + 1}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('身份已变', result.stdout)
        self.assertIsNone(child.poll())
        self.assertNotIn('WOULD_SIGNAL', result.stdout)

    def test_orphan_codec_is_reclaimed_by_pidfd(self):
        child = self.codec_child()
        result = self.stop(f'{child.pid} {read_starttime(child.pid)}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(child.wait(timeout=3), -9)
        self.assertNotIn('WOULD_SIGNAL', result.stdout)
        print('GREEN matching codec identity: pidfd reclaimed codec (SIGKILL)', flush=True)

    def test_spawn_appends_identities_before_reaping(self):
        self.codec_child()  # also checks the native adapter is built
        identities = self.run_dir / 'spawn.codec'
        experiment = Experiment(SimpleNamespace(
            codec=str(ROOT / 'tests/bin/udp_codec'), user='alice', password='secret',
            workers='101 102', codec_identities=str(identities)))
        for _ in range(2):
            self.assertTrue(experiment.encode(6, 7, payload=b'map'))
        rows = identities.read_text().splitlines()
        self.assertEqual(len(rows), 2)
        for row in rows:
            pid, st = map(int, row.split())
            self.assertGreater(pid, 0)
            self.assertGreater(st, 0)


def fake_attempt(landings):
    calls = []

    def attempt(sock):
        calls.append(sock)
        landed = landings[sock]
        if landed == 'home':
            return {'assertion': 'migration-same', 'source_port': 40000 + sock,
                    'pid': '101', 'recv_bytes': 0, 'old_recv_bytes': 120}
        return {'assertion': 'migration-cross', 'source_port': 40000 + sock,
                'original_pid': '101', 'pid': landed, 'close_session_id': 7}

    return attempt, calls


class MigrationSamplingTests(unittest.TestCase):
    def test_cross_landing_stops_sampling_early(self):
        landings = {0: 'home', 1: 'home', 2: '102'}
        attempt, calls = fake_attempt(landings)
        records = []
        cross = migration_sampling(records.append, attempt, list(landings))
        self.assertTrue(cross)
        self.assertEqual(len(calls), 3)
        self.assertEqual([record['assertion'] for record in records],
                         ['migration-same', 'migration-same', 'migration-cross'])
        self.assertFalse(any(r['assertion'] == 'migration-cross-SKIP' for r in records))

    def test_all_same_worker_emits_skip_warning(self):
        # The SKIP+warning path is reachable by injection, not by luck.
        landings = {i: 'home' for i in range(MIGRATION_ATTEMPT_CAP)}
        attempt, calls = fake_attempt(landings)
        records = []
        cross = migration_sampling(records.append, attempt, list(landings))
        self.assertFalse(cross)
        self.assertEqual(len(calls), MIGRATION_ATTEMPT_CAP)
        self.assertEqual(len(records), MIGRATION_ATTEMPT_CAP + 1)
        skip = records[-1]
        self.assertEqual(skip['assertion'], 'migration-cross-SKIP')
        self.assertIn('warning', skip)
        self.assertIn(str(MIGRATION_ATTEMPT_CAP), skip['warning'])

    def test_candidate_list_is_capped(self):
        landings = {i: 'home' for i in range(MIGRATION_ATTEMPT_CAP + 5)}
        attempt, calls = fake_attempt(landings)
        records = []
        migration_sampling(records.append, attempt, list(landings))
        self.assertEqual(len(calls), MIGRATION_ATTEMPT_CAP)
        self.assertEqual(records[-1]['assertion'], 'migration-cross-SKIP')

    def test_cap_is_sixteen(self):
        self.assertEqual(MIGRATION_ATTEMPT_CAP, 16)


if __name__ == '__main__':
    unittest.main()