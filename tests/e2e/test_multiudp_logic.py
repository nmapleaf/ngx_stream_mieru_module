#!/usr/bin/env python3
"""Unit tests for the bounded migration sampling in multiworker_udp.py (M6).

The sampling routine is deliberately independent of live sockets, so the
"all attempts land on the home worker" outcome (SKIP + warning) is reachable
through injected landings instead of waiting for a real kernel fluke, and
the bound of sixteen attempts is verified rather than assumed.
"""
import unittest

from multiworker_udp import MIGRATION_ATTEMPT_CAP, migration_sampling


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