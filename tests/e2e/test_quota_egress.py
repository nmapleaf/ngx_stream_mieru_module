#!/usr/bin/env python3
"""Negative controls for V2c scenario configuration and observable evidence."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from assert_quota_egress import audit, request, QUOTA_CLOSE, NORMAL_CLOSE
from render_conf import render_nginx, render_client
from worker_distribution import validate as validate_distribution, ValidationError


class ConfigTests(unittest.TestCase):
    def nginx(self, scenario=''):
        return render_nginx('/module.so', '/run', 19999, 'alice', 'pass', 2, '64m',
                            udp=True, scenario=scenario)

    def test_baseline_bypasses_both_servers(self):
        text = self.nginx()
        self.assertEqual(text.count('mieru on;'), 2)
        self.assertEqual(text.count('mieru_allow_loopback_destination on;'), 2)

    def test_strict_has_no_global_bypass(self):
        text = self.nginx('egress')
        self.assertNotIn('mieru_allow_loopback_destination', text)
        self.assertEqual(text.count('name=strict_user password=pass;'), 2)
        self.assertEqual(text.count('name=loop_user password=pass allow_loopback_ip;'), 2)

    def test_quota_config_and_control(self):
        for scenario in ['quota-TCP', 'quota-UDP']:
            text = self.nginx(scenario)
            self.assertIn('mieru_quota_shm_size 16m;', text)
            self.assertEqual(text.count('name=quota_user password=pass quota_days=1 quota_mb=1;'), 2)
            self.assertEqual(text.count('name=alice password=pass;'), 2)

    def test_global_bypass_does_not_give_user_allow_bit(self):
        text = self.nginx('global')
        self.assertEqual(text.count('mieru_allow_loopback_destination on;'), 2)
        self.assertEqual(text.count('name=strict_user password=pass;'), 2)

    def test_tcp_log_keeps_combined_evidence_and_separates_protocols(self):
        text = self.nginx()
        udp, tcp = [block.split('}', 1)[0] for block in text.split('server {')[1:]]
        self.assertNotIn('mieru-tcp-access.log', udp)
        self.assertIn('access_log /run/mieru-tcp-access.log mieru_pid;', tcp)
        self.assertIn('access_log /run/mieru-access.log mieru_pid;', tcp)
        self.assertEqual(text.count('access_log /run/mieru-access.log mieru_pid;'), 2)

    def test_official_udp_has_no_tcp_binding(self):
        cfg = json.loads(render_client(19999, 11080, 18964, 'quota_user', 'pass', 2, 'UDP'))
        self.assertEqual(cfg['profiles'][0]['servers'][0]['portBindings'],
                         [{'port': 19999, 'protocol': 'UDP'}])


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name)
        self.log = self.run / 'client.log'
        self.args = SimpleNamespace(run=str(self.run), log=str(self.log), boundary=0,
                                    label='quota-sample-1', want='quota',
                                    initial_workers='101 102', scenario='quota-UDP')
        self.session = 'Adding session 123 to PacketUnderlay{local=[::]:32100, remote=127.0.0.1:19999}\n'

    def validate(self, text):
        self.log.write_text(text)
        with contextlib.redirect_stdout(io.StringIO()):
            request(self.args)

    def test_quota_requires_official_status_event(self):
        self.validate(self.session + QUOTA_CLOSE)
        with self.assertRaises(AssertionError):
            self.validate(self.session + NORMAL_CLOSE)

    def test_old_quota_event_cannot_satisfy_new_request(self):
        self.args.boundary = 2
        with self.assertRaises(AssertionError):
            self.validate(self.session + QUOTA_CLOSE + '\n' + self.session + NORMAL_CLOSE)

    def test_failure_without_real_session_rejected(self):
        with self.assertRaises(AssertionError):
            self.validate(QUOTA_CLOSE)

    def test_egress_close_must_not_claim_quota(self):
        self.args.want = 'udp-reject'
        self.validate(self.session + NORMAL_CLOSE)
        with self.assertRaises(AssertionError):
            self.validate(self.session + QUOTA_CLOSE)

    def test_socks_success_cannot_satisfy_rejection(self):
        with self.assertRaises(AssertionError):
            self.validate(self.session + QUOTA_CLOSE + '\nsocks5 server reply: [5 0 0 1]')

    def setup_audit(self):
        (self.run / 'nginx-error.log').write_text('start worker process 101\nstart worker process 102\n')
        self.validate(self.session + QUOTA_CLOSE)
        self.args.label = 'quota-sample-2'
        self.validate(self.session.replace('123', '124').replace('32100', '32101') + QUOTA_CLOSE)

    def check_audit(self, rows):
        (self.run / 'mieru-access.log').write_text(rows)
        with contextlib.redirect_stdout(io.StringIO()):
            audit(self.args)

    def test_quota_requires_both_worker_mappings(self):
        self.setup_audit()
        self.check_audit('101 32100\n102 32101\n')
        with self.assertRaises(AssertionError):
            self.check_audit('101 32100\n101 32101\n')

    def test_tcp_distribution_avoids_udp_alias_but_still_rejects_stale_tcp(self):
        relay = self.run / 'relay.json'
        relay.write_text(json.dumps({'dump_conn_id': 1, 'dump_upstream_source_port': 32102,
                                     'connections': {'1': {'upstream_source_port': 32102}}}))
        probes = self.run / 'probes.tsv'
        probes.write_text('1\t0\t32100\n2\t0\t32101\n')
        tcp = self.run / 'tcp.log'
        tcp.write_text('101 32102\n101 32100\n102 32101\n')
        combined = self.run / 'combined.log'
        # A historical UDP peer may have the identical numeric source port.
        combined.write_text('9999 32100\n' + tcp.read_text())
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValidationError, 'non-live worker'):
                validate_distribution(combined, relay, probes, [101, 102], 2, 1)
            validate_distribution(tcp, relay, probes, [101, 102], 2, 1)
            # Historical TCP rows are never discarded by the new wiring.
            tcp.write_text(tcp.read_text() + '9999 32101\n')
            with self.assertRaisesRegex(ValidationError, 'non-live worker'):
                validate_distribution(tcp, relay, probes, [101, 102], 2, 1)

    def test_missing_stale_and_ambiguous_mapping_rejected(self):
        self.setup_audit()
        for rows in ['101 32100\n', '101 32100\n999 32101\n',
                     '101 32100\n102 32100\n102 32101\n']:
            with self.subTest(rows=rows), self.assertRaises(AssertionError):
                self.check_audit(rows)


if __name__ == '__main__':
    unittest.main()
