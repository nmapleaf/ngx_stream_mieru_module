#!/usr/bin/env python3
"""Positive/negative contracts for load, LE configuration and wire evidence."""
import json
from pathlib import Path
import unittest

from assert_transport import assert_client_log, assert_wire
from render_conf import render_client

ROOT = Path(__file__).resolve().parent


def wiring_contract(run, le):
    load = run.split('ok "UDP SOCKS5 known.txt byte-exact"', 1)[1].split('UDP_CTL=', 1)[0]
    required = ['--max-time 600', 'sha256sum "$BIG"', 'sha256sum "$RUN_DIR/udp-big.dl"',
                '[ "$h1" = "$h2" ] || die', 'for p in $udp_pids; do wait "$p" ||',
                'cmp -s "$RUN_DIR/udp-cc-$i.out"', '[ "$udp_fail" -eq 0 ] || die',
                'assert_transport.py" log', 'client-udp-load.log']
    if not all(anchor in load for anchor in required):
        raise ValueError('UDP load assertion/deadline missing')
    if load.index('\n    fi\n') > load.index('for i in $(seq 1 "$CONCURRENCY")'):
        raise ValueError('concurrency wrongly gated by skip-big-file')
    for anchor in ['for protocol in UDP TCP;', 'le_relay_stop || log',
                   'run_low_entropy', '[0, 100, 200, 300, 400, 500, 600]']:
        if anchor not in run:
            raise ValueError('LE orchestration/cleanup missing')
    for anchor in ['--max-time 900', 'le_relay_stop || die', '--sig TERM', '--sig KILL',
                   '--starttime "$LE_RELAY_ST" --exe "$LE_RELAY_EXE"',
                   'pid_alive "$LE_RELAY_PID" && return 1',
                   'timeout 40 python3', 'assert_transport.py" wire',
                   'reload_nginx_checked', 'le_known reload',
                   'client-le-direct.json', 'LOW_ENTROPY_MODE_32']:
        if anchor not in le:
            raise ValueError('LE load/wire/lifecycle assertion missing')


class TransportTests(unittest.TestCase):
    def config(self, protocol='UDP', mode=''):
        return json.loads(render_client(18999, 11080, 18964, 'alice', 'secret',
                                       2, protocol, mode))

    def test_default_config_unchanged(self):
        config = self.config()
        self.assertNotIn('trafficPattern', config)
        self.assertNotIn('trafficPattern', config['profiles'][0])

    def test_profile_le_both_protocols_and_modes(self):
        for protocol in ('TCP', 'UDP'):
            for mode in ('LOW_ENTROPY_MODE_32', 'LOW_ENTROPY_MODE_56'):
                with self.subTest(protocol=protocol, mode=mode):
                    config = self.config(protocol, mode)
                    self.assertNotIn('trafficPattern', config)
                    profile = config['profiles'][0]
                    self.assertEqual(profile['trafficPattern'], {'lowEntropy': {'mode': mode}})
                    self.assertEqual(profile['servers'][0]['portBindings'],
                                     [{'port': 18999, 'protocol': protocol}])

    def test_normal_session_close_allowed(self):
        assert_client_log('INFO mieru client socks5 server is running\n'
                          'DEBUG Closing Session{id=12}\nDEBUG Closed Session{id=12}\n'
                          'DEBUG Remote requested to shut down Session{id=12}\n')

    def test_unexpected_shutdown_rejected(self):
        for event in ('WARN transfer failed', 'ERROR connection reset',
                      'DEBUG Closing PacketUnderlay{local=123}',
                      'DEBUG Closing StreamUnderlay{local=123}',
                      'DEBUG failed to close session', 'DEBUG session close timeout'):
            with self.subTest(event=event), self.assertRaises(ValueError):
                assert_client_log('INFO mieru client socks5 server is running\n' + event)

    def test_empty_log_rejected(self):
        with self.assertRaises(ValueError):
            assert_client_log('')

    @staticmethod
    def sample():
        return {'c2s': [{'wall': 123456, 'hex': '0a'}],
                's2c': [{'wall': 123456, 'hex': '07'}]}

    @staticmethod
    def decode(data, wall):
        return {'protocol': data[0], 'payload': 'abcd'}

    def test_expected_wire(self):
        result = assert_wire(self.sample(), self.decode)
        self.assertEqual(result['c2s']['protocols'], {'10': 1})
        self.assertEqual(result['s2c']['protocols'], {'7': 1})

    def test_normal_c2s_is_red(self):
        wire = self.sample()
        wire['c2s'][0]['hex'] = '06'
        with self.assertRaisesRegex(ValueError, 'unexpected DATA'):
            assert_wire(wire, self.decode)

    def test_le_s2c_is_wrong_for_disabled_server(self):
        wire = self.sample()
        wire['s2c'][0]['hex'] = '0b'
        with self.assertRaisesRegex(ValueError, 'unexpected DATA'):
            assert_wire(wire, self.decode)

    def test_ack_only_and_empty_payload_are_red(self):
        for protocol, payload in ((8, 'abcd'), (10, '')):
            with self.subTest(protocol=protocol), self.assertRaises(ValueError):
                assert_wire(self.sample(), lambda data, wall: {
                    'protocol': protocol, 'payload': payload})

    def test_missing_and_unbounded_samples_are_red(self):
        for records in ([], None, self.sample()['c2s'] * 65):
            wire = self.sample()
            wire['c2s'] = records
            with self.subTest(records=type(records)), self.assertRaises(ValueError):
                assert_wire(wire, self.decode)

    def test_bad_record_rejected(self):
        for record in ({'wall': True, 'hex': '0a'}, {'wall': -1, 'hex': '0a'},
                       {'wall': 123456, 'hex': ''}, {'wall': 123456, 'hex': 'zz'}):
            wire = self.sample()
            wire['c2s'][0] = record
            with self.subTest(record=record), self.assertRaises(ValueError):
                assert_wire(wire, self.decode)

    def test_authentication_failure_propagates(self):
        def reject(data, wall):
            raise ValueError('authentication failed')
        with self.assertRaisesRegex(ValueError, 'authentication'):
            assert_wire(self.sample(), reject)

    def test_wiring_and_deleted_assertions_red(self):
        run = (ROOT / 'run_e2e.sh').read_text()
        le = (ROOT / 'low_entropy.sh').read_text()
        wiring_contract(run, le)
        for anchor in ('--max-time 600', 'cmp -s "$RUN_DIR/udp-cc-$i.out"',
                       '[ "$h1" = "$h2" ] || die', 'for protocol in UDP TCP;'):
            with self.subTest(anchor=anchor), self.assertRaises(ValueError):
                wiring_contract(run.replace(anchor, ''), le)
        for anchor in ('--max-time 900', 'assert_transport.py" wire',
                       'le_relay_stop || die', '--sig KILL', 'le_known reload'):
            with self.subTest(anchor=anchor), self.assertRaises(ValueError):
                wiring_contract(run, le.replace(anchor, ''))


if __name__ == '__main__':
    unittest.main()
