#!/usr/bin/env python3
"""Configuration contract tests, also invoked by selfcheck.sh."""
import json
from pathlib import Path
import unittest

from render_conf import render_client, render_nginx


class ConfigTests(unittest.TestCase):
    def test_single_worker_udp_listener(self):
        self.assertIn('listen 127.0.0.1:29999 udp;', render_nginx(
            '/module.so', '/run', 29999, 'alice', 'secret', 1, '64m'))

    def test_two_workers_tcp_only(self):
        conf = render_nginx('/module.so', '/run', 29999, 'alice', 'secret', 2, '64m')
        self.assertNotIn(' udp', conf)
        self.assertIn('worker_processes 2;', conf)
        client = render_client(29999, 21080, 28964, 'alice', 'secret', 2, 'TCP')
        bindings = json.loads(client)['profiles'][0]['servers'][0]['portBindings']
        self.assertEqual(bindings, [{'port': 29999, 'protocol': 'TCP'}])

    def test_udp_has_no_tcp_fallback(self):
        client = render_client(29999, 21080, 28964, 'alice', 'secret', 1, 'UDP')
        bindings = json.loads(client)['profiles'][0]['servers'][0]['portBindings']
        self.assertEqual(bindings, [{'port': 29999, 'protocol': 'UDP'}])

    def test_gate_variants(self):
        for gate in ('early', 'late'):
            conf = render_nginx('/module.so', '/run', 29999, 'alice', 'secret',
                                1, '64m', gate)
            self.assertIn(' udp;', conf)
            self.assertEqual(conf.count('worker_processes 2;'), 1)
            self.assertEqual(conf.index('worker_processes 2;') < conf.index('stream {'),
                             gate == 'early')


if __name__ == '__main__':
    unittest.main()
