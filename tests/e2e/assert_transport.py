#!/usr/bin/env python3
"""Fail-closed load-log and authenticated UDP low-entropy wire assertions."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import time


def assert_client_log(text):
    if 'socks5 server is running' not in text:
        raise ValueError('missing official client startup evidence')
    # Normal HTTP completion logs Closing/Closed Session and remote shutdown.
    # Underlay closure before our explicit stop, or error-triggered shutdown,
    # is not normal. Audit a snapshot taken before client_stop / reload.
    if re.search(r'\b(?:WARN|ERROR|FATAL|PANIC)\b|'
                 r'(?i:(?:Closing|Closed) (?:Packet|Stream)Underlay|'
                 r'(?:unexpected|timeout|failed|error).*(?:close|shut down)|'
                 r'(?:close|shut down).*(?:unexpected|timeout|failed|error))', text):
        raise ValueError('unexpected client shutdown/error in load stage')


def assert_wire(wire, decode):
    result = {}
    # nginx currently leaves session.low_entropy_enabled=0: it decodes client
    # LE but correctly sends ordinary DATA. Server LE configuration is deferred.
    for direction, expected in [('c2s', 10), ('s2c', 7)]:
        records = wire.get(direction)
        if not isinstance(records, list) or not 1 <= len(records) <= 64:
            raise ValueError('missing or unbounded wire sample: ' + direction)
        protocols = {}
        payloads = 0
        for record in records:
            if type(record.get('wall')) is not int or record['wall'] <= 0:
                raise ValueError('invalid capture wall time')
            data = bytes.fromhex(record['hex'])
            if not 1 <= len(data) <= 65536:
                raise ValueError('invalid datagram length')
            decoded = decode(data, record['wall'])
            protocol = decoded['protocol']
            protocols[str(protocol)] = protocols.get(str(protocol), 0) + 1
            if protocol in (6, 7, 10, 11) and protocol != expected:
                raise ValueError('unexpected DATA protocol in ' + direction)
            if protocol == expected and bytes.fromhex(decoded['payload']):
                payloads += 1
        if not payloads:
            raise ValueError('no authenticated expected DATA payload: ' + direction)
        result[direction] = {'protocols': protocols, 'data_payload_datagrams': payloads}
    return result


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    log = sub.add_parser('log')
    log.add_argument('path', type=Path)
    wire = sub.add_parser('wire')
    wire.add_argument('path', type=Path)
    wire.add_argument('--codec', required=True)
    wire.add_argument('--user', required=True)
    wire.add_argument('--password', required=True)
    args = parser.parse_args()
    if args.command == 'log':
        assert_client_log(args.path.read_text())
        print('official client load snapshot: no unexpected shutdown/error')
    else:
        deadline = time.monotonic() + 30
        def decode(data, wall):
            # Session keys may straddle a minute boundary in the capture.
            for candidate in (wall, wall - 60, wall + 60):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('wire decoding absolute deadline exceeded')
                proc = subprocess.run([args.codec, 'decode', args.user, args.password,
                                       str(candidate)], input=data, capture_output=True,
                                      timeout=min(2, remaining))
                if proc.returncode == 0:
                    return json.loads(proc.stdout)
            raise ValueError('captured datagram failed authenticated decoding')
        print(json.dumps(assert_wire(json.loads(args.path.read_text()), decode)))


if __name__ == '__main__':
    main()
