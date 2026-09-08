#!/usr/bin/env python3
"""Cross-check official client session events against nginx access ownership."""
import argparse
import json
from pathlib import Path
import re

QUOTA_CLOSE = 'Remote requested to shut down the session because user has exhausted quota'
NORMAL_CLOSE = 'Remote requested to shut down Session{'


def request(args):
    run = Path(args.run)
    text = Path(args.log).read_text().splitlines()[args.boundary:]
    text = '\n'.join(text)
    sessions = re.findall(r'Adding session (\d+) to (?:Stream|Packet)Underlay', text)
    ports = sorted({int(p) for p in re.findall(r'Underlay\{local=(?:127\.0\.0\.1|\[::\]):(\d+),', text)})
    assert sessions and len(sessions) == len(set(sessions)), 'no distinct new mieru session'
    assert ports, 'no official underlay source port evidence'
    if args.want == 'quota':
        assert QUOTA_CLOSE in text, 'no authenticated quota-close event from official decoder'
        assert 'socks5 server reply: [5 0 ' not in text, 'rejected session received SOCKS success'
    elif args.want == 'udp-reject':
        assert NORMAL_CLOSE in text, 'no UDP closeSessionRequest observed by official decoder'
        assert QUOTA_CLOSE not in text, 'egress rejection incorrectly reports quota exhausted'
        assert 'socks5 server reply: [5 0 ' not in text, 'egress rejection received SOCKS success'
    elif args.want == 'silent':
        assert 'socks5 server reply: [5 0 ' not in text, 'silent rejection received SOCKS success'
        assert QUOTA_CLOSE not in text, 'strict user incorrectly reports quota exhausted'
    else:
        assert 'socks5 server reply: [5 0 ' in text, 'no successful SOCKS reply'
        assert QUOTA_CLOSE not in text, 'successful user reported exhausted quota'
    record = {'label': args.label, 'want': args.want, 'sessions': sessions,
              'ports': ports, 'client_events': text}
    (run / (args.label + '.json')).write_text(json.dumps(record, indent=2) + '\n')
    print(f'V2c {args.label}: new sessions={sessions}, source ports={ports}, {args.want}')


def audit(args):
    run = Path(args.run)
    mapping = {}
    for line in (run / 'mieru-access.log').read_text().splitlines():
        fields = line.split()
        assert len(fields) == 2 and all(s.isdecimal() for s in fields), 'malformed access log'
        pid, port = map(int, fields)
        mapping.setdefault(port, set()).add(pid)
    births = {int(p) for p in re.findall(r'start worker process (\d+)',
                                        (run / 'nginx-error.log').read_text())}
    initial = {int(p) for p in args.initial_workers.split()}
    assert initial and initial <= births
    sample_ports = set()
    rejects = set()
    records = sorted(run.glob('*.json'))
    count = 0
    for path in records:
        record = json.loads(path.read_text())
        if 'client_events' not in record:
            continue
        pids = set()
        for port in record['ports']:
            assert port in mapping, f'{path.name}: source port {port} never reached nginx'
            assert len(mapping[port]) == 1, f'{path.name}: ambiguous port reuse/worker mapping'
            assert mapping[port] <= births, f'{path.name}: access mapped to non-worker'
            pids.update(mapping[port])
        if record['label'].startswith('quota-sample-'):
            assert record['want'] == 'quota'
            assert not sample_ports.intersection(record['ports']), 'sample source port was reused'
            sample_ports.update(record['ports'])
            assert pids <= initial, 'pre-reload sample mapped outside initial generation'
            rejects.update(pids)
        count += 1
        print(f"V2c access {record['label']}: workers={sorted(pids)}, sessions={record['sessions']}")
    assert count > 0, 'no request evidence'
    if args.scenario.startswith('quota-') and len(initial) > 1:
        assert rejects == initial, f'quota rejects did not cover all initial workers: {rejects} != {initial}'
        print(f'V2c shared quota: exhausted user rejected on every initial worker {sorted(rejects)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['request', 'audit'])
    parser.add_argument('--run', required=True)
    parser.add_argument('--log')
    parser.add_argument('--boundary', type=int)
    parser.add_argument('--label')
    parser.add_argument('--want', choices=['success', 'quota', 'udp-reject', 'silent'])
    parser.add_argument('--scenario')
    parser.add_argument('--initial-workers')
    args = parser.parse_args()
    if args.mode == 'request':
        request(args)
    else:
        audit(args)


if __name__ == '__main__':
    main()
