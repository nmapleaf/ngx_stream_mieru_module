#!/usr/bin/env python3
"""Strict validator for the multi-worker UDP probe result (review M4).

The probe's JSON is evidence only when its event schema, numeric types and
ranges, worker relations and byte results all hold. Validation is
fail-closed: any deviation raises InvalidResult and the CLI exits non-zero.
--self-test proves the negative paths (missing fields, wrong types,
contradictory results) are actually rejected instead of assumed.
"""
import argparse
import copy
import json
from pathlib import Path
import sys

REQUIRED_EVENTS = ('distribution', 'affinity', 'cross-worker-replay',
                   'packet-b-replay', 'reload-inheritance', 'fresh-zone-replay')
# The migration sampling emits exactly one outcome for the cross-worker branch.
MUTEX_EVENTS = ('migration-cross', 'migration-cross-SKIP')


class InvalidResult(Exception):
    pass


def is_int(value):
    # JSON numbers may arrive as bool via Python literals; bool is an int
    # subclass and must never pass a numeric field check.
    return isinstance(value, int) and not isinstance(value, bool)


def is_pid(value, workers):
    return isinstance(value, str) and value in workers


def require_fields(event, keys):
    missing = [key for key in keys if key not in event]
    extra = [key for key in event if key not in keys and key != 'assertion']
    if missing:
        raise InvalidResult(f'{event["assertion"]} missing fields: {missing}')
    if extra:
        raise InvalidResult(f'{event["assertion"]} has unexpected fields: {extra}')


def require_port(event, key):
    value = event.get(key)
    if not is_int(value) or not 1 <= value <= 65535:
        raise InvalidResult(f'{event["assertion"]}.{key} is not a valid port: {value!r}')


def require_bytes(event, key, *, zero=False, positive=False):
    value = event.get(key)
    if not is_int(value) or value < 0:
        raise InvalidResult(f'{event["assertion"]}.{key} is not a non-negative int: {value!r}')
    if zero and value != 0:
        raise InvalidResult(f'{event["assertion"]}.{key} must be 0, got {value}')
    if positive and value <= 0:
        raise InvalidResult(f'{event["assertion"]}.{key} must be > 0, got {value}')


def require_pid(event, key, workers):
    value = event.get(key)
    if not is_pid(value, workers):
        raise InvalidResult(f'{event["assertion"]}.{key} is not a live worker pid: {value!r}')


def check_distribution(event, workers):
    require_fields(event, ['sources'])
    sources = event['sources']
    if not isinstance(sources, dict) or len(sources) < 2:
        raise InvalidResult('distribution.sources must map at least two source ports')
    pids = set()
    for port, pid in sources.items():
        try:
            number = int(port)
        except (TypeError, ValueError):
            raise InvalidResult(f'distribution source port is not numeric: {port!r}') from None
        if not 1024 <= number <= 65535:
            raise InvalidResult(f'distribution source port out of range: {port!r}')
        if not is_pid(pid, workers):
            raise InvalidResult(f'distribution worker pid is not live: {pid!r}')
        pids.add(pid)
    if len(pids) < 2:
        raise InvalidResult(f'distribution did not cover two workers: {sorted(pids)}')


def check_affinity(event, workers):
    require_fields(event, ['source_port', 'pids'])
    require_port(event, 'source_port')
    pids = event['pids']
    if not isinstance(pids, list) or len(pids) != 3 \
            or not all(isinstance(pid, str) for pid in pids):
        raise InvalidResult(f'affinity.pids must be three pid strings: {pids!r}')
    for pid in pids:
        if not is_pid(pid, workers):
            raise InvalidResult(f'affinity pid is not a live worker: {pid!r}')
    if len(set(pids)) != 1:
        raise InvalidResult(f'affinity pids must all be equal: {pids!r}')


def check_migration_same(event, workers):
    require_fields(event, ['source_port', 'pid', 'recv_bytes', 'old_recv_bytes'])
    require_port(event, 'source_port')
    require_pid(event, 'pid', workers)
    require_bytes(event, 'recv_bytes', zero=True)
    require_bytes(event, 'old_recv_bytes', positive=True)


def check_migration_cross(event, workers):
    require_fields(event, ['source_port', 'original_pid', 'pid', 'close_session_id'])
    require_port(event, 'source_port')
    require_pid(event, 'original_pid', workers)
    require_pid(event, 'pid', workers)
    if event['original_pid'] == event['pid']:
        raise InvalidResult('migration-cross original_pid equals pid (no worker relation)')
    if not is_int(event['close_session_id']) or event['close_session_id'] <= 0:
        raise InvalidResult(
            f'migration-cross.close_session_id is not a positive int: {event["close_session_id"]!r}')


def check_migration_skip(event, workers):
    require_fields(event, ['warning'])
    if not isinstance(event['warning'], str) or not event['warning']:
        raise InvalidResult('migration-cross-SKIP.warning must be a non-empty string')


def check_cross_worker_replay(event, workers):
    require_fields(event, ['original_pid', 'pid', 'source_port', 'recv_bytes'])
    require_pid(event, 'original_pid', workers)
    require_pid(event, 'pid', workers)
    require_port(event, 'source_port')
    require_bytes(event, 'recv_bytes', zero=True)
    if event['original_pid'] == event['pid']:
        raise InvalidResult('cross-worker-replay original_pid equals pid (no worker relation)')


def require_migrated_ports(event):
    require_port(event, 'source_port')
    require_port(event, 'original_source_port')
    if event['source_port'] == event['original_source_port']:
        raise InvalidResult(f'{event["assertion"]} replay tuple equals recording tuple')


def check_packet_b_replay(event, workers):
    require_fields(event, ['source_port', 'original_source_port', 'pid', 'recv_bytes'])
    require_migrated_ports(event)
    require_pid(event, 'pid', workers)
    require_bytes(event, 'recv_bytes', zero=True)


def check_reload_inheritance(event, workers):
    require_fields(event, ['source_port', 'original_source_port', 'replay_pid', 'migrated_bytes',
                           'same_tuple_pid', 'same_tuple_source_port', 'same_tuple_bytes'])
    require_migrated_ports(event)
    require_pid(event, 'replay_pid', workers)
    require_bytes(event, 'migrated_bytes', zero=True)
    require_pid(event, 'same_tuple_pid', workers)
    require_port(event, 'same_tuple_source_port')
    require_bytes(event, 'same_tuple_bytes', positive=True)


def check_fresh_zone_replay(event, workers):
    require_fields(event, ['source_port', 'original_source_port', 'pid', 'recv_bytes'])
    require_migrated_ports(event)
    require_pid(event, 'pid', workers)
    require_bytes(event, 'recv_bytes', positive=True)


SCHEMAS = {
    'distribution': check_distribution,
    'affinity': check_affinity,
    'migration-same': check_migration_same,
    'migration-cross': check_migration_cross,
    'migration-cross-SKIP': check_migration_skip,
    'cross-worker-replay': check_cross_worker_replay,
    'packet-b-replay': check_packet_b_replay,
    'reload-inheritance': check_reload_inheritance,
    'fresh-zone-replay': check_fresh_zone_replay,
}


def validate(result, workers):
    if not isinstance(result, dict):
        raise InvalidResult('result is not a JSON object')
    if set(result) != {'status', 'events'}:
        raise InvalidResult(f'unexpected top-level keys: {sorted(set(result))}')
    if result['status'] != 'passed':
        raise InvalidResult(f'status is not "passed": {result["status"]!r}')
    events = result['events']
    if not isinstance(events, list) or not events:
        raise InvalidResult('events is not a non-empty list')
    names = []
    for event in events:
        if not isinstance(event, dict) or 'assertion' not in event:
            raise InvalidResult(f'event without assertion: {event!r}')
        handler = SCHEMAS.get(event['assertion'])
        if handler is None:
            raise InvalidResult(f'unknown assertion: {event["assertion"]!r}')
        handler(event, workers)
        names.append(event['assertion'])
    missing = [name for name in REQUIRED_EVENTS if name not in names]
    if missing:
        raise InvalidResult(f'missing required events: {missing}')
    outcomes = [name for name in MUTEX_EVENTS if name in names]
    if len(outcomes) != 1:
        raise InvalidResult(f'exactly one of {MUTEX_EVENTS} is required, got {outcomes}')
    return names


WORKERS = {'101', '102'}


def sample_result():
    return {
        'status': 'passed',
        'events': [
            {'assertion': 'distribution',
             'sources': {'37325': '101', '41722': '101', '60802': '102'}},
            {'assertion': 'affinity', 'source_port': 37325,
             'pids': ['101', '101', '101']},
            {'assertion': 'migration-same', 'source_port': 41722, 'pid': '101',
             'recv_bytes': 0, 'old_recv_bytes': 1130},
            {'assertion': 'migration-cross', 'source_port': 60802,
             'original_pid': '101', 'pid': '102', 'close_session_id': 1912602634},
            {'assertion': 'cross-worker-replay', 'original_pid': '101', 'pid': '102',
             'source_port': 60802, 'recv_bytes': 0},
            {'assertion': 'packet-b-replay', 'source_port': 41722,
             'original_source_port': 38733, 'pid': '101',
             'recv_bytes': 0},
            {'assertion': 'reload-inheritance', 'source_port': 60802,
             'original_source_port': 38733,
             'replay_pid': '102', 'migrated_bytes': 0, 'same_tuple_pid': '101',
             'same_tuple_source_port': 37325, 'same_tuple_bytes': 96},
            {'assertion': 'fresh-zone-replay', 'source_port': 60802,
             'original_source_port': 38733, 'pid': '102',
             'recv_bytes': 96},
        ],
    }


def self_test():
    passed = 0
    validate(copy.deepcopy(sample_result()), WORKERS)
    passed += 1
    print('selftest ok: well-formed result accepted')

    def reject(label, mutate):
        nonlocal passed
        document = copy.deepcopy(sample_result())
        mutate(document)
        try:
            validate(document, WORKERS)
        except InvalidResult:
            passed += 1
            print(f'selftest ok: rejected {label}')
            return
        raise SystemExit(f'selftest FAIL: {label} was accepted')

    # Missing field / unknown extra field / wrong types.
    reject('missing affinity.pids', lambda d: d['events'][1].pop('pids'))
    reject('unknown extra field', lambda d: d['events'][1].update(extra=1))
    reject('unexpected top-level key', lambda d: d.update(fingerprint='x'))
    reject('recv_bytes as string', lambda d: d['events'][2].update(recv_bytes='0'))
    reject('source_port as string', lambda d: d['events'][3].update(source_port='60802'))
    reject('close_session_id as bool', lambda d: d['events'][3].update(close_session_id=True))
    reject('pids as ints', lambda d: d['events'][1].update(pids=[101, 101, 101]))
    # Ranges.
    reject('source_port zero', lambda d: d['events'][3].update(source_port=0))
    reject('source_port above 65535', lambda d: d['events'][3].update(source_port=70000))
    reject('negative bytes', lambda d: d['events'][2].update(old_recv_bytes=-1))
    # Worker relations.
    reject('affinity pids differ', lambda d: d['events'][1].update(pids=['101', '102', '101']))
    reject('affinity pid not live', lambda d: d['events'][1].update(pids=['999'] * 3))
    reject('migration-cross same worker', lambda d: d['events'][3].update(pid='101'))
    reject('cross-worker-replay same worker', lambda d: d['events'][4].update(pid='101'))
    reject('distribution single worker',
           lambda d: d['events'][0].update(sources={'40001': '101', '40002': '101'}))
    reject('distribution pid not live',
           lambda d: d['events'][0].update(sources={'37325': '999', '41722': '101'}))
    # Contradictory results.
    reject('migration-same responded on new address',
           lambda d: d['events'][2].update(recv_bytes=5))
    reject('migration-same without old-address response',
           lambda d: d['events'][2].update(old_recv_bytes=0))
    reject('cross-worker replay leaked bytes', lambda d: d['events'][4].update(recv_bytes=7))
    reject('packet B never recorded (bytes leaked)', lambda d: d['events'][5].update(recv_bytes=3))
    reject('reload lost replay history', lambda d: d['events'][6].update(migrated_bytes=2))
    reject('same-tuple control got no bytes', lambda d: d['events'][6].update(same_tuple_bytes=0))
    reject('fresh zone did not accept the replay (red state missing)',
           lambda d: d['events'][7].update(recv_bytes=0))
    for index in (5, 6, 7):
        name = sample_result()['events'][index]['assertion']
        reject(f'{name} same replay/recording port',
               lambda d, i=index: d['events'][i].update(source_port=38733))
        reject(f'{name} missing original_source_port',
               lambda d, i=index: d['events'][i].pop('original_source_port'))
        reject(f'{name} original_source_port as string',
               lambda d, i=index: d['events'][i].update(original_source_port='38733'))
    # Structural contradictions.
    reject('status failed', lambda d: d.update(status='failed'))
    reject('unknown assertion', lambda d: d['events'][1].update(assertion='bogus'))
    reject('both migration outcomes',
           lambda d: d['events'].append({'assertion': 'migration-cross-SKIP', 'warning': 'x'}))
    reject('missing fresh-zone event', lambda d: d['events'].pop())
    print(f'selftest PASS={passed}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--result')
    parser.add_argument('--workers', nargs='*', default=[])
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.result:
        raise SystemExit('--result is required unless --self-test is given')
    workers = set(args.workers)
    if not workers:
        raise SystemExit('--workers needs at least one live worker pid')
    try:
        result = json.loads(Path(args.result).read_text())
    except OSError as exc:
        raise SystemExit(f'cannot read result file: {exc}')
    except ValueError as exc:
        raise SystemExit(f'result is not valid JSON: {exc}')
    try:
        names = validate(result, workers)
    except InvalidResult as exc:
        raise SystemExit(f'invalid multi-worker UDP result: {exc}')
    print(f'multiudp-validate PASS events={len(names)} workers={len(workers)}')


if __name__ == '__main__':
    main()