#!/usr/bin/env python3
"""UDP recording relay and bounded same-tuple / migrated-source replay probe.

The original upstream socket stays open across probes and reloads. Datagrams
are recorded whole, only after send succeeds. Replay byte counts measure recv
on the server-facing sockets, not HTTP bodies or client-side failure messages.
"""
import argparse
import json
from pathlib import Path
import select
import signal
import socket
import sys
import time


def control(path, command, timeout=8):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(json.dumps(command).encode() + b'\n')
        data = bytearray()
        while not data.endswith(b'\n'):
            chunk = sock.recv(65536)
            if not chunk:
                raise RuntimeError('control connection closed without a result')
            data.extend(chunk)
        result = json.loads(data)
        if 'error' in result:
            raise RuntimeError(result['error'])
        return result


def serve(args):
    running = True
    def stop(_signum, _frame):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sockets = []
    pending = None
    state = {'c2s_bytes': 0, 's2c_bytes': 0, 'datagrams': 0,
             'dump_bytes': 0, 'source_port': None, 'stop': 'running'}
    by_client = {}
    by_upstream = {}
    first = None
    payload = None
    # Bounded authenticated-wire sample; do not record entire large downloads.
    wire = {'c2s': [], 's2c': []}
    def record(direction, data):
        if args.wire and len(wire[direction]) < 64:
            wire[direction].append({'wall': int(time.time()), 'hex': data.hex()})
    try:
        front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets.append(front)
        front.bind(('127.0.0.1', args.listen_port))
        ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sockets.append(ctl)
        ctl.bind(args.control)
        ctl.listen(4)
        Path(args.ready).write_text(str(front.getsockname()[1]))
        while running:
            inputs = [front, ctl, *by_upstream]
            if pending and pending['migrated']:
                inputs.append(pending['probe'])
            for sock in select.select(inputs, [], [], 0.02)[0]:
                if sock is ctl:
                    conn, _ = ctl.accept()
                    conn.settimeout(1)
                    request = bytearray()
                    while not request.endswith(b'\n') and len(request) < 4096:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        request.extend(chunk)
                    command = json.loads(request)
                    if pending:
                        conn.sendall(b'{"error":"probe already pending"}\n')
                        conn.close()
                        continue
                    if command['command'] == 'status':
                        conn.sendall(json.dumps(state).encode() + b'\n')
                        conn.close()
                    elif command['command'] == 'replay':
                        if first is None or payload is None:
                            conn.sendall(b'{"error":"no successful recording"}\n')
                            conn.close()
                            continue
                        migrated = bool(command.get('migrate', False))
                        probe = first
                        if migrated:
                            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            sockets.append(probe)
                            probe.bind(('127.0.0.1', 0))
                            probe.connect(('127.0.0.1', args.target_port))
                        if len(payload) > args.max_bytes:
                            raise RuntimeError('recorded payload exceeds max-bytes')
                        pending = {'conn': conn, 'probe': probe, 'migrated': migrated,
                                   'deadline': time.monotonic() + 1.0,
                                   'recv_bytes': 0, 'old_recv_bytes': 0,
                                   'source_port': probe.getsockname()[1]}
                        if probe.send(payload) != len(payload):
                            raise RuntimeError('partial UDP send')
                    else:
                        conn.sendall(b'{"error":"unknown command"}\n')
                        conn.close()
                elif sock is front:
                    data, addr = front.recvfrom(65536)
                    if addr not in by_client:
                        upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        sockets.append(upstream)
                        upstream.bind(('127.0.0.1', 0))
                        upstream.connect(('127.0.0.1', args.target_port))
                        by_client[addr] = upstream
                        by_upstream[upstream] = addr
                    upstream = by_client[addr]
                    if len(data) > args.max_bytes:
                        raise RuntimeError('UDP datagram exceeds max-bytes')
                    if upstream.send(data) != len(data):
                        raise RuntimeError('partial UDP forward')
                    record('c2s', data)
                    state['c2s_bytes'] += len(data)
                    state['datagrams'] += 1
                    if first is None:
                        first, payload = upstream, data
                        Path(args.dump).write_bytes(data)
                        state['dump_bytes'] = len(data)
                        state['source_port'] = upstream.getsockname()[1]
                else:
                    data = sock.recv(65536)
                    state['s2c_bytes'] += len(data)
                    if pending:
                        if sock is pending['probe']:
                            pending['recv_bytes'] += len(data)
                        elif sock is first:
                            pending['old_recv_bytes'] += len(data)
                    if sock in by_upstream:
                        if front.sendto(data, by_upstream[sock]) != len(data):
                            raise RuntimeError('partial UDP reverse forward')
                        record('s2c', data)
            if pending and time.monotonic() >= pending['deadline']:
                result = {k: pending[k] for k in
                          ('recv_bytes', 'old_recv_bytes', 'source_port', 'migrated')}
                result['original_source_port'] = state['source_port']
                result['sent_bytes'] = len(payload)
                pending['conn'].sendall(json.dumps(result).encode() + b'\n')
                pending['conn'].close()
                if pending['migrated']:
                    sockets.remove(pending['probe'])
                    pending['probe'].close()
                pending = None
        state['stop'] = 'clean'
    finally:
        if pending:
            pending['conn'].close()
        for sock in sockets:
            sock.close()
        Path(args.counts).write_text(json.dumps(state) + '\n')
        if args.wire:
            Path(args.wire).write_text(json.dumps(wire) + '\n')
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['serve', 'status', 'replay'])
    parser.add_argument('--control', required=True)
    parser.add_argument('--listen-port', type=int)
    parser.add_argument('--target-port', type=int)
    parser.add_argument('--dump')
    parser.add_argument('--wire', help='record at most 64 datagrams per direction')
    parser.add_argument('--counts')
    parser.add_argument('--ready')
    parser.add_argument('--max-bytes', type=int, default=1048576)
    parser.add_argument('--migrate', action='store_true')
    args = parser.parse_args()
    try:
        if args.mode == 'serve':
            if args.max_bytes <= 0:
                raise ValueError('max-bytes must be positive')
            return serve(args)
        print(json.dumps(control(args.control, {'command': args.mode,
                                                 'migrate': args.migrate})))
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
