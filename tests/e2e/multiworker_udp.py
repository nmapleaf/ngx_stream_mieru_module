#!/usr/bin/env python3
"""Bounded reuseport experiments; retain every probed source socket until done.

The C adapter authenticates responses using the existing codec. Unknown-session
DATA maps kernel affinity without creating sessions. Migration uses *fresh*
DATA, not the recorded OPEN whose nonce is already in the global replay zone.
A file barrier lets the shell's audited reload run while our tuples stay bound.
"""
import argparse
import json
from pathlib import Path
import select
import socket
import subprocess
import time


class Experiment:
    def __init__(self, args):
        self.args = args
        self.wall = int(time.time())
        self.sockets = []
        self.sid = 0x72000000
        self.events = []
        self.workers = set(args.workers.split())

    def codec(self, mode, data, *fields):
        out = subprocess.run([self.args.codec, mode, self.args.user,
                              self.args.password, str(self.wall), *map(str, fields)],
                             input=data, capture_output=True, timeout=5, check=True).stdout
        return out if mode == 'encode' else json.loads(out)

    def encode(self, protocol, sid, seq=0, payload=b'', unack=0):
        return self.codec('encode', payload, protocol, sid, seq, unack)

    def next_sid(self):
        self.sid += 1
        return self.sid

    def new_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        sock.connect(('127.0.0.1', self.args.port))
        self.sockets.append(sock)
        return sock

    def receive(self, socks, duration=0.5):
        deadline = time.monotonic() + duration
        result = {sock: [] for sock in socks}
        total = 0
        while time.monotonic() < deadline:
            for sock in select.select(socks, [], [], max(0, deadline - time.monotonic()))[0]:
                data = sock.recv(65536)
                total += len(data)
                if total > 1048576:
                    raise RuntimeError('UDP receive exceeded 1MiB cap')
                result[sock].append((data, self.codec('decode', data)))
        return result

    def mark(self):
        return len(Path(self.args.access).read_text().splitlines())

    def worker(self, sock, boundary):
        port = str(sock.getsockname()[1])
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            rows = [line.split() for line in Path(self.args.access).read_text().splitlines()[boundary:]]
            pids = {row[0] for row in rows if len(row) == 2 and row[1] == port}
            if pids:
                assert len(pids) == 1 and pids <= self.workers, (port, pids, self.workers)
                return pids.pop()
            time.sleep(0.05)
        raise RuntimeError(f'no completed UDP access-log mapping for source {port}')

    def record(self, name, **values):
        event = {'assertion': name, **values}
        self.events.append(event)
        print(json.dumps(event), flush=True)

    def map_socket(self, sock):
        boundary = self.mark()
        sid = self.next_sid()
        sock.send(self.encode(6, sid, payload=b'map'))
        received = self.receive([sock])[sock]
        assert any(d['protocol'] == 4 and d['sid'] == sid for _, d in received), received
        return self.worker(sock, boundary)

    def socks_request(self):
        return b'\x05\x01\x00\x01\x7f\x00\x00\x01' + self.args.http.to_bytes(2, 'big')

    def http_request(self):
        return b'GET /known.txt HTTP/1.0\r\nHost: localhost\r\n\r\n'

    def opened(self, sock, sid):
        wire = self.encode(2, sid, payload=self.socks_request())
        sock.send(wire)
        received = self.receive([sock])[sock]
        assert any(d['protocol'] == 3 and d['sid'] == sid for _, d in received), received
        return wire, received

    @staticmethod
    def payload(received, sid):
        # Retransmits do not count twice; ordering is the protocol sequence.
        data = {d['seq']: bytes.fromhex(d['payload']) for _, d in received
                if d['sid'] == sid and d['protocol'] in (7, 11)}
        return b''.join(data[k] for k in sorted(data))

    def close(self, sock, sid, seq=2):
        sock.send(self.encode(4, sid, seq))
        self.receive([sock], 0.2)

    def run(self):
        pool = []
        for _ in range(16):
            sock = self.new_socket()
            pid = self.map_socket(sock)
            pool.append((sock, pid))
            if len(pool) >= 4 and len({p for _, p in pool}) >= 2:
                break
        assert len(pool) >= 4 and len({p for _, p in pool}) >= 2, 'UDP distribution <2 workers'
        self.record('distribution', sources={str(s.getsockname()[1]): p for s, p in pool})
        original, worker_a = pool[0]
        other, worker_b = next((s, p) for s, p in pool if p != worker_a)

        # One socket, three independently opened SOCKS sessions; access log is
        # written only after each pseudo connection is torn down.
        affinity = []
        for _ in range(3):
            boundary = self.mark()
            sid = self.next_sid()
            self.opened(original, sid)
            original.send(self.encode(6, sid, 1, self.http_request(), 2))
            received = self.receive([original], 1)[original]
            assert Path(self.args.known).read_bytes() in self.payload(received, sid), received
            self.close(original, sid)
            affinity.append(self.worker(original, boundary))
        assert affinity == [worker_a] * 3, affinity
        self.record('affinity', source_port=original.getsockname()[1], pids=affinity)

        # Try both observed branches, with at most 16 migrated source tuples.
        cross = False
        candidates = [s for s, p in pool if s is not original and p == worker_a]
        candidates += [s for s, p in pool if p != worker_a]
        for candidate in candidates[:16]:
            expected = next(p for s, p in pool if s is candidate)
            sid = self.next_sid()
            self.opened(original, sid)
            boundary = self.mark()
            candidate.send(self.encode(6, sid, 1, self.http_request(), 2))
            received = self.receive([original, candidate], 1)
            landed = self.worker(candidate, boundary)
            assert landed == expected
            if landed != worker_a:
                assert any(d['protocol'] == 4 and d['sid'] == sid
                           for _, d in received[candidate]), 'missing authenticated closeSessionRequest'
                cross = True
                self.record('migration-cross', source_port=candidate.getsockname()[1],
                            original_pid=worker_a, pid=landed, close_session_id=sid)
            else:
                assert not received[candidate], 'same-worker migration responded to new address'
                assert Path(self.args.known).read_bytes() in self.payload(received[original], sid), 'no HTTP delivery/old-address response'
                self.record('migration-same', source_port=candidate.getsockname()[1],
                            pid=landed, recv_bytes=0, old_recv_bytes=sum(len(w) for w, _ in received[original]))
            self.close(original, sid)
            if cross:
                break
        if not cross:
            self.record('migration-cross-SKIP', warning='no different worker in at most 16 attempts')

        # Record a valid OPEN on A, close it, and replay identical bytes on B.
        sid = self.next_sid()
        boundary = self.mark()
        wire, _ = self.opened(original, sid)
        self.close(original, sid, 1)
        assert self.worker(original, boundary) == worker_a
        boundary = self.mark()
        other.send(wire)
        received = self.receive([other])[other]
        assert not received, 'cross-worker replay was not globally rejected'
        assert self.worker(other, boundary) == worker_b
        self.record('cross-worker-replay', original_pid=worker_a, pid=worker_b,
                    source_port=other.getsockname()[1], recv_bytes=0)
        Path(self.args.ready).write_text(json.dumps({'stage': 'reload-ready'}))
        deadline = time.monotonic() + 45
        while not Path(self.args.resume).exists():
            if time.monotonic() >= deadline:
                raise RuntimeError('audited reload did not resume within 45s')
            time.sleep(0.05)
        self.workers = set(Path(self.args.resume).read_text().split())
        assert len(self.workers) == 2
        # Reload's new reuseport array can remap tuples: observe again rather
        # than assuming that A/B survive worker generation replacement.
        worker_a = self.map_socket(original)
        worker_b = self.map_socket(other)
        if worker_a == worker_b:
            for sock, _ in pool:
                if sock is original:
                    continue
                pid = self.map_socket(sock)
                if pid != worker_a:
                    other, worker_b = sock, pid
                    break
        assert worker_a != worker_b, 'no cross-worker reload witness'
        original.send(wire)
        received = self.receive([original])[original]
        assert any(d['protocol'] == 3 and d['sid'] == sid for _, d in received), 'same-tuple reload positive control failed'
        self.close(original, sid, 1)
        boundary = self.mark()
        other.send(wire)
        received = self.receive([other])[other]
        assert not received, 'reload lost shared replay history'
        assert self.worker(other, boundary) == worker_b
        self.record('reload-inheritance', original_pid=worker_a, pid=worker_b,
                    same_tuple_bytes='>0 authenticated OPEN response', migrated_bytes=0)
        return {'status': 'passed', 'events': self.events}


def main():
    parser = argparse.ArgumentParser()
    for name in ('codec', 'user', 'password', 'workers', 'access', 'known', 'ready', 'resume', 'result'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--port', required=True, type=int)
    parser.add_argument('--http', required=True, type=int)
    args = parser.parse_args()
    experiment = Experiment(args)
    try:
        result = experiment.run()
        Path(args.result).write_text(json.dumps(result, indent=2) + '\n')
    finally:
        for sock in experiment.sockets:
            sock.close()


if __name__ == '__main__':
    main()
