#!/usr/bin/env python3
"""Bounded reuseport experiments; retain every probed source socket until done.

The C adapter authenticates responses using the existing codec. Unknown-session
DATA maps kernel affinity without creating sessions. Migration uses *fresh*
DATA, not the recorded OPEN whose nonce is already in the global replay zone.

Two independently recorded packets back the reload evidence (review M2):
packet A stays on its own tuple as the same-tuple positive control, while
packet B is replayed from a different tuple to prove the reload inherited the
shared replay zone. The size-change reload afterwards rebuilds an empty zone
and the identical packet-B replay must then be accepted: the red state that
proves the 0B inheritance assertion really discriminates.

One file barrier per phase lets the shell's audited reload run while our
tuples stay bound: ready/resume bracket the same-size reload, and
ready2/resume2 bracket the fresh-zone (64m->32m) reload. Every wait and
socket operation is bounded, so a supervised kill always reclaims the probe
and its codec children promptly.
"""
import argparse
import json
from pathlib import Path
import select
import socket
import subprocess
import time

from pidfd_sig import read_starttime

MIGRATION_ATTEMPT_CAP = 16


def migration_sampling(emit, attempt, candidates, cap=MIGRATION_ATTEMPT_CAP):
    """Bounded migration sampling that branches on the observed landing (M6).

    attempt(sock) performs one live probe and returns the record classified by
    the *actual* landing ('migration-same' or 'migration-cross'); emit(record)
    publishes it. Sampling stops at the first cross-worker landing or after
    cap attempts, emitting SKIP+warning when no attempt landed on another
    worker. Deliberately free of live sockets so unit tests can inject
    landings and reach the SKIP path deterministically.
    """
    cross = False
    for candidate in candidates[:cap]:
        record = attempt(candidate)
        emit(record)
        if record['assertion'] == 'migration-cross':
            cross = True
            break
    if not cross:
        emit({'assertion': 'migration-cross-SKIP',
              'warning': f'no different worker in at most {cap} attempts'})
    return cross


class Experiment:
    def __init__(self, args):
        self.args = args
        self.wall = int(time.time())
        self.sockets = []
        self.sid = 0x72000000
        self.events = []
        self.workers = set(args.workers.split())

    def codec(self, mode, data, *fields):
        command = [self.args.codec, mode, self.args.user, self.args.password,
                   str(self.wall), *map(str, fields)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                # Before communicate/wait can reap this child, even a fast exit
                # retains its /proc starttime as a zombie (no PID reuse).
                with Path(self.args.codec_identities).open('a') as identities:
                    identities.write(f'{child.pid} {read_starttime(child.pid)}\n')
                out, err = child.communicate(data, timeout=5)
            except BaseException:
                child.kill()
                child.communicate()
                raise
            if child.returncode:
                raise subprocess.CalledProcessError(child.returncode, command, out, err)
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

    def wait_reload(self, path, label):
        deadline = time.monotonic() + 45
        while True:
            if Path(path).exists():
                # 防御性容错：读到不完整内容时在上限内重试（原子写后不可达）。
                workers = set(Path(path).read_text().split())
                if len(workers) == 2:
                    self.workers = workers
                    return
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{label} did not resume within 45s')
            time.sleep(0.05)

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
        for _ in range(MIGRATION_ATTEMPT_CAP):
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

        def migration_attempt(candidate):
            expected = next(p for s, p in pool if s is candidate)
            sid = self.next_sid()
            self.opened(original, sid)
            boundary = self.mark()
            candidate.send(self.encode(6, sid, 1, self.http_request(), 2))
            received = self.receive([original, candidate], 1)
            landed = self.worker(candidate, boundary)
            assert landed == expected, (landed, expected)
            port = candidate.getsockname()[1]
            record = None
            if landed != worker_a:
                assert any(d['protocol'] == 4 and d['sid'] == sid
                           for _, d in received[candidate]), 'missing authenticated closeSessionRequest'
                record = {'assertion': 'migration-cross', 'source_port': port,
                          'original_pid': worker_a, 'pid': landed,
                          'close_session_id': sid}
            else:
                assert not received[candidate], 'same-worker migration responded to new address'
                assert Path(self.args.known).read_bytes() in self.payload(received[original], sid), 'no HTTP delivery/old-address response'
                record = {'assertion': 'migration-same', 'source_port': port,
                          'pid': landed, 'recv_bytes': 0,
                          'old_recv_bytes': sum(len(w) for w, _ in received[original])}
            # 每轮尝试都关闭会话：不关则 original 上的伪连接要等 socks
            # deadline 才 teardown，后续 worker() 查找会被拖爆。
            self.close(original, sid)
            return record

        candidates = [s for s, p in pool if s is not original and p == worker_a]
        candidates += [s for s, p in pool if p != worker_a]
        migration_sampling(
            lambda record: self.record(record['assertion'],
                                      **{k: v for k, v in record.items()
                                         if k != 'assertion'}),
            migration_attempt, candidates)

        # Packet A (M2): recorded on its own tuple, then replayed from another
        # worker to prove the shared zone rejects it before any reload.
        sid_a = self.next_sid()
        boundary = self.mark()
        wire_a, _ = self.opened(original, sid_a)
        self.close(original, sid_a, 1)
        assert self.worker(original, boundary) == worker_a
        boundary = self.mark()
        other.send(wire_a)
        received = self.receive([other])[other]
        assert not received, 'cross-worker replay was not globally rejected'
        assert self.worker(other, boundary) == worker_b
        self.record('cross-worker-replay', original_pid=worker_a, pid=worker_b,
                    source_port=other.getsockname()[1], recv_bytes=0)

        # Packet B (M2): an independent recording whose migrated replay is the
        # reload-inheritance witness. Prefer a replay socket on a worker other
        # than the recording worker; the tuple difference carries the proof.
        packet_b_sock, packet_b_pid = next(
            (s, p) for s, p in pool if s is not original and s is not other)
        replay_sock, replay_pid = next(
            ((s, p) for s, p in pool
             if s is not packet_b_sock and s is not original and p != packet_b_pid),
            next((s, p) for s, p in pool if s is not packet_b_sock and s is not original))
        sid_b = self.next_sid()
        boundary = self.mark()
        wire_b, _ = self.opened(packet_b_sock, sid_b)
        self.close(packet_b_sock, sid_b, 1)
        assert self.worker(packet_b_sock, boundary) == packet_b_pid
        boundary = self.mark()
        replay_sock.send(wire_b)
        received = self.receive([replay_sock])[replay_sock]
        assert not received, 'packet B was not recorded into the shared replay zone'
        assert self.worker(replay_sock, boundary) == replay_pid
        self.record('packet-b-replay', source_port=replay_sock.getsockname()[1],
                    original_source_port=packet_b_sock.getsockname()[1],
                    pid=replay_pid, recv_bytes=0)

        Path(self.args.ready).write_text(json.dumps({'stage': 'reload-ready'}))
        self.wait_reload(self.args.resume, 'same-size reload')

        # The reload rebuilt the reuseport array: observe landings again before
        # relying on any tuple, and prefer a cross-worker replay witness.
        worker_a = self.map_socket(original)
        packet_b_pid = self.map_socket(packet_b_sock)
        replay_pid = self.map_socket(replay_sock)
        if replay_pid == packet_b_pid:
            for sock, _ in pool:
                if sock is packet_b_sock or sock is original:
                    continue
                pid = self.map_socket(sock)
                if pid != packet_b_pid:
                    replay_sock, replay_pid = sock, pid
                    break
        # M2 order: the different-tuple packet-B replay must be rejected first
        # (a non-inherited zone would accept it and this assertion goes red),
        # then the same-tuple packet-A positive control.
        boundary = self.mark()
        replay_sock.send(wire_b)
        received = self.receive([replay_sock])[replay_sock]
        assert not received, 'reload lost shared replay history for packet B'
        assert self.worker(replay_sock, boundary) == replay_pid
        original.send(wire_a)
        received = self.receive([original])[original]
        assert any(d['protocol'] == 3 and d['sid'] == sid_a for _, d in received), \
            'same-tuple reload positive control failed'
        same_tuple_bytes = sum(len(w) for w, _ in received)
        self.close(original, sid_a, 1)
        self.record('reload-inheritance',
                    source_port=replay_sock.getsockname()[1],
                    original_source_port=packet_b_sock.getsockname()[1],
                    replay_pid=replay_pid, migrated_bytes=0,
                    same_tuple_pid=worker_a,
                    same_tuple_source_port=original.getsockname()[1],
                    same_tuple_bytes=same_tuple_bytes)

        Path(self.args.ready2).write_text(json.dumps({'stage': 'fresh-zone-ready'}))
        self.wait_reload(self.args.resume2, 'fresh-zone reload')

        # Fresh-zone counterexample (M2 red state): the size change rebuilt an
        # empty zone, so the identical packet-B replay from a different tuple
        # must now be accepted, proving the 0B assertion above can go red.
        replay_pid = self.map_socket(replay_sock)
        boundary = self.mark()
        replay_sock.send(wire_b)
        received = self.receive([replay_sock])[replay_sock]
        fresh_bytes = sum(len(w) for w, _ in received)
        assert fresh_bytes > 0, 'fresh zone did not accept the migrated packet-B replay'
        assert any(d['protocol'] == 3 and d['sid'] == sid_b for _, d in received), received
        self.close(replay_sock, sid_b, 1)
        self.record('fresh-zone-replay', source_port=replay_sock.getsockname()[1],
                    original_source_port=packet_b_sock.getsockname()[1],
                    pid=self.worker(replay_sock, boundary), recv_bytes=fresh_bytes)
        return {'status': 'passed', 'events': self.events}


def main():
    parser = argparse.ArgumentParser()
    for name in ('codec', 'user', 'password', 'workers', 'access', 'known', 'ready',
                 'resume', 'ready2', 'resume2', 'result', 'codec-identities'):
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