#!/usr/bin/env python3
"""Byte-counting TCP relay for e2e negative tests (tests/e2e/run_e2e.sh).

Listens on --listen, forwards every accepted connection to --target, and
counts application payload bytes in each direction across all connections.

Hardening (fix round 2):
  * Bytes are counted only AFTER dst.sendall() succeeds, so a count always
    means "actually forwarded to the peer", never merely "received from the
    peer" (c2s > 0 proves the attempt reached the server port).
  * The upstream socket uses a 5s *connect* timeout and is then returned to
    blocking mode: a silent server must never be turned into a
    relay-generated EOF by the relay's own I/O timeout.
  * Every connection's per-direction ending is recorded and classified as
    eof / reset / timeout / oserror:<errno> / dial-failed:<errno>.
  * On SIGTERM/SIGINT the relay first stops accepting (closes the
    listener), then waits up to --drain-timeout seconds for both
    forwarding threads of every connection to finish, and only then writes
    the final counts. If any forwarding thread is still stuck at the
    deadline, the relay writes "stop":"stuck" and exits 3: the caller must
    FAIL the test instead of treating a truncated observation as a true
    blackhole.

The counts file is written atomically at startup (zero counts, so readers
can distinguish "relay not up" from "zero bytes") and again after drain.

Exit 0 on clean drain; exit 2 on fatal setup errors (bind failure etc.);
exit 3 when forwarding threads failed to drain in time.
"""
import argparse
import json
import os
import signal
import socket
import sys
import threading
import time

counts = {"c2s": 0, "s2c": 0, "conns": 0}
events = []
forward_threads = []
lock = threading.Lock()
counts_file = None
srv = None
stopping = threading.Event()


def record(conn_id, direction, event):
    with lock:
        events.append({"conn": conn_id, "dir": direction, "event": event})


def write_counts(stop_state):
    with lock:
        data = dict(counts)
        data["events"] = list(events)
    data["stop"] = stop_state
    tmp = counts_file + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
        f.write("\n")
    os.replace(tmp, counts_file)


def pipe(src, dst, key, conn_id):
    # 全程阻塞 I/O：对端静默不得被 relay 自身的超时伪装成 EOF。
    try:
        while True:
            b = src.recv(65536)
            if not b:
                record(conn_id, key, "eof")
                break
            dst.sendall(b)
            with lock:
                counts[key] += len(b)  # 只计实际转发成功的字节
    except socket.timeout:
        record(conn_id, key, "timeout")
    except (ConnectionResetError, BrokenPipeError):
        record(conn_id, key, "reset")
    except OSError as e:
        record(conn_id, key, f"oserror:{e.errno}")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client_sock, target, conn_id):
    try:
        upstream = socket.create_connection(target, timeout=5)
        upstream.settimeout(None)  # connect 完成后恢复阻塞模式
    except OSError as e:
        record(conn_id, "c2s", f"dial-failed:{getattr(e, 'errno', '?')}")
        client_sock.close()
        return
    client_sock.settimeout(None)  # accepted socket 默认阻塞，显式声明
    with lock:
        counts["conns"] += 1
    t1 = threading.Thread(target=pipe, args=(client_sock, upstream, "c2s", conn_id),
                          daemon=True, name=f"pipe-{conn_id}-c2s")
    t2 = threading.Thread(target=pipe, args=(upstream, client_sock, "s2c", conn_id),
                          daemon=True, name=f"pipe-{conn_id}-s2c")
    with lock:
        forward_threads.extend((t1, t2))
    t1.start()
    t2.start()


def main():
    global counts_file, srv
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True, help="host:port")
    ap.add_argument("--target", required=True, help="host:port")
    ap.add_argument("--counts-file", required=True)
    ap.add_argument("--drain-timeout", type=float, default=5.0,
                    help="停止时等待转发线程排空的最长秒数")
    args = ap.parse_args()
    counts_file = args.counts_file
    lh, lp = args.listen.rsplit(":", 1)
    th, tp = args.target.rsplit(":", 1)
    target = (th, int(tp))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((lh, int(lp)))
    except OSError as e:
        print(f"bind {args.listen} failed: {e}", file=sys.stderr)
        return 2
    srv.listen(64)

    def on_signal(signum, frame):
        # 先停 accept：关闭监听 socket，主循环下一次 accept 立即 EBADF 退出。
        stopping.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    write_counts("running")  # 启动即落盘零计数
    conn_id = 0
    while not stopping.is_set():
        try:
            c, _ = srv.accept()
        except OSError:
            if stopping.is_set():
                break
            raise
        conn_id += 1
        threading.Thread(target=handle, args=(c, target, conn_id),
                         daemon=True).start()

    # 再等双向转发线程结束：排空不完整绝不落"干净"盘。循环重取列表，
    # 覆盖停止瞬间刚注册的新线程。
    deadline = time.monotonic() + args.drain_timeout
    seen = set()
    while time.monotonic() < deadline:
        with lock:
            pending = [t for t in forward_threads if t.name not in seen]
        if not pending:
            break
        for t in pending:
            t.join(max(0.0, deadline - time.monotonic()))
            seen.add(t.name)
    with lock:
        stuck = [t.name for t in forward_threads if t.is_alive()]
    if stuck:
        write_counts("stuck")
        print(f"forwarding threads did not drain in time: {stuck}",
              file=sys.stderr)
        return 3
    write_counts("clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
