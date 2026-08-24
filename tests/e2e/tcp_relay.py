#!/usr/bin/env python3
"""Byte-counting TCP relay for e2e negative tests (tests/e2e/run_e2e.sh).

Listens on --listen, forwards every accepted connection to --target, and
counts application payload bytes in each direction across all connections.
The counts file is written atomically at startup (zero counts, so readers
can distinguish "relay not up" from "zero bytes") and again on
SIGTERM/SIGINT.

This gives the e2e script a real observation of the server port's
application payload: c2s > 0 proves the client attempt actually reached the
server; s2c == 0 proves the server emitted zero application bytes (true
blackhole), which a curl-level empty body cannot establish.

Exit code 2 on fatal setup errors (bind failure etc.).
"""
import argparse
import json
import os
import signal
import socket
import sys
import threading

counts = {"c2s": 0, "s2c": 0, "conns": 0}
lock = threading.Lock()
counts_file = None


def write_counts():
    with lock:
        data = dict(counts)
    tmp = counts_file + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
        f.write("\n")
    os.replace(tmp, counts_file)


def pipe(src, dst, key):
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            with lock:
                counts[key] += len(b)
            dst.sendall(b)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client_sock, target):
    try:
        upstream = socket.create_connection(target, timeout=5)
    except OSError:
        client_sock.close()
        return
    with lock:
        counts["conns"] += 1
    threading.Thread(target=pipe, args=(client_sock, upstream, "c2s"),
                     daemon=True).start()
    threading.Thread(target=pipe, args=(upstream, client_sock, "s2c"),
                     daemon=True).start()


def main():
    global counts_file
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True, help="host:port")
    ap.add_argument("--target", required=True, help="host:port")
    ap.add_argument("--counts-file", required=True)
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
        write_counts()
        os._exit(0)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    write_counts()  # 启动即落盘零计数
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            break
        threading.Thread(target=handle, args=(c, target),
                         daemon=True).start()
    return 0


if __name__ == "__main__":
    sys.exit(main())
