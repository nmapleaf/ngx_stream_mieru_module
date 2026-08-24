#!/usr/bin/env python3
"""Dribble fixture for tests/e2e/selfcheck.sh.

Accepts connections, waits for the client's payload, then sends one byte
every --interval seconds and never closes. Proves raw_probe.py's absolute
--read-timeout deadline cannot be held up indefinitely by a dribbling peer
(the pre-round-2 idle-timeout implementation would hang forever here).
"""
import argparse
import socket
import threading
import time


def serve(conn, interval):
    try:
        conn.settimeout(None)
        conn.recv(65536)  # 等探测载荷到达后再开始 dribble
        while True:
            time.sleep(interval)
            conn.sendall(b"x")
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--interval", type=float, default=1.5)
    ap.add_argument("--ready-file", required=True)
    args = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(8)
    with open(args.ready_file, "w") as f:
        f.write("ready\n")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn, args.interval),
                         daemon=True).start()


if __name__ == "__main__":
    main()
