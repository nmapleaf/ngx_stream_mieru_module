#!/usr/bin/env python3
"""Silent fixture for tests/e2e/selfcheck.sh.

Accepts connections, swallows whatever the client sends, and never
responds nor closes. A relay forwarding to this fixture has pipe threads
that can never drain, which proves tcp_relay.py exits 3 with
"stop":"stuck" instead of reporting a truncated observation as clean.
"""
import argparse
import socket
import threading


def serve(conn):
    try:
        conn.settimeout(None)
        while conn.recv(65536):
            pass  # 吞掉数据，永不响应、永不关闭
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
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
