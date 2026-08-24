#!/usr/bin/env python3
"""Echo fixture for tests/e2e/selfcheck.sh.

Accepts connections and echoes back whatever is received until EOF. Gives
tcp_relay.py a healthy peer so the clean-drain path ("stop":"clean",
exit 0, symmetric byte counts) is exercised by the self-check.
"""
import argparse
import socket
import threading


def serve(conn):
    try:
        conn.settimeout(None)
        while True:
            b = conn.recv(65536)
            if not b:
                break
            conn.sendall(b)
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
