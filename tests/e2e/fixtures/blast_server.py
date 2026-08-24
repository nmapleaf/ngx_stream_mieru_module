#!/usr/bin/env python3
"""Blast fixture for tests/e2e/selfcheck.sh.

Accepts a connection and immediately sends --bytes payload bytes, then
closes. Used to prove raw_probe.py enforces --max-bytes as a strict cap
(each recv is limited to the remaining budget).
"""
import argparse
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--bytes", type=int, default=100000)
    ap.add_argument("--ready-file", required=True)
    args = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(8)
    with open(args.ready_file, "w") as f:
        f.write("ready\n")
    payload = b"A" * 65536
    while True:
        conn, _ = srv.accept()
        try:
            left = args.bytes
            while left > 0:
                chunk = payload[:min(65536, left)]
                conn.sendall(chunk)
                left -= len(chunk)
        except OSError:
            pass
        finally:
            conn.close()


if __name__ == "__main__":
    main()
