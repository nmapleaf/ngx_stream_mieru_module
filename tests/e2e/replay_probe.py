#!/usr/bin/env python3
"""Bounded TCP replay probe for the V2a shared replay-cache e2e test.

Reads a captured client-to-server prefix, sends it directly to the mieru
listener, then counts application bytes received until the peer closes or an
absolute monotonic deadline expires. A reset is a normal zero-byte blackhole
ending; connect/send/other recv failures are probe errors.

The caller must also wrap this process in an outer ``timeout`` backstop and
must treat rc=124 as a test failure.

Prints exactly one result line: ``RECV_BYTES=<n> SOURCE_PORT=<p>``. The
source port lets the shell scenario prove that every replay used a distinct
TCP connection tuple.
"""
import argparse
import socket
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--dump-file", required=True)
    ap.add_argument("--read-timeout", type=float, default=3.0,
                    help="发送完成后的绝对读取期限（秒，monotonic）")
    ap.add_argument("--max-bytes", type=int, default=1048576,
                    help="最多接收的应用载荷字节数")
    args = ap.parse_args()

    if args.read_timeout <= 0:
        ap.error("--read-timeout 必须大于 0")
    if args.max_bytes <= 0:
        ap.error("--max-bytes 必须为正整数")

    try:
        with open(args.dump_file, "rb") as f:
            payload = f.read()
    except OSError as e:
        print(f"read dump failed: {e}", file=sys.stderr)
        return 2
    if not payload:
        print("dump file is empty", file=sys.stderr)
        return 2

    received = 0
    source_port = 0
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect((args.host, args.port))
            source_port = s.getsockname()[1]
            s.sendall(payload)
            deadline = time.monotonic() + args.read_timeout
            while received < args.max_bytes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                s.settimeout(remaining)
                try:
                    chunk = s.recv(min(65536, args.max_bytes - received))
                except socket.timeout:
                    break
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                received += len(chunk)
    except OSError as e:
        print(f"connect/send/recv failed: {e}", file=sys.stderr)
        return 2

    print(f"RECV_BYTES={received} SOURCE_PORT={source_port}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
