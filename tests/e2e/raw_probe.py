#!/usr/bin/env python3
"""Raw TCP probe for the malformed-data blackhole test (tests/e2e/run_e2e.sh).

Sends the contents of --send-file to the service, then reads until the
connection ends, classifying the ending as exactly one of:
  eof      - orderly shutdown (recv returned b""; FIN)
  reset    - connection reset by peer (RST)
  timeout  - peer held the connection open past --read-timeout seconds
             (NOT a silent disconnect; callers must treat this as failure)
  maxbytes - received more than --max-bytes bytes of payload (read stopped)

Hardening (fix round 2):
  * --read-timeout is an ABSOLUTE deadline measured with time.monotonic(),
    armed right after sendall — not a per-recv idle timeout. Each recv()
    gets only the remaining time, so a peer that dribbles one byte every
    few seconds can no longer keep the probe alive forever.
  * --max-bytes is a STRICT cap (fix round 3): non-positive values are
    rejected, and each recv() is limited to min(65536, max_bytes - n), so
    the probe can never receive more than --max-bytes payload bytes in
    total (previously a fixed 65536-byte recv() could overshoot the cap).
  * The socket is closed via a context manager on every path.
  * run_e2e.sh additionally wraps the whole probe in an outer `timeout`
    backstop (rc=124 is reported as FAIL, never silently passed).

Prints one line "outcome=<eof|reset|timeout|maxbytes> bytes=<n>" where
bytes is the number of application payload bytes received from the server.
Because the probe itself is the server's TCP peer, this byte count is a
direct, true measurement of the server port's application payload.

Exit 0 after a completed probe (caller asserts outcome+bytes);
exit 2 on connect/send/recv failure.
"""
import argparse
import socket
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--send-file", required=True)
    ap.add_argument("--read-timeout", type=float, default=8.0,
                    help="绝对读期限（秒，monotonic deadline，非单次 recv 空闲超时）")
    ap.add_argument("--max-bytes", type=int, default=1048576,
                    help="最大接收字节数，超过即停止读取")
    args = ap.parse_args()

    if args.max_bytes <= 0:
        print(f"--max-bytes 必须为正整数（got {args.max_bytes}）", file=sys.stderr)
        return 2

    with open(args.send_file, "rb") as f:
        payload = f.read()

    n = 0
    outcome = None
    try:
        with socket.create_connection((args.host, args.port), timeout=5) as s:
            s.sendall(payload)
            deadline = time.monotonic() + args.read_timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    outcome = "timeout"
                    break
                s.settimeout(remaining)
                try:
                    # 严格上限：单次 recv 不得超过剩余额度（修复轮 3 Minor 1）。
                    b = s.recv(min(65536, args.max_bytes - n))
                except socket.timeout:
                    outcome = "timeout"
                    break
                except ConnectionResetError:
                    outcome = "reset"
                    break
                if not b:
                    outcome = "eof"
                    break
                n += len(b)
                if n >= args.max_bytes:
                    outcome = "maxbytes"
                    break
    except OSError as e:
        print(f"connect/send/recv failed: {e}", file=sys.stderr)
        return 2
    print(f"outcome={outcome} bytes={n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
