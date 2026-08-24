#!/usr/bin/env python3
"""Raw TCP probe for the malformed-data blackhole test (tests/e2e/run_e2e.sh).

Sends the contents of --send-file to the service, then reads until the
connection ends, classifying the ending as exactly one of:
  eof     - orderly shutdown (recv returned b""; FIN)
  reset   - connection reset by peer (RST)
  timeout - peer held the connection open past --read-timeout seconds
            (NOT a silent disconnect; callers must treat this as failure)

Prints one line "outcome=<eof|reset|timeout> bytes=<n>" where bytes is the
number of application payload bytes received from the server. Because the
probe itself is the server's TCP peer, this byte count is a direct, true
measurement of the server port's application payload.

Replaces the previous `head -c ... | timeout N nc ... | wc -c` pipeline,
whose exit status came from wc (no pipefail), which could not distinguish
EOF from timeout, and whose nc variant semantics differ across systems.

Exit 0 after a completed probe (caller asserts outcome+bytes);
exit 2 on connect/send failure.
"""
import argparse
import socket
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--send-file", required=True)
    ap.add_argument("--read-timeout", type=float, default=8.0)
    args = ap.parse_args()

    with open(args.send_file, "rb") as f:
        payload = f.read()

    try:
        s = socket.create_connection((args.host, args.port), timeout=5)
        s.sendall(payload)
    except OSError as e:
        print(f"connect/send failed: {e}", file=sys.stderr)
        return 2

    s.settimeout(args.read_timeout)
    n = 0
    outcome = None
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            outcome = "timeout"
            break
        except ConnectionResetError:
            outcome = "reset"
            break
        except OSError as e:
            print(f"recv failed: {e}", file=sys.stderr)
            return 2
        if not b:
            outcome = "eof"
            break
        n += len(b)
    print(f"outcome={outcome} bytes={n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
