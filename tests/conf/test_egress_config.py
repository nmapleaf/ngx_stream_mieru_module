#!/usr/bin/env python3
"""Real nginx -t matrix for the server loopback bypass directive."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
NGINX = ROOT / "build/nginx-1.28.0/objs/nginx"
MODULE = ROOT / "build/ngx_stream_mieru_module.so"
RUN = ROOT / "build/egress-conf"


def main():
    (RUN / "logs").mkdir(parents=True, exist_ok=True)
    cases = [
        ("default", "", "", True),
        ("on", "mieru_allow_loopback_destination on;", "", True),
        ("off", "mieru_allow_loopback_destination off;", "", True),
        ("invalid", "mieru_allow_loopback_destination yes;", "", False),
        ("numeric", "mieru_allow_loopback_destination 1;", "", False),
        ("missing", "mieru_allow_loopback_destination;", "", False),
        ("extra", "mieru_allow_loopback_destination on off;", "", False),
        ("duplicate", "mieru_allow_loopback_destination on; "
         "mieru_allow_loopback_destination off;", "", False),
        ("main-scope", "", "mieru_allow_loopback_destination on;", False),
    ]
    for name, server, main_scope, allowed in cases:
        conf = RUN / (name + ".conf")
        conf.write_text(f"""load_module {MODULE};
error_log stderr notice;
pid {RUN}/nginx.pid;
events {{ worker_connections 16; }}
stream {{
    {main_scope}
    server {{
        listen 127.0.0.1:29880;
        mieru on;
        mieru_user name=alice password=secret;
        {server}
    }}
}}
""")
        result = subprocess.run([str(NGINX), "-t", "-p", str(RUN), "-c", str(conf)],
                                capture_output=True, text=True)
        assert (result.returncode == 0) == allowed, (name, result.stderr)
        if not allowed:
            assert "[emerg]" in result.stderr, (name, result.stderr)
        print(f"egress nginx -t: {name}: {'accept' if allowed else 'reject'}")
    print(f"egress nginx -t: {len(cases)} cases passed")


if __name__ == "__main__":
    main()
