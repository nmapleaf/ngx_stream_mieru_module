#!/usr/bin/env python3
"""Real nginx -t quota parser matrix; run after make module and nginx build."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
NGINX = ROOT / "build/nginx-1.28.0/objs/nginx"
MODULE = ROOT / "build/ngx_stream_mieru_module.so"
RUN = ROOT / "build/quota-conf"


def main():
    RUN.mkdir(parents=True, exist_ok=True)
    cases = [
        ("plain", "", "64k", True),
        ("multi", "quota_mb=7 allow_private_ip quota_days=2 quota_days=32 "
         "allow_loopback_ip quota_mb=2147483647", "64k", True),
        ("zero-days", "quota_days=0 quota_mb=1", "64k", False),
        ("zero-mb", "quota_days=1 quota_mb=0", "64k", False),
        ("days-33", "quota_days=33 quota_mb=1", "64k", False),
        ("unpaired", "quota_days=1", "64k", False),
        ("unpaired-mb", "quota_mb=1", "64k", False),
        ("eight", "quota_days=1 quota_mb=1 " * 8, "64k", True),
        ("nine", "quota_days=1 quota_mb=1 " * 9, "64k", False),
        ("unknown", "unknown=1", "64k", False),
        ("overflow", "quota_days=1 quota_mb=2147483648", "64k", False),
        ("negative", "quota_days=-1 quota_mb=1", "64k", False),
        ("small-zone", "quota_days=1 quota_mb=1", "63k", False),
    ]
    for name, quota, size, allowed in cases:
        conf = RUN / (name + ".conf")
        conf.write_text(f"""load_module {MODULE};
error_log stderr notice;
pid {RUN}/nginx.pid;
events {{ worker_connections 16; }}
stream {{
    mieru_replay_shm_size 1m;
    mieru_quota_shm_size {size};
    server {{
        listen 127.0.0.1:29879;
        mieru on;
        mieru_user name=alice {quota} password=secret;
    }}
}}
""")
        result = subprocess.run([str(NGINX), "-t", "-p", str(RUN), "-c", str(conf)],
                                capture_output=True, text=True)
        assert (result.returncode == 0) == allowed, (name, result.stderr)
        if not allowed:
            assert "[emerg]" in result.stderr, (name, result.stderr)
        print(f"quota nginx -t: {name}: {'accept' if allowed else 'reject'}")
    print(f"quota nginx -t: {len(cases)} cases passed")


if __name__ == "__main__":
    main()
