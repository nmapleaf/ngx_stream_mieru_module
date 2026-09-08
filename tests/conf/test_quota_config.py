#!/usr/bin/env python3
"""Real nginx -t quota parser matrix; run after make module and nginx build."""
from pathlib import Path
import subprocess
import os
import re
import signal
import time

ROOT = Path(__file__).resolve().parents[2]
NGINX = ROOT / "build/nginx-1.28.0/objs/nginx"
MODULE = ROOT / "build/ngx_stream_mieru_module.so"
RUN = ROOT / "build/quota-conf"


def main():
    (RUN / "logs").mkdir(parents=True, exist_ok=True)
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
        ("capacity-fit", "quota_days=1 quota_mb=1", "64k", True),
        ("capacity", "quota_days=1 quota_mb=1", "64k", False),
    ]
    for name, quota, size, allowed in cases:
        conf = RUN / (name + ".conf")
        count = {"capacity-fit": 42, "capacity": 43}.get(name, 0)
        extra = "\n".join(f"mieru_user name=u{i} password=secret;" for i in range(count))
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
        {extra}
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
    # Real candidate-cycle rejection: master and its existing worker survive HUP.
    conf = RUN / "reload.conf"
    log = RUN / "reload.log"
    conf.write_text((RUN / "multi.conf").read_text())
    with log.open("w") as output:
        proc = subprocess.Popen([str(NGINX), "-p", str(RUN), "-c", str(conf),
                                 "-g", "daemon off;"], stdout=output, stderr=output)
        try:
            def wait_for(text):
                for _ in range(100):
                    if text in log.read_text():
                        return
                    assert proc.poll() is None, log.read_text()
                    time.sleep(.05)
                raise AssertionError(log.read_text())
            wait_for("start worker process ")
            worker_pid = int(re.search(r"start worker process (\d+)", log.read_text())[1])
            conf.write_text((RUN / "capacity.conf").read_text())
            proc.send_signal(signal.SIGHUP)
            wait_for("quota shared memory capacity insufficient")
            time.sleep(.2)
            assert proc.poll() is None, log.read_text()
            assert log.read_text().count("start worker process ") == 1, log.read_text()
            os.kill(worker_pid, 0)
            print("quota nginx reload: excess users rejected; old master/worker retained")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGQUIT)
            proc.wait(timeout=10)


if __name__ == "__main__":
    main()
