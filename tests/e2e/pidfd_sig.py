#!/usr/bin/env python3
"""Identity-checked atomic signal via pidfd (tests/e2e/run_e2e.sh, fix round 3).

os.pidfd_open() pins the kernel's struct pid: while the fd is held, the
numeric PID cannot be reused by another process. The identity re-check
(/proc starttime + exe) and the subsequent signal are therefore race-free
— the classic check-to-kill PID-reuse window is eliminated (Major 3③).
If the interpreter lacks the os.pidfd_open wrapper (e.g. some 3.11 builds),
the raw syscall is issued via ctypes (SYS_pidfd_open = 434 on the generic
syscall table: x86_64/aarch64/riscv).

usage:
  pidfd_sig.py --pid P --starttime S --exe E [--sig TERM] [--check-only]

  --starttime  /proc/<pid>/stat field 22 (jiffies), as recorded at spawn
  --exe        expected readlink(/proc/<pid>/exe); a " (deleted)" suffix
               on the current value is tolerated

exit codes:
  0  identity verified; signal sent (or --check-only verification passed)
  3  identity mismatch (PID reused) — nothing was signaled
  4  process already gone
  2  usage/internal error
"""
import argparse
import os
import signal
import sys


def pidfd_open(pid):
    """os.pidfd_open，缺失时回退 ctypes 直发 SYS_pidfd_open(434)。"""
    if hasattr(os, "pidfd_open"):
        return os.pidfd_open(pid)
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = libc.syscall(434, pid, 0)  # SYS_pidfd_open（generic table）
    if fd < 0:
        err = ctypes.get_errno()
        if err == 3:  # ESRCH
            raise ProcessLookupError(pid)
        raise OSError(err, os.strerror(err))
    return fd


def read_starttime(pid):
    with open(f"/proc/{pid}/stat") as f:
        stat = f.read()
    # comm 可含空格/括号：剥掉 "pid (comm) " 前缀后，第 20 个 token 即
    # stat 第 22 字段 starttime。
    rest = stat[stat.rindex(")") + 2:].split()
    return rest[19]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--starttime", required=True)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--sig", default="TERM")
    ap.add_argument("--check-only", action="store_true",
                    help="只核对身份不发信号")
    args = ap.parse_args()
    signum = getattr(signal, "SIG" + args.sig.upper(), None)
    if not isinstance(signum, signal.Signals):
        print(f"unknown signal: {args.sig}", file=sys.stderr)
        return 2

    try:
        fd = pidfd_open(args.pid)  # 钉住 struct pid，持有期间 PID 不可复用
    except ProcessLookupError:
        print("gone")
        return 4
    except OSError as e:
        print(f"pidfd_open({args.pid}) failed: {e}", file=sys.stderr)
        return 2
    try:
        try:
            st = read_starttime(args.pid)
            exe = os.readlink(f"/proc/{args.pid}/exe")
        except (OSError, IndexError, ValueError):
            print("gone")
            return 4
        exe_ok = exe == args.exe or exe == args.exe + " (deleted)"
        if st != args.starttime or not exe_ok:
            print(f"mismatch: recorded=[{args.starttime} {args.exe}] "
                  f"current=[{st} {exe}]")
            return 3
        if args.check_only:
            print("verified")
            return 0
        os.kill(args.pid, signum)  # pidfd 持有期间无 check-to-kill 窗口
        print(f"signaled {args.sig}")
        return 0
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
