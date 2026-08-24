#!/usr/bin/env python3
"""Identity-checked atomic signal via pidfd (tests/e2e/run_e2e.sh, fix round 4).

os.pidfd_open() pins the kernel's struct pid: while the fd is held, the
numeric PID cannot be reused by another process. The identity re-check
(/proc starttime + exe) and the subsequent signal are therefore race-free
— the classic check-to-kill PID-reuse window is eliminated (Major 1).

The signal itself is sent via pidfd_send_signal(fd, sig, NULL, 0) — NOT
os.kill(pid, sig). Holding the pidfd alone does not stop numeric-PID
reuse by *another* process; only signalling through the fd guarantees the
signal lands on the exact struct pid we verified (Major 1, fix round 4).
If the interpreter lacks the os wrappers (e.g. some 3.11 builds), the raw
syscalls are issued via ctypes:
  SYS_pidfd_open        = 434  (generic syscall table)
  SYS_pidfd_send_signal = 424  (x86_64 / generic)

usage:
  pidfd_sig.py --pid P --starttime S --exe E [--sig TERM] [--check-only]
               [--pre-signal-sleep SEC] [--trace]

  --starttime           /proc/<pid>/stat field 22 (jiffies), as recorded at spawn
  --exe                 expected readlink(/proc/<pid>/exe); a " (deleted)" suffix
                        on the current value is tolerated
  --pre-signal-sleep    sleep this many seconds between identity verification
                        and signal delivery (test harness: lets the target exit
                        in the window to exercise the pidfd_send_signal ESRCH
                        path, returning gone/rc=4)
  --trace               print the signal method used to stderr (test harness
                        asserts pidfd_send_signal was actually invoked, not
                        a numeric-PID os.kill fallback)

exit codes:
  0  identity verified; signal sent (or --check-only verification passed)
  3  identity mismatch (PID reused) — nothing was signaled
  4  process already gone (ESRCH from pidfd_open or pidfd_send_signal)
  2  usage/internal error
"""
import argparse
import os
import signal
import sys
import time

SYS_pidfd_open = 434
SYS_pidfd_send_signal = 424


def pidfd_open(pid):
    """os.pidfd_open，缺失时回退 ctypes 直发 SYS_pidfd_open(434)。"""
    if hasattr(os, "pidfd_open"):
        return os.pidfd_open(pid), "os.pidfd_open"
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = libc.syscall(SYS_pidfd_open, pid, 0)
    if fd < 0:
        err = ctypes.get_errno()
        if err == 3:  # ESRCH
            raise ProcessLookupError(pid)
        raise OSError(err, os.strerror(err))
    return fd, "syscall(434)"


def pidfd_send_signal(fd, signum):
    """os.pidfd_send_signal，缺失时回退 ctypes 直发
    SYS_pidfd_send_signal(424)。经 fd 发信号——持有 pidfd 期间数字 PID
    不可复用，信号必然落在我们核对的 struct pid 上（Major 1，修复轮 4）。
    禁止回退数值 PID os.kill。"""
    if hasattr(os, "pidfd_send_signal"):
        os.pidfd_send_signal(fd, signum)
        return "os.pidfd_send_signal"
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.syscall(SYS_pidfd_send_signal, fd, signum, None, 0)
    if rc < 0:
        err = ctypes.get_errno()
        if err == 3:  # ESRCH — 目标已退出
            raise ProcessLookupError(fd)
        raise OSError(err, os.strerror(err))
    return f"pidfd_send_signal:syscall({SYS_pidfd_send_signal})"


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
    ap.add_argument("--pre-signal-sleep", type=float, default=0.0,
                    help="核对后、发信号前睡眠秒数（测试用：让目标在窗口内退出）")
    ap.add_argument("--trace", action="store_true",
                    help="向 stderr 打印信号方法（测试断言 pidfd 路径被调用）")
    args = ap.parse_args()
    signum = getattr(signal, "SIG" + args.sig.upper(), None)
    if not isinstance(signum, signal.Signals):
        print(f"unknown signal: {args.sig}", file=sys.stderr)
        return 2

    try:
        fd, open_method = pidfd_open(args.pid)  # 钉住 struct pid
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
        if args.pre_signal_sleep > 0:
            time.sleep(args.pre_signal_sleep)
        # 经 pidfd 发信号（Major 1，修复轮 4）：持有 fd 期间 PID 不可复用，
        # 信号落在核对的 struct pid 上。ESRCH→gone，其他错误→内部错误；
        # 禁止回退数值 PID os.kill。
        try:
            sig_method = pidfd_send_signal(fd, signum)
        except ProcessLookupError:
            # 核对通过后、发信号前目标退出——pidfd 仍钉住原 struct pid，
            # 信号无处送达即 ESRCH，明确报 gone（不是 mismatch）。
            if args.trace:
                print(f"method={open_method}+pidfd_send_signal(ESRCH)",
                      file=sys.stderr)
            print("gone")
            return 4
        except OSError as e:
            print(f"pidfd_send_signal({fd}, {signum}) failed: {e}",
                  file=sys.stderr)
            return 2
        if args.trace:
            print(f"method={open_method}+{sig_method}", file=sys.stderr)
        print(f"signaled {args.sig}")
        return 0
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())