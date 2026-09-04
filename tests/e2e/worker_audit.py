#!/usr/bin/env python3
"""Worker birth/exit instance auditor for e2e (fix round 4, Major 4).

nginx error_log records worker births ("start worker process <pid>") and
exits ("worker process <pid> exited with code <N>"). A PID can be reused:
worker A (pid P) born at line L1 exits at L2, then worker B (pid P) born at
L3 exits at L4. Deduping by PID (sort -u) merges the two instances and a
grep for "exited with code 0" matches the first, hiding a bad exit code on
the second instance. This auditor keeps each birth as a DISTINCT instance
keyed by (birth_line, pid) and correlates it with the NEXT matching exit
record after its birth line, so every instance is independently verified.

Exit records are consumed ONE-TO-ONE per PID: an exit matched to a birth
is removed from the candidate pool and cannot match a later birth of the
same PID. Additionally, an instance's exit must fall between its birth
line and the next birth of the same PID — if the only exit is at or after
the next birth, the earlier instance is judged missing-exit (not
exited-0). This prevents the false-green where instance A (missing exit)
and instance B (same PID, normal exit) both match B's exit record.

It also cross-checks "still alive" assertions: a (pid, starttime) pair is
asserted NOT to be currently alive (proc starttime match defeats PID-reuse
false-alive), and "must-include" pids (pgrep-sighted workers) warn if no
birth record is found in the audited range.

Reload-boundary mode locates the authoritative master-side pair after a
signal was sent: "signal 1 (SIGHUP) received" followed by the plural
"start worker processes" batch marker. Singular "start worker process P"
lines before that batch marker remain part of the old generation.

usage:
  worker_audit.py --log FILE [--born-in FROM[:TO]] [--require-exit] \\
                  [--alive PID:STARTTIME ...] [--must-include PID ...]
  worker_audit.py --log FILE --master-pid PID --reload-boundary-after LINE

  --born-in FROM[:TO]   audit births in log line range [FROM, TO];
                        TO omitted or empty = through EOF
  --require-exit        every audited birth must have a matching exit with
                        code 0 (missing exit or non-zero code → FAIL)
  --alive PID:STARTTIME assert this (pid, starttime) pair is NOT currently
                        alive per /proc (starttime match defeats PID reuse)
  --must-include PID    warn (FAIL) if no birth record found for this PID
                        in the audited range (pgrep-sighted worker missing
                        from the log)

Prints per-instance lines (one per audited birth):
  pid=<P> birth=<L> exit=<L|-> code=<N|-> status=<exited-0|exited-N|missing-exit|still-alive|no-birth>
plus must-include warnings and a summary: PASS=<n> FAIL=<n>
Exit 0 if no FAIL, else 1.
"""
import argparse
import os
import re
import sys

BIRTH_RE = re.compile(r"start worker process (\d+)")
EXIT_RE = re.compile(r"worker process (\d+) exited with code (\d+)")


def find_reload_boundary(log_path, master_pid, after_line):
    """Return (hup_line, batch_line), or None until both markers exist."""
    hup_line = None
    master_re = re.compile(rf"(?<![0-9]){master_pid}#[0-9]+:")
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            if i <= after_line or master_re.search(line) is None:
                continue
            if hup_line is None:
                if "signal 1 (SIGHUP) received" in line:
                    hup_line = i
                continue
            if "start worker processes" in line:
                return hup_line, i
    return None


def proc_starttime(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
    except (OSError, ValueError):
        return None
    try:
        rest = stat[stat.rindex(")") + 2:].split()
        return rest[19]
    except (IndexError, ValueError):
        return None


def parse_log(log_path, from_line, to_line):
    """Return (all_births, audited_births, exits) where:
    - all_births: every birth from from_line through EOF (for global
      same-PID next-birth computation — a birth *outside* the audit
      range still bounds the next-birth of an in-range birth of the
      same PID, preventing cross-range false-green);
    - audited_births: births within [from_line, to_line] (the instances
      we actually audit/output);
    - exits: exit records from from_line through EOF so that a birth
      near the end of the range can still find its exit record written
      later (e.g. an old-gen worker whose 'exited' line lands after the
      reload boundary).

    定向修复轮 2（Bug 2 跨范围误配）：旧代码在构建 birth_next 前已丢弃
    to_line 之后的 birth——若 A 在审计范围内、同 PID 的 B 在上界外、随后
    仅有 B 的正常退出，A 的 next_bl 为 None，B 的退出被匹配给 A（假绿）。
    修复：解析完整日志全部 birth 建立全局同 PID 下一 birth，再单独筛选
    需输出/审计的 birth。
    """
    all_births = []
    audited_births = []
    exits = []
    with open(log_path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            if i < from_line:
                continue
            m = BIRTH_RE.search(line)
            if m:
                pid = int(m.group(1))
                all_births.append((i, pid))
                if to_line is None or i <= to_line:
                    audited_births.append((i, pid))
                continue
            m = EXIT_RE.search(line)
            if m:
                exits.append((i, int(m.group(1)), int(m.group(2))))
    return all_births, audited_births, exits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--born-in", default="1:",
                    help="FROM[:TO] line range (TO empty = EOF)")
    ap.add_argument("--require-exit", action="store_true")
    ap.add_argument("--alive", action="append", default=[],
                    help="PID:STARTTIME — assert not currently alive")
    ap.add_argument("--must-include", action="append", default=[],
                    help="PID — warn if no birth in range")
    ap.add_argument("--master-pid", type=int,
                    help="nginx master PID（reload boundary mode）")
    ap.add_argument("--reload-boundary-after", type=int,
                    help="只在该日志行之后查找 HUP + plural batch marker")
    args = ap.parse_args()

    if args.reload_boundary_after is not None:
        if args.master_pid is None:
            ap.error("--reload-boundary-after 需要 --master-pid")
        boundary = find_reload_boundary(
            args.log, args.master_pid, args.reload_boundary_after)
        if boundary is None:
            return 1
        print(f"hup_line={boundary[0]} batch_line={boundary[1]}")
        return 0

    spec = args.born_in.split(":", 1)
    from_line = int(spec[0]) if spec[0] else 1
    to_line = int(spec[1]) if len(spec) > 1 and spec[1] else None

    all_births, births, exits = parse_log(args.log, from_line, to_line)

    # exits_by_pid: pid -> list of (line, code), sorted by line
    exits_by_pid = {}
    for line, pid, code in exits:
        exits_by_pid.setdefault(pid, []).append((line, code))

    # 定向修复 Bug 2：退出记录必须一对一消费，且某实例的退出必须位于
    # 其 birth 与下一次同 PID birth 之间。旧代码独立查找 birth_line 之后
    # 的第一个 exit，不消费——同 PID 实例 A 缺退出行时，实例 B 的退出行
    # 同时匹配 A 和 B，两实例均判 exited-0（假绿）。
    # 修复：每个 PID 维护退出消费指针；逐实例查找第一个未消费且在
    # (birth_line, next_birth_line) 区间内的退出记录，找到即消费（指针
    # 前移），不再对后续实例可见。无匹配则判 missing-exit。
    # 定向修复轮 2（跨范围误配）：birth_next 必须从 *全部* birth（含
    # 范围外的）建立，否则范围外的同 PID birth 不会出现在 birth_next
    # 中，范围内实例的 next_bl 为 None，范围外的退出被匹配给范围内实例。
    birth_next = {}  # birth_line -> next_birth_line or None
    pid_birth_lines = {}
    for bl, pid in all_births:
        pid_birth_lines.setdefault(pid, []).append(bl)
    for pid, lines in pid_birth_lines.items():
        for i, bl in enumerate(lines):
            birth_next[bl] = lines[i + 1] if i + 1 < len(lines) else None

    exit_ptrs = {}  # pid -> next index to check in exits_by_pid[pid]
    pass_n = 0
    fail_n = 0
    seen_pids = set()

    for birth_line, pid in births:
        seen_pids.add(pid)
        next_bl = birth_next.get(birth_line)
        candidates = exits_by_pid.get(pid, [])
        ptr = exit_ptrs.get(pid, 0)
        exit_line = None
        exit_code = None
        while ptr < len(candidates):
            el, ec = candidates[ptr]
            if el <= birth_line:
                # 退出在 birth 之前（或同行），属上一实例残留，跳过
                ptr += 1
                continue
            if next_bl is not None and el >= next_bl:
                # 退出属于下一次同 PID 实例，本实例缺退出
                break
            # 命中：消费此退出记录（指针前移，不再对后续实例可见）
            exit_line = el
            exit_code = ec
            ptr += 1
            break
        exit_ptrs[pid] = ptr
        if exit_line is None:
            status = "missing-exit"
        elif exit_code == 0:
            status = "exited-0"
        else:
            status = f"exited-{exit_code}"
        ok = (not args.require_exit) or status == "exited-0"
        if ok:
            pass_n += 1
        else:
            fail_n += 1
        print(f"pid={pid} birth={birth_line} exit={exit_line or '-'} "
              f"code={exit_code if exit_code is not None else '-'} status={status}")

    # must-include: pgrep 发现但日志范围内无诞生的 worker
    for pid_s in args.must_include:
        pid = int(pid_s)
        if pid in seen_pids:
            continue
        fail_n += 1
        print(f"pid={pid} birth=- exit=- code=- status=no-birth "
              f"(pgrep 发现但日志范围 [{from_line},{to_line or 'EOF'}] 无诞生记录)")

    # alive 断言：(pid, starttime) 当前不应存活
    for pair in args.alive:
        try:
            pid_s, st = pair.split(":", 1)
            pid = int(pid_s)
        except ValueError:
            print(f"bad --alive pair: {pair}", file=sys.stderr)
            fail_n += 1
            continue
        cur = proc_starttime(pid)
        if cur is not None and cur == st:
            fail_n += 1
            print(f"pid={pid} status=still-alive (starttime={st} 仍存活)")
        else:
            pass_n += 1
            print(f"pid={pid} status=not-alive (starttime={st} 已退出/不存在)")

    print(f"summary PASS={pass_n} FAIL={fail_n}")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())