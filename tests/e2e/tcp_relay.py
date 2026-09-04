#!/usr/bin/env python3
"""Byte-counting TCP relay for e2e negative tests (tests/e2e/run_e2e.sh).

Listens on --listen, forwards every accepted connection to --target, and
counts application payload bytes in each direction across all connections.

Hardening (fix round 2):
  * The upstream socket uses a 5s *connect* timeout and is then returned to
    blocking mode: a silent server must never be turned into a
    relay-generated EOF by the relay's own I/O timeout.
  * Every connection's per-direction ending is recorded and classified as
    eof / reset / timeout / oserror:<errno> / dial-failed:<errno>.

Hardening (fix round 3):
  * Received and forwarded bytes are recorded SEPARATELY ("<dir>_recv" vs
    "<dir>"). Forwarding uses a send(memoryview) loop and every send()
    return value is accumulated, so bytes handed to the peer before a
    mid-stream failure are still counted — a failed sendall() can no longer
    silently drop partially-sent bytes. s2c==0 now means "nothing was
    forwarded", while s2c_recv==0 means "the server sent nothing at all";
    blackhole assertions must use s2c_recv.
  * Both handler threads (accept → connect → register) and pipe threads
    are tracked. Shutdown is a barrier: stop accepting → wait for every
    handler to finish registering its pipe threads → drain all pipe
    threads. A connection accepted just before SIGTERM can no longer be
    dropped while the relay reports a clean stop. Threads are always
    start()ed BEFORE being registered, so the drain loop never join()s an
    unstarted thread (RuntimeError).
    * On SIGTERM/SIGINT the relay writes "stop":"clean" only if every
    tracked thread finished within --drain-timeout; otherwise it writes
    "stop":"stuck" and exits 3 (caller must FAIL the test).

Hardening (fix round 4):
  * Each pipe thread is registered IMMEDIATELY after its start() succeeds
    (not after both start). If t2.start() fails, t1 is already tracked, so
    the drain barrier waits for t1 instead of wrongly reporting a clean
    stop. A start() failure records a "setup-error" event and closes both
    sockets so the running peer thread exits promptly.

Replay capture (V2a task 4):
  * --dump-first-bytes FILE [N] atomically records up to N bytes (N is capped
    at 1400, matching the e2e mieru_mtu) that were actually forwarded on the
    client-to-server direction of the first data-bearing connection. It
    never concatenates bytes from different TCP streams and never changes
    forwarding or EOF behavior.
  * The final counts JSON records each successfully connected upstream's local
    source port as `connections[conn_id].upstream_source_port`; the selected
    data-bearing dump connection is identified by `dump_conn_id` and
    `dump_upstream_source_port`. This is the port nginx logs as `$remote_port`.

The counts file is written atomically at startup (zero counts, so readers
can distinguish "relay not up" from "zero bytes") and again after drain.
When capture is enabled, the dump file is likewise initialized atomically
and refreshed after each captured send.

Exit 0 on clean drain; exit 2 on fatal setup errors (bind failure etc.);
exit 3 when any tracked thread failed to drain in time.
"""
import argparse
import json
import os
import signal
import socket
import sys
import threading
import time

# <dir>     —— 实际转发到对端的字节（send 逐次返回值累计，含部分发送）
# <dir>_recv —— 从本端收到的字节（收到 ≠ 到达；黑洞断言用 s2c_recv）
counts = {"c2s": 0, "s2c": 0, "c2s_recv": 0, "s2c_recv": 0, "conns": 0}
events = []
connection_info = {}
handler_threads = []
pipe_threads = []
lock = threading.Lock()
counts_file = None
dump_file = None
dump_limit = 1400
MAX_DUMP_BYTES = 1400
dump_conn_id = None
dump_data = bytearray()
srv = None
stopping = threading.Event()


def record(conn_id, direction, event):
    with lock:
        events.append({"conn": conn_id, "dir": direction, "event": event})


def write_counts(stop_state):
    with lock:
        data = dict(counts)
        data["events"] = list(events)
        data["connections"] = {
            str(conn_id): dict(info)
            for conn_id, info in connection_info.items()
        }
        data["dump_conn_id"] = dump_conn_id
        dump_info = connection_info.get(dump_conn_id, {})
        data["dump_upstream_source_port"] = dump_info.get(
            "upstream_source_port"
        )
    data["stop"] = stop_state
    tmp = counts_file + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
        f.write("\n")
    os.replace(tmp, counts_file)


def write_dump_locked():
    """Write dump_data atomically. Caller must hold lock."""
    if dump_file is None:
        return
    tmp = dump_file + ".tmp"
    with open(tmp, "wb") as f:
        f.write(dump_data)
    os.replace(tmp, dump_file)


def capture_forwarded(conn_id, data):
    """Capture one c2s stream only; never splice independent connections."""
    global dump_conn_id, dump_file
    if dump_file is None or not data:
        return
    with lock:
        if dump_conn_id is None:
            dump_conn_id = conn_id
        if conn_id != dump_conn_id or len(dump_data) >= dump_limit:
            return
        remaining = dump_limit - len(dump_data)
        dump_data.extend(data[:remaining])
        try:
            write_dump_locked()
        except OSError as e:
            # Capture is observational: a disk failure must not terminate a
            # forwarding pipe or manufacture EOF. Disable further writes;
            # the shell's minimum-size assertion will fail the scenario.
            events.append({"conn": conn_id, "dir": "c2s",
                           "event": f"dump-error:{e.errno}"})
            dump_file = None


def pipe(src, dst, key, conn_id):
    # 全程阻塞 I/O：对端静默不得被 relay 自身的超时伪装成 EOF。
    try:
        while True:
            b = src.recv(65536)
            if not b:
                record(conn_id, key, "eof")
                break
            with lock:
                counts[key + "_recv"] += len(b)
            # send(memoryview) 循环：按每次 send() 返回值累计，sendall
            # 中途失败时已部分发送的字节不再漏计（修复轮 3 Major 1）。
            mv = memoryview(b)
            while mv:
                n = dst.send(mv)
                if n <= 0:
                    raise BrokenPipeError("send() returned 0")
                # Capture only bytes whose send() succeeded, preserving the
                # exact c2s prefix observed by the mieru server.
                if key == "c2s":
                    capture_forwarded(conn_id, bytes(mv[:n]))
                with lock:
                    counts[key] += n
                mv = mv[n:]
    except socket.timeout:
        record(conn_id, key, "timeout")
    except (ConnectionResetError, BrokenPipeError):
        record(conn_id, key, "reset")
    except OSError as e:
        record(conn_id, key, f"oserror:{e.errno}")
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client_sock, target, conn_id):
    try:
        upstream = socket.create_connection(target, timeout=5)
        upstream.settimeout(None)  # connect 完成后恢复阻塞模式
    except OSError as e:
        record(conn_id, "c2s", f"dial-failed:{getattr(e, 'errno', '?')}")
        client_sock.close()
        return
    client_sock.settimeout(None)  # accepted socket 默认阻塞，显式声明
    try:
        upstream_source_port = upstream.getsockname()[1]
    except (OSError, IndexError, TypeError):
        record(conn_id, "c2s", "setup-error")
        upstream.close()
        client_sock.close()
        return
    with lock:
        counts["conns"] += 1
        connection_info[conn_id] = {
            "upstream_source_port": upstream_source_port,
        }
    t1 = threading.Thread(target=pipe, args=(client_sock, upstream, "c2s", conn_id),
                          daemon=True, name=f"pipe-{conn_id}-c2s")
    t2 = threading.Thread(target=pipe, args=(upstream, client_sock, "s2c", conn_id),
                          daemon=True, name=f"pipe-{conn_id}-s2c")
    # 每个线程成功 start() 后立即单独注册（修复轮 4 Minor 2）：
    # t2.start() 失败时 t1 已入列，屏障不会漏等 t1；启动失败标记连接
    # setup-error 并关闭 socket，绝不落 "clean" 盘。
    try:
        t1.start()
        with lock:
            pipe_threads.append(t1)
    except (OSError, RuntimeError) as e:
        record(conn_id, "c2s",
               f"thread-start-failed:{getattr(e, 'errno', type(e).__name__)}")
        record(conn_id, "c2s", "setup-error")
        for s in (upstream, client_sock):
            try: s.close()
            except OSError: pass
        return
    try:
        t2.start()
        with lock:
            pipe_threads.append(t2)
    except (OSError, RuntimeError) as e:
        record(conn_id, "s2c",
               f"thread-start-failed:{getattr(e, 'errno', type(e).__name__)}")
        record(conn_id, "s2c", "setup-error")
        # t1 已在运行并已注册——关闭 socket 令其自行退出，屏障会等它结束。
        for s in (upstream, client_sock):
            try: s.close()
            except OSError: pass


def main():
    global counts_file, dump_file, dump_limit, srv
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True, help="host:port")
    ap.add_argument("--target", required=True, help="host:port")
    ap.add_argument("--counts-file", required=True)
    ap.add_argument("--dump-first-bytes", nargs="+", metavar="ARG",
                    help="FILE [N]：落盘首条有数据连接实际转发的前 N 个 c2s 字节（N<=1400）")
    ap.add_argument("--drain-timeout", type=float, default=7.0,
                    help="停止时等待 handler/pipe 线程排空的最长秒数")
    args = ap.parse_args()
    counts_file = args.counts_file
    if args.dump_first_bytes is not None:
        if len(args.dump_first_bytes) not in (1, 2):
            ap.error("--dump-first-bytes 需要 FILE [N]")
        dump_file = args.dump_first_bytes[0]
        if len(args.dump_first_bytes) == 2:
            try:
                dump_limit = int(args.dump_first_bytes[1])
            except ValueError:
                ap.error("--dump-first-bytes 的 N 必须为正整数")
            if dump_limit <= 0 or dump_limit > MAX_DUMP_BYTES:
                ap.error(
                    f"--dump-first-bytes 的 N 必须在 1..{MAX_DUMP_BYTES} 范围内"
                )
        try:
            with lock:
                write_dump_locked()
        except OSError as e:
            print(f"initialize dump {dump_file} failed: {e}", file=sys.stderr)
            return 2
    lh, lp = args.listen.rsplit(":", 1)
    th, tp = args.target.rsplit(":", 1)
    target = (th, int(tp))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((lh, int(lp)))
    except OSError as e:
        print(f"bind {args.listen} failed: {e}", file=sys.stderr)
        return 2
    srv.listen(64)

    def on_signal(signum, frame):
        # 先停 accept：关闭监听 socket，主循环下一次 accept 立即 EBADF 退出。
        stopping.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    write_counts("running")  # 启动即落盘零计数
    conn_id = 0
    while not stopping.is_set():
        try:
            c, _ = srv.accept()
        except OSError:
            if stopping.is_set():
                break
            raise
        conn_id += 1
        # handler 线程与 accept 循环同属主线程顺序执行：主循环退出时
        # 所有已 start 的 handler 必然已注册，不存在"未被跟踪的连接"。
        t = threading.Thread(target=handle, args=(c, target, conn_id),
                             daemon=True, name=f"handle-{conn_id}")
        t.start()
        with lock:
            handler_threads.append(t)

    # 同步屏障（修复轮 3 Major 2）：停 accept → 等全部 handler 完成
    # connect 与 pipe 线程注册 → 再排空全部 pipe 线程。任何一环未在
    # drain 期限内结束都落 "stuck" 且 exit 3，绝不落"干净"盘。
    deadline = time.monotonic() + args.drain_timeout

    # 阶段 1：等 handler 完成注册（connect 最长 5s 有界）。
    while time.monotonic() < deadline:
        with lock:
            pending = [t for t in handler_threads if t.is_alive()]
        if not pending:
            break
        for t in pending:
            t.join(max(0.0, deadline - time.monotonic()))

    # 阶段 2：排空 pipe 线程。阶段 1 结束后不会有新注册，仍循环重取
    # 列表防御停止瞬间的注册尾巴。
    seen = set()
    while time.monotonic() < deadline:
        with lock:
            pending = [t for t in pipe_threads if t.name not in seen]
        if not pending:
            break
        for t in pending:
            t.join(max(0.0, deadline - time.monotonic()))
            seen.add(t.name)

    with lock:
        stuck = [t.name for t in handler_threads + pipe_threads if t.is_alive()]
    if stuck:
        write_counts("stuck")
        print(f"relay threads did not drain in time: {stuck}",
              file=sys.stderr)
        return 3
    write_counts("clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
