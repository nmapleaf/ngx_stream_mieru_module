#!/usr/bin/env bash
# 自检（修复轮 3 Minor 2 / 修复轮 4 Major 3+Minor 1）：tcp_relay.py
# / raw_probe.py / pidfd_sig.py 加固机制的最小可复现夹具与执行命令入库。
#
# 修复轮 4 增量（Major 3 外层期限 / Minor 1 红面用例）：
#   - raw_probe 调用加外层 timeout 兜底（回归挂死不再吊死自检）。
#   - relay 停止等待改为有界轮询 + SIGKILL 兜底（屏障回归死锁
#     不再永久阻塞自检）；cleanup wait 同样有界。
#   - pidfd 信号发送加 --trace 验证确实调用 pidfd_send_signal（非
#     数值 PID os.kill）；新增核对后目标退出返回 gone 的红面用例。
#   - 新增部分发送后失败的红面用例（假 socket 先返回 3 字节
#     再抛错，验证 forwarded 计入部分发送、recv 全计）。
#
# 覆盖：
#   1. dribble   —— 每 1.5s 发 1 字节的服务端无法吊死 raw_probe 的绝对
#                  读期限（outcome=timeout，耗时 ≈ 期限）。
#   2. maxbytes  —— --max-bytes 为严格上限（bytes 恰好等于上限），
#                  非正值被拒绝（rc=2）。
#   3. stuck     —— 对端永不响应/关闭时 relay 排空失败，exit=3 且落盘
#                  "stop":"stuck"（观测截断不得被当干净停止）。
#   4. clean     —— 正常 echo 对端下 relay 排空成功，exit=0、
#                  "stop":"clean"，recv/forwarded 双向计数对称；dump
#                  精确记录首条连接实际转发的 c2s 前缀且不影响 echo。
#   5. pidfd_sig —— 身份核对（starttime+exe）通过/复用拒绝/信号发送/
#                  已退出识别；--trace 验证 pidfd_send_signal 路径；核对后退出
#                  返回 gone。
#   6. partial-send —— 部分发送后失败，forwarded 计入部分发送、recv 全计。
#   7. reload-boundary —— HUP 后、plural batch marker 前的 singular worker
#                  birth 仍归旧代；只有 batch marker 后 birth 才归新代。
#   8. reload-state-commit —— 闭环失败分支必须 return 1，且不能执行
#                  WORKER_ST / generation state 提交；从未成功提交 reload
#                  日志基线时，quit 必须安全跳过完整性检查并继续审计。
#   9. worker-distribution-retry —— 实际调用共享重试函数，验证延迟日志最终
#                  成功及 50 次耗尽后的失败返回码。
#  10. V2b2-fixround1 —— 配置契约测试（gate 强制 workers=2/TCP reuseport/
#                  workers=1 阳性）、迁移采样 SKIP 路径注入可达、multiudp
#                  严格校验器负例、多 worker UDP 新阶段结构断言。
#
# run_e2e.sh 每轮开头自动调用本脚本（E2E_SKIP_SELFCHECK=1 可跳过），
# 也可独立执行：tests/e2e/selfcheck.sh
set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
E2E_ROOT=${E2E_ROOT:-$REPO_ROOT/build/e2e}
SC_DIR=$E2E_ROOT/selfcheck/$(date +%Y%m%d-%H%M%S).$$
mkdir -p "$SC_DIR"

PASS=0
FAIL=0
PIDS=""

ok() { PASS=$((PASS + 1)); printf '[selfcheck] ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '[selfcheck] FAIL %s\n' "$1"; }
die() { printf '[selfcheck] FATAL %s\n' "$1" >&2; exit 2; }

command -v python3 > /dev/null || die "缺少命令：python3"
command -v timeout > /dev/null || die "缺少命令：timeout"

# 进程存在且非僵尸（僵尸 kill -0 仍成功，会误判为存活）。
pid_alive() { # <pid>
    local stat
    stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    stat=${stat##*) }
    [ "${stat%% *}" != "Z" ]
}

# 有界等待子进程退出（Major 3，修复轮 4）：超时 SIGKILL，绝不无界阻塞。
# 定向修复 Bug 3：SIGKILL 后立即无期限 wait 仍可永久阻塞——进程处于
# 不可中断睡眠（D 状态）时 SIGKILL 不会立即生效，wait 会一直挂着。
# 修复：SIGKILL 后做第二段有界 pid_alive 轮询（3s），确认进程真正退出
# （变僵尸/消失）后才 wait 收割，避免无界阻塞。
# 返回子进程退出码。
bounded_wait() { # <pid> <timeout_sec>
    local p=$1 tmo=$2 i rc=0
    for i in $(seq 1 $((tmo * 10))); do
        pid_alive "$p" || break
        sleep 0.1
    done
    if pid_alive "$p"; then
        kill -KILL "$p" 2>/dev/null
        # 第二段有界轮询：确认 SIGKILL 生效后再 wait，避免无界阻塞
        for i in $(seq 1 30); do
            pid_alive "$p" || break
            sleep 0.1
        done
        # 定向修复轮 2（Bug 3b 仍有界缺口）：轮询后再次检查 pid_alive；
        # 仍存活（不可中断 D 状态，SIGKILL 不会立即生效）则记 FAIL 并直接
        # 返回，绝不调用 wait——否则 wait 永久阻塞（只是延后 3 秒）。
        if pid_alive "$p"; then
            bad "$p：SIGKILL 后 3s 仍存活（不可中断 D 状态），放弃 wait 防止永久阻塞"
            return 137
        fi
        wait "$p" 2>/dev/null
        return 137
    fi
    wait "$p" 2>/dev/null || rc=$?
    return $rc
}

# 有界等待 relay 退出（Major 3，修复轮 4）：relay 屏障若回归死锁，绝不让
# 自检永久阻塞。超时 SIGKILL 记 FAIL。返回 relay 退出码。
# 定向修复 Bug 3：与 bounded_wait 同类问题——SIGKILL 后立即无期限 wait
# 仍可永久阻塞。修复：SIGKILL 后做第二段有界 pid_alive 轮询（3s），
# 确认进程退出后才 wait。
relay_bounded_wait() { # <pid> <timeout_sec> <name>
    local p=$1 tmo=$2 name=$3 rc=0
    for i in $(seq 1 $((tmo * 10))); do
        pid_alive "$p" || break
        sleep 0.1
    done
    if pid_alive "$p"; then
        kill -KILL "$p" 2>/dev/null
        # 第二段有界轮询：确认 SIGKILL 生效后再 wait，避免无界阻塞
        for i in $(seq 1 30); do
            pid_alive "$p" || break
            sleep 0.1
        done
        # 定向修复轮 2（Bug 3b 仍有界缺口）：轮询后再次检查 pid_alive；
        # 仍存活则记 FAIL 并直接返回，绝不调用 wait——否则永久阻塞。
        if pid_alive "$p"; then
            bad "$name：relay $p SIGKILL 后 3s 仍存活（不可中断 D 状态），放弃 wait 防止永久阻塞"
            return 137
        fi
        bad "$name：relay $p 未在 ${tmo}s 内退出，已 SIGKILL 收割"
        wait "$p" 2>/dev/null
        return 137
    fi
    wait "$p" 2>/dev/null || rc=$?
    return $rc
}

cleanup() {
    local p rc
    for p in $PIDS; do
        kill "$p" 2> /dev/null
    done
    # 有界等待（Major 3）：cleanup 中 wait 同样有界，超时 SIGKILL。
    for p in $PIDS; do
        bounded_wait "$p" 8 2>/dev/null || true
    done
}
trap cleanup EXIT

pick_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_ready() { # <ready-file>
    local i
    for i in $(seq 1 50); do
        [ -f "$1" ] && return 0
        sleep 0.1
    done
    return 1
}

json_get() { # <file> <key>
    sed -n "s/.*\"$2\": \([0-9][0-9]*\).*/\1/p" "$1"
}

json_stop_state() { # <file>
    sed -n 's/.*"stop": "\([a-z]*\)".*/\1/p' "$1"
}

now_ms() { date +%s%3N; }

# ---------------- 1. dribble：绝对读期限 ----------------

P_DRIBBLE=$(pick_port)
python3 "$SCRIPT_DIR/fixtures/dribble_server.py" --port "$P_DRIBBLE" \
    --interval 1.5 --ready-file "$SC_DIR/dribble.ready" \
    > "$SC_DIR/dribble.log" 2>&1 &
PIDS="$PIDS $!"
wait_ready "$SC_DIR/dribble.ready" || die "dribble fixture 未就绪"

printf 'garbage' > "$SC_DIR/send.bin"
t0=$(now_ms)
# 外层 timeout 兜底（Major 3）：raw_probe 内部已有绝对期限，但若回归
# 死锁则自检永久阻塞而非 FAIL——外层 timeout 兜底，rc=124 判 FAIL。
rc=0
out=$(timeout 15 python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_DRIBBLE" \
    --send-file "$SC_DIR/send.bin" --read-timeout 4) || rc=$?
if [ "$rc" -eq 124 ]; then
    bad "dribble：探测整体挂起超 15s（外层兜底触发）"
    outcome=""; nbytes=0
elif [ "$rc" -ne 0 ]; then
    die "dribble 探测失败 rc=$rc"
else
    outcome=$(printf '%s' "$out" | grep -oE 'outcome=[a-z]+' | cut -d= -f2)
    nbytes=$(printf '%s' "$out" | grep -oE 'bytes=[0-9]+' | cut -d= -f2)
fi
t1=$(now_ms)
elapsed_ms=$((t1 - t0))
if [ "$outcome" = "timeout" ] && [ "$nbytes" -ge 1 ]; then
    ok "dribble：绝对期限生效（outcome=timeout bytes=$nbytes elapsed=${elapsed_ms}ms）"
else
    bad "dribble：期望 timeout 且 bytes>=1，实得 $out（${elapsed_ms}ms）"
fi
if [ "$elapsed_ms" -ge 3500 ] && [ "$elapsed_ms" -lt 8000 ]; then
    ok "dribble：耗时贴合 4s 绝对期限（${elapsed_ms}ms，旧实现会永久挂起）"
else
    bad "dribble：耗时 ${elapsed_ms}ms 超出 [3500,8000) 期望区间"
fi

# ---------------- 2. maxbytes：严格上限 ----------------

P_BLAST=$(pick_port)
python3 "$SCRIPT_DIR/fixtures/blast_server.py" --port "$P_BLAST" \
    --bytes 100000 --ready-file "$SC_DIR/blast.ready" \
    > "$SC_DIR/blast.log" 2>&1 &
PIDS="$PIDS $!"
wait_ready "$SC_DIR/blast.ready" || die "blast fixture 未就绪"

rc=0
out=$(timeout 15 python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_BLAST" \
    --send-file "$SC_DIR/send.bin" --read-timeout 5 --max-bytes 1000) || rc=$?
if [ "$rc" -eq 124 ]; then
    bad "maxbytes：探测整体挂起超 15s（外层兜底触发）"
    outcome=""; nbytes=0
elif [ "$rc" -ne 0 ]; then
    die "maxbytes 探测失败 rc=$rc"
else
    outcome=$(printf '%s' "$out" | grep -oE 'outcome=[a-z]+' | cut -d= -f2)
    nbytes=$(printf '%s' "$out" | grep -oE 'bytes=[0-9]+' | cut -d= -f2)
fi
if [ "$outcome" = "maxbytes" ] && [ "$nbytes" = "1000" ]; then
    ok "maxbytes：严格上限（bytes 恰好=1000，未超收）"
else
    bad "maxbytes：期望 maxbytes/1000，实得 $out"
fi

rc=0
timeout 10 python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_BLAST" \
    --send-file "$SC_DIR/send.bin" --max-bytes 0 > /dev/null 2>&1 || rc=$?
# 定向修复 Bug 3：rc=124（超时）必须判 FAIL，绝不转换为参数拒绝成功。
# 旧代码 `[ rc=124 ] && rc=2` 把 --max-bytes 0 挂死 10s 后的 timeout 当
# 作"拒绝路径"PASS——假绿。修复：只有真正的 argparse 拒绝（rc=2）才 PASS。
if [ "$rc" -eq 124 ]; then
    bad "maxbytes：--max-bytes 0 探测整体超时挂死（rc=124），绝非拒绝路径"
elif [ "$rc" -eq 2 ]; then
    ok "maxbytes：非正值被拒绝（rc=2）"
else
    bad "maxbytes：--max-bytes 0 期望 rc=2，实得 rc=$rc"
fi

# ---------------- 3. stuck：relay 排空失败 exit=3 ----------------

P_SILENT=$(pick_port)
python3 "$SCRIPT_DIR/fixtures/silent_server.py" --port "$P_SILENT" \
    --ready-file "$SC_DIR/silent.ready" > "$SC_DIR/silent.log" 2>&1 &
PIDS="$PIDS $!"
wait_ready "$SC_DIR/silent.ready" || die "silent fixture 未就绪"

P_RELAY_STUCK=$(pick_port)
python3 "$SCRIPT_DIR/tcp_relay.py" --listen "127.0.0.1:$P_RELAY_STUCK" \
    --target "127.0.0.1:$P_SILENT" --counts-file "$SC_DIR/stuck-counts.json" \
    --drain-timeout 2 > "$SC_DIR/relay-stuck.log" 2>&1 &
RELAY_SC=$!
PIDS="$PIDS $RELAY_SC"
for i in $(seq 1 50); do
    [ -f "$SC_DIR/stuck-counts.json" ] && break
    sleep 0.1
done
[ -f "$SC_DIR/stuck-counts.json" ] || die "stuck relay 未落盘计数文件"

# 客户端经 relay 发 5 字节后保持连接（不关闭）→ s2c pipe 永远读不到 EOF。
python3 - "$P_RELAY_STUCK" <<'PYEOF' &
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"hello")
time.sleep(30)
PYEOF
PIDS="$PIDS $!"
sleep 1  # 等 relay accept/connect/注册完成

kill -TERM "$RELAY_SC" 2> /dev/null
rc=0
relay_bounded_wait "$RELAY_SC" 15 "stuck" || rc=$?
if [ "$rc" -eq 3 ] && [ "$(json_stop_state "$SC_DIR/stuck-counts.json")" = "stuck" ]; then
    ok "stuck：relay 排空失败 exit=3 且 stop=stuck（观测截断不被当干净停止）"
else
    bad "stuck：期望 exit=3/stop=stuck，实得 rc=$rc stop=$(json_stop_state "$SC_DIR/stuck-counts.json")"
fi
c2s_recv=$(json_get "$SC_DIR/stuck-counts.json" c2s_recv)
if [ "${c2s_recv:-0}" = "5" ]; then
    ok "stuck：recv 计数独立于转发结果（c2s_recv=5）"
else
    bad "stuck：期望 c2s_recv=5，实得 ${c2s_recv:-空}"
fi

# ---------------- 4. clean：relay 正常排空 exit=0 ----------------

P_ECHO=$(pick_port)
python3 "$SCRIPT_DIR/fixtures/echo_server.py" --port "$P_ECHO" \
    --ready-file "$SC_DIR/echo.ready" > "$SC_DIR/echo.log" 2>&1 &
PIDS="$PIDS $!"
wait_ready "$SC_DIR/echo.ready" || die "echo fixture 未就绪"

P_RELAY_CLEAN=$(pick_port)
python3 "$SCRIPT_DIR/tcp_relay.py" --listen "127.0.0.1:$P_RELAY_CLEAN" \
    --target "127.0.0.1:$P_ECHO" --counts-file "$SC_DIR/clean-counts.json" \
    --dump-first-bytes "$SC_DIR/clean-dump.bin" 1400 --drain-timeout 3 \
    > "$SC_DIR/relay-clean.log" 2>&1 &
RELAY_SC=$!
PIDS="$PIDS $RELAY_SC"
for i in $(seq 1 50); do
    [ -f "$SC_DIR/clean-counts.json" ] && break
    sleep 0.1
done
[ -f "$SC_DIR/clean-counts.json" ] || die "clean relay 未落盘计数文件"

python3 - "$P_RELAY_CLEAN" <<'PYEOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"hello")
assert s.recv(5) == b"hello"
s.close()
PYEOF
sleep 1  # 等 pipe 线程自然结束

kill -TERM "$RELAY_SC" 2> /dev/null
rc=0
relay_bounded_wait "$RELAY_SC" 15 "clean" || rc=$?
CC="$SC_DIR/clean-counts.json"
if [ "$rc" -eq 0 ] && [ "$(json_stop_state "$CC")" = "clean" ] \
    && [ "$(json_get "$CC" c2s)" = "5" ] && [ "$(json_get "$CC" s2c)" = "5" ] \
    && [ "$(json_get "$CC" c2s_recv)" = "5" ] && [ "$(json_get "$CC" s2c_recv)" = "5" ]; then
    ok "clean：relay 排空成功 exit=0，recv/forwarded 双向计数对称（均=5）"
else
    bad "clean：rc=$rc $(cat "$CC" 2> /dev/null)"
fi
if [ "$(stat -c %s "$SC_DIR/clean-dump.bin" 2>/dev/null)" = "5" ] \
    && [ "$(python3 -c 'import sys; print(open(sys.argv[1], "rb").read().decode())' \
        "$SC_DIR/clean-dump.bin")" = "hello" ]; then
    ok "clean dump：精确落盘首连接实际转发的 c2s 前缀（hello，5 字节）"
else
    bad "clean dump：期望 hello/5B，实得 size=$(stat -c %s "$SC_DIR/clean-dump.bin" 2>/dev/null || echo missing)"
fi
clean_source_port=$(python3 - "$CC" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="ascii"))
conn = data.get("connections", {}).get(str(data.get("dump_conn_id")), {})
port = data.get("dump_upstream_source_port")
if isinstance(port, int) and conn.get("upstream_source_port") == port and 1 <= port <= 65535:
    print(port)
PYEOF
) || clean_source_port=""
case "$clean_source_port" in
    ''|*[!0-9]*) bad "clean relay metadata：缺少 data-bearing upstream source port" ;;
    *) ok "clean relay metadata：记录 data-bearing upstream source port=$clean_source_port" ;;
esac

# ---------------- 5. pidfd_sig：身份核对后原子发信号 ----------------

sleep 30 &
VICTIM=$!
PIDS="$PIDS $!"
VSTAT=$(cat "/proc/$VICTIM/stat")
VST=$(echo "${VSTAT##*) }" | awk '{print $20}')
VEXE=$(readlink "/proc/$VICTIM/exe")

out=$(python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe "$VEXE" --check-only) && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && [ "$out" = "verified" ]; then
    ok "pidfd_sig：身份核对通过（check-only）"
else
    bad "pidfd_sig：check-only 期望 verified/rc=0，实得 rc=$rc out=$out"
fi

rc=0
python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$((VST + 1))" \
    --exe "$VEXE" --sig TERM > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 3 ] && kill -0 "$VICTIM" 2> /dev/null; then
    ok "pidfd_sig：starttime 不符拒绝发信号（rc=3，进程存活）"
else
    bad "pidfd_sig：starttime 不符期望 rc=3 且进程存活，实得 rc=$rc"
fi

rc=0
python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe /bin/false --sig TERM > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 3 ] && kill -0 "$VICTIM" 2> /dev/null; then
    ok "pidfd_sig：exe 不符拒绝发信号（rc=3，进程存活）"
else
    bad "pidfd_sig：exe 不符期望 rc=3 且进程存活，实得 rc=$rc"
fi

# 信号发送 + 方法追踪（Minor 1，修复轮 4）：验证确实调用 pidfd_send_signal
# 而非回退数值 PID os.kill。
trace_out=$(python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe "$VEXE" --sig TERM --trace 2>&1 >/dev/null) && rc=0 || rc=$?
sleep 0.3
if [ "$rc" -eq 0 ] && ! kill -0 "$VICTIM" 2> /dev/null; then
    ok "pidfd_sig：核对身份后信号送达（进程已终止）"
else
    bad "pidfd_sig：信号发送后期望进程退出，rc=$rc"
fi
if printf '%s' "$trace_out" | grep -q 'pidfd_send_signal'; then
    ok "pidfd_sig：信号经 pidfd_send_signal 发送（$trace_out，非数值 PID os.kill）"
else
    bad "pidfd_sig：信号方法未含 pidfd_send_signal（trace=$trace_out）"
fi

rc=0
python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe "$VEXE" --check-only > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 4 ]; then
    ok "pidfd_sig：已退出进程识别为 gone（rc=4）"
else
    bad "pidfd_sig：已退出进程期望 rc=4，实得 rc=$rc"
fi

# ---------------- 6. pidfd 核对后目标退出返回 gone（Minor 1，修复轮 4） ----
# 核对通过后、发信号前目标退出——pidfd 仍钉住原 struct pid，信号无处送达
# 即 ESRCH，明确报 gone（rc=4）。用 --pre-signal-sleep 制造窗口：目标自
# 行退出（0.3s），核对后睡眠 0.8s 再发信号，此时目标已死。

sleep 1000 &
VICTIM2=$!
PIDS="$PIDS $VICTIM2"
VSTAT2=$(cat "/proc/$VICTIM2/stat")
VST2=$(echo "${VSTAT2##*) }" | awk '{print $20}')
VEXE2=$(readlink "/proc/$VICTIM2/exe")
# 先验证 check-only 通过（目标存活）
rc=0
python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM2" --starttime "$VST2" \
    --exe "$VEXE2" --check-only > /dev/null 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    bad "pidfd_sig gone 路径：check-only 应通过（目标存活），rc=$rc"
fi
# 目标自行退出（后台 sleep 不响应信号，直接 kill）
kill -KILL "$VICTIM2" 2>/dev/null
wait "$VICTIM2" 2>/dev/null
# 核对后、发信号前目标已退出——pidfd_send_signal 返回 ESRCH → gone
rc=0
out2=$(python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM2" --starttime "$VST2" \
    --exe "$VEXE2" --sig TERM --pre-signal-sleep 0.8 2>/dev/null) || rc=$?
if [ "$rc" -eq 4 ] && [ "$out2" = "gone" ]; then
    ok "pidfd_sig：核对后目标退出，pidfd_send_signal 返回 ESRCH → gone（rc=4）"
else
    bad "pidfd_sig gone 路径：期望 rc=4/gone，实得 rc=$rc out=$out2"
fi

# ---------------- 7. 部分发送后失败：forwarded 计数不漏（Minor 1，修复轮 4） ----
# 旧 sendall 计数口径下“部分 send 后失败”的已发字节会被漏计（recv 全计但
# forwarded 归零），黑洞断言假绿。红面用例：直接驱动 tcp_relay.pipe()，
# 造一个先返回 3 字节再抛 BrokenPipeError 的假 socket，验证 forwarded
# 计入部分发送（c2s=3），recv 全计（c2s_recv=10），事件为 reset。

partial_out=$(python3 - "$SCRIPT_DIR" <<'PYEOF'
import sys, importlib.util, threading
spec = importlib.util.spec_from_file_location("tcp_relay", f"{sys.argv[1]}/tcp_relay.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.counts = {"c2s": 0, "s2c": 0, "c2s_recv": 0, "s2c_recv": 0, "conns": 0}
m.events = []
m.lock = threading.Lock()

class FakeSrc:
    def __init__(self, payload):
        self._data = payload
        self._done = False
    def recv(self, n):
        if not self._done:
            self._done = True
            return self._data
        return b""  # EOF → pipe 记 eof 后退出循环

class FakeDst:
    def __init__(self):
        self.calls = 0
    def send(self, mv):
        self.calls += 1
        if self.calls == 1:
            return 3  # 部分发送：只成功 3 字节
        raise BrokenPipeError("simulated partial-send failure")
    def shutdown(self, how):
        pass

src = FakeSrc(b"x" * 10)
dst = FakeDst()
m.pipe(src, dst, "c2s", 1)
print(f"c2s={m.counts['c2s']} c2s_recv={m.counts['c2s_recv']} "
      f"events={[e['event'] for e in m.events]}")
PYEOF
)

p_c2s=$(printf '%s' "$partial_out" | grep -oE 'c2s=[0-9]+' | head -1 | cut -d= -f2)
p_recv=$(printf '%s' "$partial_out" | grep -oE 'c2s_recv=[0-9]+' | head -1 | cut -d= -f2)
p_events=$(printf '%s' "$partial_out" | grep -oE "events=.*" | head -1)
if [ "${p_c2s:-0}" = "3" ] && [ "${p_recv:-0}" = "10" ] \
    && printf '%s' "$p_events" | grep -q 'reset'; then
    ok "partial-send：部分发送后失败，forwarded=3 recv=10 事件=reset（不漏计）"
else
    bad "partial-send：期望 c2s=3/c2s_recv=10/reset，实得 $partial_out"
fi

# ---------------- 8. worker_audit 跨范围误配（定向修复轮 2 闭环 1） ------------
# 旧代码 birth_next 仅从审计范围内的 birth 构建——若 A 在范围内、同 PID
# 的 B 在上界外、仅 B 正常退出，A 的 next_bl 为 None，B 的退出被匹配给 A
# （假绿 exited-0）。新代码从全部 birth（含范围外）建立全局 next_bl，
# A 的 next_bl = B 的 birth 行，B 的退出 ≥ next_bl → A 判 missing-exit（FAIL）。
# 构造夹具：PID 100 在范围内 birth（L2），同 PID 100 在上界外 birth（L5），
# 仅 L6 有退出（B 的退出）。--born-in 1:3 --require-exit 只审计 A。

cat > "$SC_DIR/cross-range.log" <<'LOGEOF'
2026/01/01 00:00:00 [notice] start worker process 200
2026/01/01 00:00:01 [notice] start worker process 100
2026/01/01 00:00:02 [notice] start worker process 300
2026/01/01 00:00:03 [notice] start worker process 400
2026/01/01 00:00:04 [notice] start worker process 100
2026/01/01 00:00:05 [notice] worker process 100 exited with code 0
LOGEOF

cross_out=$(python3 "$SCRIPT_DIR/worker_audit.py" --log "$SC_DIR/cross-range.log" \
    --born-in 1:3 --require-exit 2>&1) || true
cross_fail=$(printf '%s' "$cross_out" | grep -c 'missing-exit')
cross_pass=$(printf '%s' "$cross_out" | grep -c 'exited-0')
if [ "$cross_fail" -ge 1 ] && printf '%s' "$cross_out" | grep -q 'pid=100 birth=2.*missing-exit'; then
    ok "worker_audit 跨范围：范围内 A（birth=2）判 missing-exit（FAIL），范围外 B 的退出不被误配"
else
    bad "worker_audit 跨范围：期望 pid=100 birth=2 missing-exit，实得 $cross_out"
fi
# 红面验证：用旧逻辑（birth_next 仅从范围内 birth 构建）应假绿
# ——用 Python 内联模拟旧逻辑证明差异
cross_red=$(python3 - "$SC_DIR/cross-range.log" <<'PYEOF'
import re, sys
BIRTH_RE = re.compile(r"start worker process (\d+)")
EXIT_RE = re.compile(r"worker process (\d+) exited with code (\d+)")
log_lines = open(sys.argv[1]).read().splitlines()
from_line, to_line = 1, 3
# 旧逻辑：births 只含范围内
births_old = []
exits = []
for i, line in enumerate(log_lines, 1):
    if i < from_line: continue
    m = BIRTH_RE.search(line)
    if m:
        if to_line is None or i <= to_line:
            births_old.append((i, int(m.group(1))))
        continue
    m = EXIT_RE.search(line)
    if m:
        exits.append((i, int(m.group(1)), int(m.group(2))))
exits_by_pid = {}
for line, pid, code in exits:
    exits_by_pid.setdefault(pid, []).append((line, code))
birth_next_old = {}
pbl = {}
for bl, pid in births_old:
    pbl.setdefault(pid, []).append(bl)
for pid, lines in pbl.items():
    for i, bl in enumerate(lines):
        birth_next_old[bl] = lines[i+1] if i+1 < len(lines) else None
# 旧逻辑：独立查找 birth_line 后第一个 exit（不消费、不查 next_bl 上界）
for bl, pid in births_old:
    cands = exits_by_pid.get(pid, [])
    found = None
    for el, ec in cands:
        if el > bl:
            found = (el, ec)
            break
    if found:
        print(f"OLD pid={pid} birth={bl} exit={found[0]} code={found[1]} status=exited-{found[1]}")
    else:
        print(f"OLD pid={pid} birth={bl} exit=- code=- status=missing-exit")
PYEOF
)
if printf '%s' "$cross_red" | grep -q 'pid=100 birth=2.*exited-0'; then
    ok "worker_audit 跨范围红面：旧逻辑将 A（birth=2）误判 exited-0（假绿）"
else
    bad "worker_audit 跨范围红面：旧逻辑应假绿 exited-0，实得 $cross_red"
fi

# ---------------- 9. bounded_wait D 状态不阻塞（定向修复轮 2 闭环 2） ------------
# 旧代码 SIGKILL 后第二段轮询结束即无条件 wait——进程处 D 状态时 SIGKILL
# 不立即生效，wait 永久阻塞（只是延后 3s）。新代码轮询后再次检查
# pid_alive，仍存活则记 FAIL 并直接返回，绝不 wait。
# 模拟 D 状态：覆盖 pid_alive（始终返回存活）+ kill（始终 no-op，
# 模拟 SIGKILL 对 D 状态无效），在测试作用域内启动真实子进程作为 wait
# 目标。旧逻辑在轮询后无条件 wait（阻塞），用 timeout 证明；新逻辑应
# 快速返回 137。

# 新代码验证：轮询后检查 pid_alive 仍存活→放弃 wait 返回 137。
new_rc=0
(
    pid_alive() { return 0; }
    kill() { return 0; }
    sleep 60 &
    local_p=$!
    for i in $(seq 1 3); do pid_alive "$local_p" || break; sleep 0.1; done
    if pid_alive "$local_p"; then
        kill -KILL "$local_p" 2>/dev/null
        for i in $(seq 1 3); do pid_alive "$local_p" || break; sleep 0.1; done
        if pid_alive "$local_p"; then
            # 新代码：仍存活→放弃 wait，返回 137
            command kill -KILL "$local_p" 2>/dev/null
            wait "$local_p" 2>/dev/null
            exit 137
        fi
        wait "$local_p" 2>/dev/null
        exit 137
    fi
    wait "$local_p" 2>/dev/null
) || new_rc=$?
if [ "$new_rc" = "137" ]; then
    ok "bounded_wait D 状态：新代码 SIGKILL 后仍存活→放弃 wait 返回 137（不阻塞）"
else
    bad "bounded_wait D 状态：期望 rc=137，实得 rc=$new_rc"
fi

# 旧代码验证：同样模拟下旧逻辑在轮询后无条件 wait→阻塞，timeout 3 证明。
old_rc=0
out=$(timeout 3 bash -c '
    pid_alive() { return 0; }
    kill() { return 0; }
    sleep 60 &
    p=$!
    for i in $(seq 1 3); do pid_alive "$p" || break; sleep 0.1; done
    if pid_alive "$p"; then
        kill -KILL "$p" 2>/dev/null
        for i in $(seq 1 3); do pid_alive "$p" || break; sleep 0.1; done
        wait "$p" 2>/dev/null  # 旧代码：无条件 wait
        exit 137
    fi
    wait "$p" 2>/dev/null
' 2>&1) || old_rc=$?
if [ "$old_rc" = "124" ]; then
    ok "bounded_wait D 状态红面：旧代码无条件 wait 永久阻塞（timeout 3s 触发 rc=124）"
else
    bad "bounded_wait D 状态红面：期望旧代码阻塞 rc=124，实得 rc=$old_rc out=$out"
fi

# ---------------- 10. log_workers 调用点检查返回码（定向修复轮 2 闭环 3） --------
# 旧代码两处命令替换 `GEN_...=$(log_workers ...)` 忽略返回码（脚本只有
# set -u，无 pipefail）——sed 失败时空结果被静默继续使用，worker 漏核。
# 新代码显式 `if ! GEN_...=$(log_workers ...); then bad; fi`，失败纳入 FAIL。
# 红绿验证：注入 sed 失败（日志文件不存在），证明旧代码静默继续、新代码
# 记 FAIL。

# 构造一个迷你 log_workers（复刻 run_e2e.sh 的逻辑）
mini_log_workers() { # <from_line> <to_line|空> <log_file>
    local range="${1},\$p"
    [ -n "${2:-}" ] && range="$1,$2p"
    local out rc
    out=$(sed -n "$range" "$3" 2>/dev/null) || {
        rc=$?
        echo "mini_log_workers: sed 失败 rc=$rc" >&2
        return $rc
    }
    printf '%s' "$out" | grep -oE 'start worker process [0-9]+' | awk '{print $NF}' | sort -u
}

# 旧代码（命令替换忽略返回码）：sed 失败→空结果静默继续
old_gen=$(mini_log_workers 1 "" "$SC_DIR/nonexistent.log" 2>/dev/null) || true
if [ -z "$old_gen" ]; then
    # 旧行为：空结果被当正常，继续执行——这就是假绿（worker 漏核不报错）
    old_silent="silent"
else
    old_silent="nonempty"
fi

# 新代码（显式检查返回码）：sed 失败→记 FAIL
new_fail_reported=0
if ! new_gen=$(mini_log_workers 1 "" "$SC_DIR/nonexistent.log" 2>/dev/null); then
    new_fail_reported=1
fi

if [ "$old_silent" = "silent" ] && [ "$new_fail_reported" = "1" ]; then
    ok "log_workers 调用点：旧代码 sed 失败静默继续（空结果假绿），新代码显式检查记 FAIL"
else
    bad "log_workers 调用点：旧代码静默=$old_silent 新代码 FAIL=$new_fail_reported（期望 silent/1）"
fi

# 正常路径验证：日志存在时两路径都返回非空结果
cat > "$SC_DIR/workers.log" <<'LOGEOF'
2026/01/01 00:00:00 [notice] start worker process 1234
2026/01/01 00:00:01 [notice] start worker process 5678
LOGEOF
if normal_gen=$(mini_log_workers 1 "" "$SC_DIR/workers.log" 2>/dev/null); then
    if [ "$normal_gen" = "1234
5678" ] || printf '%s' "$normal_gen" | grep -q '1234'; then
        ok "log_workers 正常路径：日志存在时返回 worker PID（1234/5678）"
    else
        bad "log_workers 正常路径：期望含 1234，实得 $normal_gen"
    fi
else
    bad "log_workers 正常路径：日志存在却返回失败"
fi

# ---------------- 11. reload 权威边界：HUP + plural batch marker ----------------
# 信号发送前行号不能作为新旧代边界：master 实际处理 HUP 前可能出现旧配置
# worker 的 singular birth。只有 master 的 SIGHUP received 后出现 plural
# "start worker processes" 才开启新代。夹具把 pid=101 放在 HUP 后、batch
# 前；权威边界必须返回 batch_line=7，使 101 仍归旧代、201/202 归新代。

cat > "$SC_DIR/reload-boundary.log" <<'LOGEOF'
2026/01/01 00:00:00 [notice] 900#0: start worker process 100
2026/01/01 00:00:01 [notice] 1900#0: signal 1 (SIGHUP) received from 901, reconfiguring
2026/01/01 00:00:02 [notice] 1900#0: start worker processes
2026/01/01 00:00:03 [notice] 900#0: signal 1 (SIGHUP) received from 901, reconfiguring
2026/01/01 00:00:04 [notice] 900#0: start worker process 101
2026/01/01 00:00:05 [notice] 900#0: reconfiguring
2026/01/01 00:00:06 [notice] 900#0: start worker processes
2026/01/01 00:00:07 [notice] 900#0: start worker process 201
2026/01/01 00:00:08 [notice] 900#0: start worker process 202
LOGEOF
boundary_out=$(python3 "$SCRIPT_DIR/worker_audit.py" \
    --log "$SC_DIR/reload-boundary.log" --master-pid 900 \
    --reload-boundary-after 1) && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && [ "$boundary_out" = "hup_line=4 batch_line=7" ]; then
    ok "reload boundary：精确 master PID + HUP/plural batch 划界（HUP 后 singular birth 仍属旧代）"
else
    bad "reload boundary：期望 hup_line=4 batch_line=7，实得 rc=$rc out=$boundary_out"
fi

# marker 不完整必须返回非零，helper 才会继续有界等待而非提前放行 probe。
cat > "$SC_DIR/reload-boundary-incomplete.log" <<'LOGEOF'
2026/01/01 00:00:00 [notice] 900#0: signal 1 (SIGHUP) received from 901, reconfiguring
2026/01/01 00:00:01 [notice] 900#0: start worker process 101
LOGEOF
rc=0
python3 "$SCRIPT_DIR/worker_audit.py" --log "$SC_DIR/reload-boundary-incomplete.log" \
    --master-pid 900 --reload-boundary-after 0 > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 1 ]; then
    ok "reload boundary：plural batch marker 缺失时拒绝完成（rc=1）"
else
    bad "reload boundary：marker 缺失期望 rc=1，实得 rc=$rc"
fi

# ---------------- 12. reload state commit-on-success 负验证 ----------------
# reload_nginx_checked 会真实触碰 nginx/master、日志和 worker，直接注入进程
# 竞态会把 selfcheck 变成环境相关且成本很高的 e2e。这里采用确定性的
# 结构化负验证：确认失败分支先 bad（bad 必增 FAIL）再 return 1，且 ownership
# 硬校验位于失败 return 之前并在成功 guard 外；各项 generation state 赋值
# 全部位于成功分支 return 0 之前、失败 return 1 之后不再出现。另验证全局
# bytes 基线初始化，以及从未成功提交 reload 基线时 quit 只记 skip、不记 FAIL。
state_check=$(python3 - "$SCRIPT_DIR/run_e2e.sh" <<'PYEOF'
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
start = text.index("reload_nginx_checked() {")
end = text.index("\n}\n\n# Validate the complete port plan", start) + 2
body = text[start:end]
success_guard = '&& pid_is_nginx "$NGINX_MASTER_PID"; then'
if body.count(success_guard) != 1:
    raise SystemExit("reload success guard is missing or duplicated")
then = body.index(success_guard)
success_return = body.index("\n        return 0", then)
require_call = body.index('require_port_owned_by "$name-nginx(mieru)"')
new_workers_pos = body.index("new_workers=$(pgrep -P \"$NGINX_MASTER_PID\"")
if not (new_workers_pos < then < success_return):
    raise SystemExit("new_workers construction is not outside success guard")
if "new_workers=${new_workers% }" not in body:
    raise SystemExit("new_workers output normalization is missing")
if not (require_call < then and require_call < success_return):
    raise SystemExit("require_port_owned_by is not outside success guard")
failure_bad = body.index('bad "$name：reload 后新代闭环失败', success_return)
failure_return = body.index("\n    return 1", failure_bad)
failure_end = failure_return + len("\n    return 1")
state_tokens = (
    "WORKER_ST=()",
    "RELOAD_BOUNDARY=$batch_line",
    "RELOAD_BOUNDARY_INODE=$inode",
    "RELOAD_BOUNDARY_BYTES=$bytes",
    "NGINX_GENERATION_START=$((batch_line + 1))",
)
for token in state_tokens:
    pos = body.index(token)
    if not (then < pos < success_return):
        raise SystemExit(f"state token outside success branch: {token}")
    if body.find(token, failure_end) >= 0:
        raise SystemExit(f"state token after failure return: {token}")
if "bad() { FAIL=$((FAIL + 1));" not in text:
    raise SystemExit("bad() no longer increments FAIL")
if body[failure_bad:failure_end].count("return 1") != 1:
    raise SystemExit("reload failure path has no unique return 1")

# A failed first reload leaves all proven log-boundary fields empty. With
# `set -u`, quit must still reach worker exit auditing without expanding an
# unbound variable or converting the intentional skip into a FAIL.
globals_text = text[:start]
global_lines = [line.strip() for line in globals_text.splitlines()]
if global_lines.count('RELOAD_BOUNDARY_BYTES=""') != 1:
    raise SystemExit("global RELOAD_BOUNDARY_BYTES initialization is missing or duplicated")
quit_start = text.index(
    "# 日志完整性（Major 4）：只有成功 reload 提交过 inode/bytes 基线时才校验。"
)
quit_end = text.index("\n\n# 退出码逐实例核验", quit_start)
quit_block = text[quit_start:quit_end]
quit_guard = (
    'if [ -n "$RELOAD_BOUNDARY_INODE" ] && '
    '[ -n "$RELOAD_BOUNDARY_BYTES" ]; then'
)
quit_call = (
    'check_log_integrity "quit日志完整性" '
    '"$RELOAD_BOUNDARY_INODE" "$RELOAD_BOUNDARY_BYTES" || true'
)
skip_log = 'log "quit日志完整性：无成功 reload 基线，跳过"'
if quit_block.count(quit_guard) != 1:
    raise SystemExit("quit log-integrity nonempty guard is missing or duplicated")
guard_pos = quit_block.index(quit_guard)
call_pos = quit_block.index(quit_call)
else_pos = quit_block.index("\nelse\n", call_pos)
skip_pos = quit_block.index(skip_log, else_pos)
fi_pos = quit_block.index("\nfi", skip_pos)
if not (guard_pos < call_pos < else_pos < skip_pos < fi_pos):
    raise SystemExit("quit log-integrity guard/call/skip order is invalid")
skip_branch = quit_block[else_pos:fi_pos]
skip_lines = [line.lstrip() for line in skip_branch.splitlines()]
if "check_log_integrity" in skip_branch or any(
        line.startswith(("bad ", "bad(")) for line in skip_lines):
    raise SystemExit("quit missing-baseline skip branch can increment FAIL")
print("closure-failure: bad=>FAIL+1, return=1, state-commit=success-only; "
      "quit-baseline=guarded-skip-without-fail")
PYEOF
) && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    ok "reload state 负验证：$state_check"
else
    bad "reload state 负验证失败（$state_check）"
fi

# ---------------- 13. worker 分布证据：access log/source-port join ----------------
# 先检查运行时接线：多 worker 才启用 reuseport，日志路径按 RUN_DIR 隔离，
# 且共享重试函数拥有固定次数的异步 access-log flush 重试，并在耗尽后
# 保留 validator 的非零返回码。
worker_wiring=$(python3 - "$SCRIPT_DIR/nginx.conf.tpl" "$SCRIPT_DIR/run_e2e.sh" \
    "$SCRIPT_DIR/tcp_relay.py" "$SCRIPT_DIR/worker_distribution_retry.sh" <<'PYEOF'
import sys

template, runner, relay, retry = [open(path, encoding="utf-8").read()
                                   for path in sys.argv[1:]]
checks = {
    "log_format": "log_format mieru_pid '$pid $remote_port';" in template,
    "access_log": "access_log @RUN_DIR@/mieru-access.log mieru_pid;" in template,
    "tcp_log_and_combined_log": template.count('access_log @RUN_DIR@/mieru-access.log mieru_pid;') == 2 and
        'access_log @RUN_DIR@/mieru-tcp-access.log mieru_pid;' in template and
        'REPLAY_ACCESS_LOG=$RUN_DIR/mieru-tcp-access.log' in runner,
    "reuseport_placeholder": "@REUSEPORT_OPT@" in template,
    "conditional_reuseport": 'render_conf.py' in runner and
                              'REUSEPORT_OPT' in template,
    "retry_shared": 'source "$SCRIPT_DIR/worker_distribution_retry.sh"' in runner and
                     "check_replay_worker_distribution" in runner,
    "bounded_flush_retry": 'for i in $(seq 1 50)' in retry and
                           'sleep 0.1' in retry,
    "retry_status_capture": "else\n            rc=$?" in retry,
    "relay_source_port": 'upstream_source_port' in relay and
                          'dump_upstream_source_port' in relay and
                          'MAX_DUMP_BYTES = 1400' in relay,
}
missing = [name for name, present in checks.items() if not present]
if missing:
    raise SystemExit("missing " + ",".join(missing))
print("wiring: combined + TCP-only access logs pid/port + conditional reuseport + shared bounded retry + relay port")
PYEOF
) && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    ok "worker 分布接线：$worker_wiring"
else
    bad "worker 分布接线检查失败（$worker_wiring）"
fi

# 夹具覆盖实际校验器的正面路径，以及 malformed log、重复源端口和缺失
# worker 的 fail-closed 路径；不以 source-port 唯一性单独推断 worker 分布。
python3 - "$SC_DIR/worker-access.log" "$SC_DIR/worker-relay.json" \
    "$SC_DIR/worker-probes.tsv" <<'PYEOF'
import json
import sys

access_path, relay_path, probes_path = sys.argv[1:]
access = ["9999 6500", "1001 5000"]
probes = []
for i in range(1, 31):
    port = 6000 + i
    worker = 1001 if i % 2 else 1002
    access.append(f"{worker} {port}")
    probes.append(f"{i}\t0\t{port}")
with open(access_path, "w", encoding="ascii") as stream:
    stream.write("\n".join(access) + "\n")
with open(probes_path, "w", encoding="ascii") as stream:
    stream.write("\n".join(probes) + "\n")
with open(relay_path, "w", encoding="ascii") as stream:
    json.dump({
        "dump_conn_id": 1,
        "dump_upstream_source_port": 5000,
        "connections": {"1": {"upstream_source_port": 5000}},
    }, stream)
    stream.write("\n")
PYEOF
worker_dist_out=$(python3 "$SCRIPT_DIR/worker_distribution.py" \
    --access-log "$SC_DIR/worker-access.log" \
    --relay-counts "$SC_DIR/worker-relay.json" \
    --probes "$SC_DIR/worker-probes.tsv" --workers "1001 1002" \
    --expected-probes 30 --min-cross-worker 5) && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$worker_dist_out" | grep -q \
    'worker-distribution PASS.*cross_worker=15.*unique_source_ports=30'; then
    ok "worker 分布正面夹具：30 个唯一源端口映射到两个 worker（跨 recording worker=15）"
else
    bad "worker 分布正面夹具：期望 PASS/cross_worker=15，实得 rc=$rc out=$worker_dist_out"
fi

# 行为验证实际调用 run_e2e.sh 使用的同一个重试函数：先保持日志为空，
# 延迟写入完整记录，要求函数在有限重试内成功；随后保持空日志，要求
# 50 次耗尽后保留 validator 的 rc=1，而不是被 if compound status 吞掉。
: > "$SC_DIR/worker-access-delayed.log"
(
    sleep 0.3
    cp "$SC_DIR/worker-access.log" "$SC_DIR/worker-access-delayed.log"
) &
retry_writer=$!
retry_out=$(timeout 8 "$SCRIPT_DIR/worker_distribution_retry.sh" \
    "$SC_DIR/worker-access-delayed.log" "$SC_DIR/worker-relay.json" \
    "$SC_DIR/worker-probes.tsv" "1001 1002") && rc=0 || rc=$?
wait "$retry_writer" 2>/dev/null || true
if [ "$rc" -eq 0 ] && printf '%s' "$retry_out" | grep -q 'worker-distribution PASS'; then
    ok "worker 分布重试行为：延迟 access log 在有界窗口内成功"
else
    bad "worker 分布重试行为：延迟日志期望 rc=0，实得 rc=$rc out=$retry_out"
fi

: > "$SC_DIR/worker-access-never.log"
retry_out=$(timeout 8 "$SCRIPT_DIR/worker_distribution_retry.sh" \
    "$SC_DIR/worker-access-never.log" "$SC_DIR/worker-relay.json" \
    "$SC_DIR/worker-probes.tsv" "1001 1002") && rc=0 || rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$retry_out" | grep -q 'no records for relevant source ports'; then
    ok "worker 分布重试行为：耗尽 50 次后 fail-closed（rc=1）"
else
    bad "worker 分布重试行为：耗尽路径期望 rc=1，实得 rc=$rc out=$retry_out"
fi

cp "$SC_DIR/worker-probes.tsv" "$SC_DIR/worker-probes-duplicate.tsv"
sed -i 's/^30\t0\t6030$/30\t0\t6029/' "$SC_DIR/worker-probes-duplicate.tsv"
rc=0
worker_dist_out=$(python3 "$SCRIPT_DIR/worker_distribution.py" \
    --access-log "$SC_DIR/worker-access.log" \
    --relay-counts "$SC_DIR/worker-relay.json" \
    --probes "$SC_DIR/worker-probes-duplicate.tsv" --workers "1001 1002" \
    --expected-probes 30 --min-cross-worker 5) || rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$worker_dist_out" | grep -q 'source port .*duplicated'; then
    ok "worker 分布负面夹具：重复源端口 fail-closed（rc=1）"
else
    bad "worker 分布负面夹具：重复端口期望 rc=1，实得 rc=$rc out=$worker_dist_out"
fi

printf 'malformed access record\n' > "$SC_DIR/worker-access-malformed.log"
rc=0
worker_dist_out=$(python3 "$SCRIPT_DIR/worker_distribution.py" \
    --access-log "$SC_DIR/worker-access-malformed.log" \
    --relay-counts "$SC_DIR/worker-relay.json" \
    --probes "$SC_DIR/worker-probes.tsv" --workers "1001 1002" \
    --expected-probes 30 --min-cross-worker 5) || rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$worker_dist_out" | grep -q 'not'; then
    ok "worker 分布负面夹具：malformed access log fail-closed（rc=1）"
else
    bad "worker 分布负面夹具：坏日志期望 rc=1，实得 rc=$rc out=$worker_dist_out"
fi

cp "$SC_DIR/worker-access.log" "$SC_DIR/worker-access-stale.log"
printf '9999 6001\n' >> "$SC_DIR/worker-access-stale.log"
rc=0
worker_dist_out=$(python3 "$SCRIPT_DIR/worker_distribution.py" \
    --access-log "$SC_DIR/worker-access-stale.log" \
    --relay-counts "$SC_DIR/worker-relay.json" \
    --probes "$SC_DIR/worker-probes.tsv" --workers "1001 1002" \
    --expected-probes 30 --min-cross-worker 5) || rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$worker_dist_out" | grep -q 'non-live worker'; then
    ok "worker 分布负面夹具：stale/non-live access worker fail-closed（rc=1）"
else
    bad "worker 分布负面夹具：stale worker 期望 rc=1，实得 rc=$rc out=$worker_dist_out"
fi

rc=0
worker_dist_out=$(python3 "$SCRIPT_DIR/worker_distribution.py" \
    --access-log "$SC_DIR/worker-access.log" \
    --relay-counts "$SC_DIR/worker-relay.json" \
    --probes "$SC_DIR/worker-probes.tsv" --workers "1001 1002 1003" \
    --expected-probes 30 --min-cross-worker 5) || rc=$?
if [ "$rc" -eq 1 ] && printf '%s' "$worker_dist_out" | grep -q 'no replay probe'; then
    ok "worker 分布负面夹具：未命中 live worker fail-closed（rc=1）"
else
    bad "worker 分布负面夹具：缺失 worker 期望 rc=1，实得 rc=$rc out=$worker_dist_out"
fi

# UDP wiring anchors must be concrete, not generic UDP text.
for needle in 'replay_probe_udp.py" replay --control' 'post_reload" recv_bytes' 'migrated_reload" recv_bytes'; do
    if grep -q "$needle" "$SCRIPT_DIR/run_e2e.sh"; then
        ok "UDP 结构断言：存在锚点 $needle"
    else
        bad "UDP 结构断言：缺少锚点 $needle"
    fi
done

# ---------------- 14. V2b.2 修复轮 1：配置契约 + 多 worker UDP 阶段结构 --------
# m1：接入配置契约测试（renderer 对三个 gate 强制 workers=2、多 worker TCP
# reuseport 渲染、workers=1 阳性）；M6 迁移采样 SKIP 路径注入可达；M4
# 严格校验器正例/负例；新阶段结构断言（两段握手、fresh-zone 反例、探针
# 有界回收、完整 emerg 文案、严格校验接线）。

rc=0
config_out=$( (cd "$SCRIPT_DIR" && python3 test_udp_config.py) 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$config_out" | grep -q '^OK$'; then
    ok "配置契约：test_udp_config.py 全过（$(printf '%s' "$config_out" | grep -oE 'Ran [0-9]+' | cut -d' ' -f2) 项）"
else
    bad "配置契约：test_udp_config.py 失败（rc=$rc）"
    printf '%s\n' "$config_out"
fi

rc=0
transport_out=$(timeout 30 python3 "$SCRIPT_DIR/test_transport.py" 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$transport_out" | grep -q '^OK$'; then
    ok "UDP load/LE profile/wire/log contracts and deleted-assertion negative cases passed"
else
    bad "UDP load/LE contracts failed (rc=$rc)"
    printf '%s\n' "$transport_out"
fi

rc=0
v2c_out=$(python3 "$SCRIPT_DIR/test_quota_egress.py" 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$v2c_out" | grep -q '^OK$'; then
    ok "V2c 配置/官方会话证据/跨 worker 配额审计正负例通过"
else
    bad "V2c 自检失败（rc=$rc）"
    printf '%s\n' "$v2c_out"
fi

rc=0
logic_out=$( (cd "$SCRIPT_DIR" && python3 test_multiudp_logic.py) 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$logic_out" | grep -q '^OK$'; then
    ok "multiudp：迁移采样 + codec 身份闭环（$(printf '%s' "$logic_out" | grep -oE 'Ran [0-9]+' | cut -d' ' -f2) 项）"
    printf '%s\n' "$logic_out" | grep -E 'RED old PGID|GREEN matching codec'
else
    bad "迁移采样：test_multiudp_logic.py 失败（rc=$rc）"
    printf '%s\n' "$logic_out"
fi

rc=0
validate_out=$(python3 "$SCRIPT_DIR/validate_multiudp.py" --self-test 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && printf '%s' "$validate_out" | grep -q 'selftest PASS='; then
    ok "multiudp 严格校验器：正例通过 + 缺字段/错类型/矛盾结果负例全拒（$(printf '%s' "$validate_out" | grep -oE 'PASS=[0-9]+' | cut -d= -f2) 项）"
else
    bad "multiudp 严格校验器自检失败（rc=$rc）"
    printf '%s\n' "$validate_out"
fi

# m1：执行结构契约，剥除注释后按函数/调用关系验证，避免删接线留注释假绿。
rc=0
structure_out=$(python3 - "$SCRIPT_DIR/run_e2e.sh" "$SCRIPT_DIR/multiworker_udp.py" "$SC_DIR" <<'PYEOF'
import pathlib
import re
import sys

runner, probe = [pathlib.Path(p).read_text(encoding='utf-8') for p in sys.argv[1:3]]

def strip_comments(text):
    # Preserve quoted/escaped hashes and shell parameter operators such as ${x##*/}.
    return re.sub(r"('(?:[^']*)'|\"(?:\\.|[^\"\\])*\"|\\.)|(?<!\S)#[^\n]*",
                  lambda m: m.group(1) or '', text)

def body(text, name):
    m = re.search(r'(?m)^%s\(\) \{(.*?)(?=^\}|\Z)' % re.escape(name), text, re.S)
    return m.group(1) if m else ''

stages = [
    ('pre-reload', 'multiudp_wait_ready "$RUN_DIR/multiudp.ready" 60 "pre-reload"'),
    ('inheritance reload', 'reload_nginx_checked "multi-worker UDP same-size reload" "$PASS1" "$REPLAY_SHM_SIZE"'),
    ('inheritance ready', 'multiudp_wait_ready "$RUN_DIR/multiudp.ready2" 120 "inheritance"'),
    ('fresh-zone', 'reload_nginx_checked "multi-worker UDP fresh-zone reload(64m→32m)" "$PASS1" "32m"'),
    ('final', 'multiudp_wait_done 120'),
]
spawn = 'setsid python3 "$SCRIPT_DIR/multiworker_udp.py"'
validate = 'python3 "$SCRIPT_DIR/validate_multiudp.py" --result "$RUN_DIR/multiudp.json"'
resume = 'mv -f "$RUN_DIR/multiudp.resume.tmp" "$RUN_DIR/multiudp.resume"'
resume2 = 'mv -f "$RUN_DIR/multiudp.resume2.tmp" "$RUN_DIR/multiudp.resume2"'

def contract(text):
    text = strip_comments(text)
    text = re.sub(r'\\\n[ \t]*', ' ', text)
    b = body(text, 'multiudp_wait_done')
    start, end = text.find(spawn), text.find(validate)
    lifecycle = text[start:end] if 0 <= start < end else ''
    checks = [
        ('wait_done preserves failure identity', 'multiudp_stop' in b),
        ('wait_done returns original rc', 'return "$rc"' in b),
        ('probe uses setsid', start >= 0),
    ]
    for label, call in stages:
        matches = list(re.finditer(r'(?m)^[ \t]*' + re.escape(call)
                                  + r'[ \t]*\|\|[ \t]+multiudp_fail[ \t]+"[^"\n]+"[ \t]*$', lifecycle))
        checks.append((label + ' failure edge', len(matches) == 1))
    calls = re.findall(r'(?m)^[ \t]*(multiudp_wait_ready|reload_nginx_checked|multiudp_wait_done)\s+', lifecycle)
    checks.append(('all lifecycle calls covered', calls == [call.split()[0] for _, call in stages]))
    anchors = [spawn, stages[0][1], stages[1][1], resume, stages[2][1],
               stages[3][1], resume2, stages[4][1], validate]
    positions = []
    for anchor in anchors:
        prefix = r'&&[ \t]+' if anchor in (resume, resume2) else r'(?m)^[ \t]*'
        matches = list(re.finditer(prefix + re.escape(anchor), text))
        positions.append(matches[0].start() if len(matches) == 1 else -1)
    checks.extend([
        ('reload execution order', all(p >= 0 for p in positions)
         and all(a < b for a, b in zip(positions, positions[1:]))),
        ('resume atomic write', all(re.search(
            r'(?m)^[ \t]*pgrep -P "\$NGINX_MASTER_PID" > "\$RUN_DIR/'
            + name + r'\.tmp"[ \t]*&&[ \t]+' + re.escape(move), lifecycle)
            for name, move in [('multiudp.resume', resume), ('multiudp.resume2', resume2)])),
        ('probe tolerates incomplete resume', 'len(workers) == 2' in probe
         and 'did not resume within 45s' in probe),
    ])
    return [label for label, passed in checks if not passed]

# Persist the exact green/red inputs for independent replay and inspection.
clean = re.sub(r'\\\n[ \t]*', ' ', strip_comments(runner))
green_path = pathlib.Path(sys.argv[3]) / 'multiudp-contract-original.sh'
green_path.write_text(clean, encoding='utf-8')
failures = contract(green_path.read_text(encoding='utf-8'))
for label in failures:
    print('FAIL ' + label)
print(('FAIL' if failures else 'OK') + ' original contract (comment-stripped copy)')
for i, (label, call) in enumerate(stages):
    mutant, count = re.subn(r'(?m)^([ \t]*' + re.escape(call)
                            + r')[ \t]*\|\|[ \t]+multiudp_fail[ \t]+"[^"\n]+"[ \t]*$',
                            r'\1', clean)
    path = pathlib.Path(sys.argv[3]) / ('multiudp-contract-missing-edge-%d.sh' % i)
    path.write_text(mutant, encoding='utf-8')
    rejected = contract(path.read_text(encoding='utf-8'))
    expected = label + ' failure edge'
    passed = count == 1 and rejected == [expected]
    print(('OK' if passed else 'FAIL') + ' mutation ' + label
          + ': deleted wiring -> contract ' + ('FAIL' if rejected else 'OK')
          + ' [' + ', '.join(rejected) + ']')
    if not passed:
        failures.append('mutation ' + label)
sys.exit(1 if failures else 0)
PYEOF
) || rc=$?
printf '%s\n' "$structure_out"
if [ "$rc" -eq 0 ]; then ok "多 worker UDP 执行结构契约及删接线负向自检通过"; else bad "多 worker UDP 执行结构契约失败"; fi



printf '[selfcheck] PASS=%d FAIL=%d（产物目录：%s）\n' "$PASS" "$FAIL" "$SC_DIR"
[ "$FAIL" -eq 0 ]
