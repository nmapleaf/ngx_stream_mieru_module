#!/usr/bin/env bash
# 自检（修复轮 3，Minor 2）：tcp_relay.py / raw_probe.py / pidfd_sig.py
# 加固机制的最小可复现夹具与执行命令入库。
#
# 覆盖：
#   1. dribble   —— 每 1.5s 发 1 字节的服务端无法吊死 raw_probe 的绝对
#                  读期限（outcome=timeout，耗时 ≈ 期限）。
#   2. maxbytes  —— --max-bytes 为严格上限（bytes 恰好等于上限），
#                  非正值被拒绝（rc=2）。
#   3. stuck     —— 对端永不响应/关闭时 relay 排空失败，exit=3 且落盘
#                  "stop":"stuck"（观测截断不得被当干净停止）。
#   4. clean     —— 正常 echo 对端下 relay 排空成功，exit=0、
#                  "stop":"clean"，recv/forwarded 双向计数对称。
#   5. pidfd_sig —— 身份核对（starttime+exe）通过/复用拒绝/信号发送/
#                  已退出识别。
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

cleanup() {
    local p
    for p in $PIDS; do
        kill "$p" 2> /dev/null
    done
    for p in $PIDS; do
        wait "$p" 2> /dev/null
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
out=$(python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_DRIBBLE" \
    --send-file "$SC_DIR/send.bin" --read-timeout 4) || die "dribble 探测失败 rc=$?"
t1=$(now_ms)
elapsed_ms=$((t1 - t0))
outcome=$(printf '%s' "$out" | grep -oE 'outcome=[a-z]+' | cut -d= -f2)
nbytes=$(printf '%s' "$out" | grep -oE 'bytes=[0-9]+' | cut -d= -f2)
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

out=$(python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_BLAST" \
    --send-file "$SC_DIR/send.bin" --read-timeout 5 --max-bytes 1000) || die "maxbytes 探测失败 rc=$?"
outcome=$(printf '%s' "$out" | grep -oE 'outcome=[a-z]+' | cut -d= -f2)
nbytes=$(printf '%s' "$out" | grep -oE 'bytes=[0-9]+' | cut -d= -f2)
if [ "$outcome" = "maxbytes" ] && [ "$nbytes" = "1000" ]; then
    ok "maxbytes：严格上限（bytes 恰好=1000，未超收）"
else
    bad "maxbytes：期望 maxbytes/1000，实得 $out"
fi

rc=0
python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 --port "$P_BLAST" \
    --send-file "$SC_DIR/send.bin" --max-bytes 0 > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 2 ]; then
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
wait "$RELAY_SC" 2> /dev/null || rc=$?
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
    --drain-timeout 3 > "$SC_DIR/relay-clean.log" 2>&1 &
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
wait "$RELAY_SC" 2> /dev/null || rc=$?
CC="$SC_DIR/clean-counts.json"
if [ "$rc" -eq 0 ] && [ "$(json_stop_state "$CC")" = "clean" ] \
    && [ "$(json_get "$CC" c2s)" = "5" ] && [ "$(json_get "$CC" s2c)" = "5" ] \
    && [ "$(json_get "$CC" c2s_recv)" = "5" ] && [ "$(json_get "$CC" s2c_recv)" = "5" ]; then
    ok "clean：relay 排空成功 exit=0，recv/forwarded 双向计数对称（均=5）"
else
    bad "clean：rc=$rc $(cat "$CC" 2> /dev/null)"
fi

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

python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe "$VEXE" --sig TERM > /dev/null 2>&1 && rc=0 || rc=$?
sleep 0.3
if [ "$rc" -eq 0 ] && ! kill -0 "$VICTIM" 2> /dev/null; then
    ok "pidfd_sig：核对身份后信号送达（进程已终止）"
else
    bad "pidfd_sig：信号发送后期望进程退出，rc=$rc"
fi

rc=0
python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$VICTIM" --starttime "$VST" \
    --exe "$VEXE" --check-only > /dev/null 2>&1 || rc=$?
if [ "$rc" -eq 4 ]; then
    ok "pidfd_sig：已退出进程识别为 gone（rc=4）"
else
    bad "pidfd_sig：已退出进程期望 rc=4，实得 rc=$rc"
fi

# ---------------- 汇总 ----------------

printf '[selfcheck] PASS=%d FAIL=%d（产物目录：%s）\n' "$PASS" "$FAIL" "$SC_DIR"
[ "$FAIL" -eq 0 ]
