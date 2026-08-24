#!/usr/bin/env bash
# 端到端互操作测试（任务 13 验收）：
#   官方 mieru 客户端 → nginx + ngx_stream_mieru_module → 本地 HTTP 目标
#
# 覆盖场景：
#   1. nginx -t 配置校验
#   2. curl --socks5 经代理取回 known.txt，内容逐字节一致
#   3. 大文件（默认 100MB 随机）下载 sha256 一致（分片/流控）
#   4. 50 并发连接全部成功（多会话复用）
#   5. 错误密码客户端 → 黑洞（零字节响应/连接失败），nginx 无 crash
#   6. 畸形数据（nc 发送随机字节）→ 静默断开，零字节响应，无 crash
#   7. nginx -s reload 换密码 → 新密码通、旧密码黑洞（reload 安全）
#   8. nginx -s stop 干净退出；无残留进程/连接；error_log 无异常
#
# 所有运行期产物在 build/e2e/（gitignore）。脚本可重复执行。
#
# 环境变量（均有默认值）：
#   E2E_ROOT     运行目录          (default: <repo>/build/e2e)
#   NGINX_BIN    nginx 二进制      (default: <repo>/build/nginx-install/sbin/nginx)
#   MODULE_SO    模块 .so          (default: <repo>/build/ngx_stream_mieru_module.so，缺失时自动 make module)
#   MIERU_SRC    官方客户端源码树  (default: /tmp/mieru，只读)
#   MIERU_BIN    客户端二进制      (default: $E2E_ROOT/bin/mieru，缺失时自动 go build)
#   PORT_MIERU=18999 PORT_HTTP=18080 PORT_SOCKS5=11080 PORT_RPC=18964
#   BIG_FILE_MB=100  CONCURRENCY=50
#   KEEP_E2E=1   测试结束后不清理（保留进程与日志供排查）

set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

E2E_ROOT=${E2E_ROOT:-$REPO_ROOT/build/e2e}
NGINX_BIN=${NGINX_BIN:-$REPO_ROOT/build/nginx-install/sbin/nginx}
MODULE_SO=${MODULE_SO:-$REPO_ROOT/build/ngx_stream_mieru_module.so}
MIERU_SRC=${MIERU_SRC:-/tmp/mieru}
MIERU_BIN=${MIERU_BIN:-$E2E_ROOT/bin/mieru}
PORT_MIERU=${PORT_MIERU:-18999}
PORT_HTTP=${PORT_HTTP:-18080}
PORT_SOCKS5=${PORT_SOCKS5:-11080}
PORT_RPC=${PORT_RPC:-18964}
BIG_FILE_MB=${BIG_FILE_MB:-100}
CONCURRENCY=${CONCURRENCY:-50}
KEEP_E2E=${KEEP_E2E:-0}

RUN_DIR=$E2E_ROOT/run
LOG_DIR=$E2E_ROOT/logs
MIERU_USER=alice
PASS1=s3cret-1
PASS2=s3cret-2
PASS_WRONG=wrong-pass

PASS=0
FAIL=0
HTTP_PID=""

log() { printf '[e2e %s] %s\n' "$(date +%H:%M:%S)" "$*"; }

ok() { PASS=$((PASS + 1)); log "ok   $1"; }

bad() { FAIL=$((FAIL + 1)); log "FAIL $1"; }

die() { log "FATAL $1"; exit 2; }

# assert_exit <name> <want_nonzero:0|1> <actual_rc>
assert_exit() {
    if [ "$2" -eq 0 ]; then
        if [ "$3" -eq 0 ]; then ok "$1"; else bad "$1 (rc=$3, want success)"; fi
    else
        if [ "$3" -ne 0 ]; then ok "$1"; else bad "$1 (rc=0, want failure)"; fi
    fi
}

port_free() { ! ss -tlnH "sport = :$1" 2>/dev/null | grep -q .; }

wait_listen() { # <port> <timeout_sec>
    local i
    for i in $(seq 1 "$2"); do
        if ! port_free "$1"; then return 0; fi
        sleep 1
    done
    return 1
}

render() { # <template> <out> <password>
    sed -e "s|@MODULE_SO@|$MODULE_SO|g" \
        -e "s|@RUN_DIR@|$RUN_DIR|g" \
        -e "s|@PORT_MIERU@|$PORT_MIERU|g" \
        -e "s|@PORT_HTTP@|$PORT_HTTP|g" \
        -e "s|@PORT_SOCKS5@|$PORT_SOCKS5|g" \
        -e "s|@PORT_RPC@|$PORT_RPC|g" \
        -e "s|@MIERU_USER@|$MIERU_USER|g" \
        -e "s|@MIERU_PASSWORD@|$3|g" \
        "$1" > "$2"
}

client_start() { # <config.json> <log>
    MIERU_CONFIG_JSON_FILE=$1 "$MIERU_BIN" start >> "$2" 2>&1
}

client_stop() { # <config.json> <log>
    [ -f "$1" ] || return 0
    MIERU_CONFIG_JSON_FILE=$1 "$MIERU_BIN" stop >> "$2" 2>&1
}

nginx_ctl() { # <args...>
    "$NGINX_BIN" -p "$RUN_DIR" -c "$RUN_DIR/nginx.conf" "$@"
}

cleanup() {
    [ "$KEEP_E2E" = 1 ] && { log "KEEP_E2E=1：保留进程与 $E2E_ROOT"; return; }
    client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1.log" 2>/dev/null
    client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" 2>/dev/null
    client_stop "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log" 2>/dev/null
    sleep 0.3
    pkill -f "$MIERU_BIN run" 2>/dev/null
    [ -f "$RUN_DIR/nginx.pid" ] && nginx_ctl -s stop >> "$LOG_DIR/nginx-stop.log" 2>&1
    [ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null
    sleep 0.5
    pkill -f "http.server $PORT_HTTP" 2>/dev/null
    return 0
}
trap cleanup EXIT

# ---------------- 准备 ----------------

for cmd in curl python3 sha256sum ss go; do
    command -v "$cmd" > /dev/null || die "缺少命令：$cmd"
done

mkdir -p "$RUN_DIR/www" "$RUN_DIR/logs" "$LOG_DIR" "$(dirname "$MIERU_BIN")"

# 官方客户端（go build 不写入 $MIERU_SRC）。
if [ ! -x "$MIERU_BIN" ]; then
    [ -d "$MIERU_SRC/cmd/mieru" ] || die "MIERU_SRC=$MIERU_SRC 无 cmd/mieru"
    log "构建官方客户端：$MIERU_SRC → $MIERU_BIN"
    (cd "$MIERU_SRC" && GOFLAGS=-mod=readonly go build -o "$MIERU_BIN" ./cmd/mieru) \
        || die "go build mieru 失败"
fi
ok "官方客户端就绪：$MIERU_BIN"

# 模块 .so。
if [ ! -f "$MODULE_SO" ]; then
    log "模块缺失，执行 make module"
    make -C "$REPO_ROOT" module >> "$LOG_DIR/make-module.log" 2>&1 \
        || die "make module 失败（见 $LOG_DIR/make-module.log）"
fi
[ -f "$MODULE_SO" ] || die "模块仍缺失：$MODULE_SO"
ok "模块就绪：$MODULE_SO"
[ -x "$NGINX_BIN" ] || die "nginx 缺失：$NGINX_BIN（先 make module 生成安装树）"

# 清理上一轮残留。
pkill -f "$MIERU_BIN run" 2>/dev/null
if [ -f "$RUN_DIR/nginx.pid" ]; then
    nginx_ctl -s stop > /dev/null 2>&1
    sleep 0.5
fi
pkill -f "http.server $PORT_HTTP" 2>/dev/null
sleep 0.3
for p in "$PORT_MIERU" "$PORT_HTTP" "$PORT_SOCKS5" "$PORT_RPC"; do
    port_free "$p" || die "端口 $p 被占用（疑似上一轮残留或冲突）"
done

# 测试内容：小固定文件（仓库内）+ 大随机文件（运行期生成，跨轮复用）。
cp "$SCRIPT_DIR/www/known.txt" "$RUN_DIR/www/known.txt"
BIG=$RUN_DIR/www/big.bin
if [ ! -f "$BIG" ] || [ "$(stat -c %s "$BIG")" != "$((BIG_FILE_MB * 1048576))" ]; then
    log "生成 ${BIG_FILE_MB}MB 随机文件"
    head -c $((BIG_FILE_MB * 1048576)) /dev/urandom > "$BIG"
fi

render "$SCRIPT_DIR/nginx.conf.tpl" "$RUN_DIR/nginx.conf" "$PASS1"
render "$SCRIPT_DIR/client_config.json.tpl" "$RUN_DIR/client1.json" "$PASS1"
render "$SCRIPT_DIR/client_config.json.tpl" "$RUN_DIR/client_bad.json" "$PASS_WRONG"

# ---------------- 步骤 1：nginx -t ----------------

if nginx_ctl -t >> "$LOG_DIR/nginx-t.log" 2>&1; then
    ok "nginx -t 通过"
else
    cat "$LOG_DIR/nginx-t.log"
    die "nginx -t 失败"
fi

# ---------------- 步骤 2：本地目标 HTTP ----------------

nohup python3 -m http.server "$PORT_HTTP" --bind 127.0.0.1 \
    --directory "$RUN_DIR/www" > "$LOG_DIR/http.log" 2>&1 &
HTTP_PID=$!
wait_listen "$PORT_HTTP" 5 || die "HTTP 目标未监听 $PORT_HTTP"
curl -sf --max-time 5 "http://127.0.0.1:$PORT_HTTP/known.txt" > /dev/null \
    || die "HTTP 目标直连校验失败"
ok "本地目标 HTTP 就绪（127.0.0.1:$PORT_HTTP）"

# ---------------- 步骤 3：nginx + 模块 ----------------

nginx_ctl >> "$LOG_DIR/nginx-start.log" 2>&1 || die "nginx 启动失败"
wait_listen "$PORT_MIERU" 5 || die "nginx 未监听 $PORT_MIERU"
ok "nginx 已启动（单 worker，mieru 监听 127.0.0.1:$PORT_MIERU）"
NGINX_MASTER_PID=$(cat "$RUN_DIR/nginx.pid")

# ---------------- 步骤 4：官方客户端（正确密码） ----------------

client_start "$RUN_DIR/client1.json" "$LOG_DIR/client1.log" \
    || die "mieru 客户端启动失败（见 $LOG_DIR/client1.log）"
wait_listen "$PORT_SOCKS5" 10 || die "socks5 未监听 $PORT_SOCKS5"
ok "官方客户端已启动（socks5://127.0.0.1:$PORT_SOCKS5）"

# ---------------- 步骤 5a：已知内容 ----------------

out=$RUN_DIR/out-known.txt
rc=1
for i in 1 2 3 4 5; do   # 启动竞争容忍：失败重试，最终一次定成败
    rc=0
    curl -sS --max-time 15 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$out" 2> /dev/null || rc=$?
    [ "$rc" -eq 0 ] && break
    sleep 1
done
assert_exit "curl 经代理取 known.txt" 0 "$rc"
if cmp -s "$out" "$RUN_DIR/www/known.txt"; then
    ok "known.txt 内容逐字节一致"
else
    bad "known.txt 内容不一致"
fi

# ---------------- 步骤 5b：大文件分片/流控 ----------------

rc=0; curl -sS --max-time 300 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    -o "$RUN_DIR/big.dl" "http://127.0.0.1:$PORT_HTTP/big.bin" 2> /dev/null || rc=$?
assert_exit "下载 ${BIG_FILE_MB}MB 大文件" 0 "$rc"
h1=$(sha256sum "$BIG" | cut -d' ' -f1)
h2=$(sha256sum "$RUN_DIR/big.dl" 2> /dev/null | cut -d' ' -f1)
if [ -n "$h2" ] && [ "$h1" = "$h2" ]; then
    ok "大文件 sha256 一致（$h1）"
else
    bad "大文件 sha256 不一致（$h1 != $h2）"
fi
rm -f "$RUN_DIR/big.dl"

# ---------------- 步骤 5c：并发 ----------------

cfails=0
ccpids=""
for i in $(seq 1 "$CONCURRENCY"); do
    ( curl -s --max-time 30 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/cc_$i.out" \
        2> /dev/null ) &
    ccpids="$ccpids $!"
done
# 只等待并发子进程（裸 wait 会连常驻的 HTTP 服务子进程一起等，挂死）。
for p in $ccpids; do wait "$p"; done
for i in $(seq 1 "$CONCURRENCY"); do
    cmp -s "$RUN_DIR/cc_$i.out" "$RUN_DIR/www/known.txt" || cfails=$((cfails + 1))
done
rm -f "$RUN_DIR"/cc_*.out
if [ "$cfails" -eq 0 ]; then
    ok "$CONCURRENCY 并发连接全部成功"
else
    bad "$CONCURRENCY 并发中 $cfails 个失败"
fi

# ---------------- 步骤 5d：错误密码黑洞 ----------------

client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1.log"
sleep 0.5
client_start "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log" \
    || die "错误密码客户端启动失败"
wait_listen "$PORT_SOCKS5" 10 || die "socks5（错误密码）未监听"
rc=0; curl -sS --max-time 12 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/out-bad.txt" 2> /dev/null || rc=$?
assert_exit "错误密码客户端请求失败（黑洞）" 1 "$rc"
if [ ! -s "$RUN_DIR/out-bad.txt" ]; then
    ok "错误密码：零字节响应体"
else
    bad "错误密码：竟收到响应体（$(stat -c %s "$RUN_DIR/out-bad.txt") 字节）"
fi
rm -f "$RUN_DIR/out-bad.txt"
if ss -tlnH "sport = :$PORT_MIERU" | grep -q .; then
    ok "错误密码后 nginx 仍正常监听"
else
    bad "错误密码后 nginx 不再监听"
fi
client_stop "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log"
sleep 0.5

# ---------------- 步骤 5e：畸形数据黑洞 ----------------

if command -v nc > /dev/null; then
    nbytes=$(head -c 2048 /dev/urandom | timeout 8 nc 127.0.0.1 "$PORT_MIERU" | wc -c)
else
    nbytes=$(python3 - "$PORT_MIERU" <<'PY'
import socket, sys, os
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(os.urandom(2048))
s.settimeout(5)
n = 0
try:
    while True:
        b = s.recv(65536)
        if not b:
            break
        n += len(b)
except (socket.timeout, ConnectionResetError):
    pass
print(n)
PY
)
fi
if [ "$nbytes" = "0" ]; then
    ok "畸形数据：静默断开，零字节响应"
else
    bad "畸形数据：收到 $nbytes 字节响应"
fi
if ss -tlnH "sport = :$PORT_MIERU" | grep -q .; then
    ok "畸形数据后 nginx 仍正常监听"
else
    bad "畸形数据后 nginx 不再监听"
fi

# ---------------- 步骤 6：nginx 日志无异常 ----------------

if grep -qE "\[(emerg|alert|crit|error)\]|exited on signal" "$RUN_DIR/nginx-error.log"; then
    bad "nginx error_log 存在异常："
    grep -E "\[(emerg|alert|crit|error)\]|exited on signal" "$RUN_DIR/nginx-error.log" | head -5
else
    ok "nginx error_log 无 emerg/alert/crit/error"
fi

# ---------------- 步骤 7：reload 换密码 ----------------

render "$SCRIPT_DIR/nginx.conf.tpl" "$RUN_DIR/nginx.conf" "$PASS2"
nginx_ctl -s reload >> "$LOG_DIR/nginx-reload.log" 2>&1 || bad "nginx -s reload 发送失败"
sleep 1
if ss -tlnH "sport = :$PORT_MIERU" | grep -q . && kill -0 "$NGINX_MASTER_PID" 2> /dev/null; then
    ok "reload 后 master 存活且监听正常"
else
    bad "reload 后 nginx 异常"
fi

render "$SCRIPT_DIR/client_config.json.tpl" "$RUN_DIR/client2.json" "$PASS2"
client_start "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" \
    || die "新密码客户端启动失败"
wait_listen "$PORT_SOCKS5" 10 || die "socks5（新密码）未监听"
rc=0; curl -sS --max-time 15 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/out2.txt" 2> /dev/null || rc=$?
assert_exit "reload 后新密码可用" 0 "$rc"
cmp -s "$RUN_DIR/out2.txt" "$RUN_DIR/www/known.txt" \
    && ok "reload 后内容一致" || bad "reload 后内容不一致"
rm -f "$RUN_DIR/out2.txt"
client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log"
sleep 0.5

client_start "$RUN_DIR/client1.json" "$LOG_DIR/client1-old.log" \
    || die "旧密码客户端重启失败"
wait_listen "$PORT_SOCKS5" 10 || die "socks5（旧密码）未监听"
rc=0; curl -sS --max-time 12 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > /dev/null 2> /dev/null || rc=$?
assert_exit "reload 后旧密码被黑洞" 1 "$rc"
client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1-old.log"
sleep 0.5

# ---------------- 步骤 8：会话/连接无残留 ----------------

estab=$(ss -tnH state established "( dport = :$PORT_HTTP or sport = :$PORT_HTTP )" 2> /dev/null | wc -l)
if [ "$estab" -eq 0 ]; then
    ok "无残留已建立连接（目标 HTTP 侧）"
else
    bad "残留 $estab 条到目标 HTTP 的已建立连接"
fi
if grep -qE "\[(emerg|alert|crit|error)\]|exited on signal" "$RUN_DIR/nginx-error.log"; then
    bad "全流程后 nginx error_log 存在异常"
else
    ok "全流程后 nginx error_log 无异常"
fi

# ---------------- 步骤 9：干净停止 ----------------

nginx_ctl -s quit >> "$LOG_DIR/nginx-quit.log" 2>&1 || nginx_ctl -s stop >> "$LOG_DIR/nginx-quit.log" 2>&1
sleep 1
if kill -0 "$NGINX_MASTER_PID" 2> /dev/null; then
    bad "nginx master 未退出"
else
    ok "nginx master 已退出"
fi
if pgrep -f "$MIERU_BIN run" > /dev/null; then
    bad "mieru 客户端进程残留"
else
    ok "mieru 客户端无残留"
fi

# ---------------- 汇总 ----------------

log "PASS=$PASS FAIL=$FAIL（日志：$LOG_DIR，运行目录：$RUN_DIR）"
[ "$FAIL" -eq 0 ]
