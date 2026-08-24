#!/usr/bin/env bash
# 端到端互操作测试（任务 13 验收，修复轮 2 加固版）：
#   官方 mieru 客户端 → nginx + ngx_stream_mieru_module → 本地 HTTP 目标
#
# 覆盖场景：
#   1. nginx -t 配置校验
#   2. curl --socks5 经代理取回 known.txt，内容逐字节一致
#   3. 大文件（默认 100MB 随机）下载 sha256 一致（分片/流控）
#   4. 50 并发连接全部成功（多会话复用）
#   5. 错误密码客户端 → 黑洞：经计数 relay 实测服务端零应用载荷，
#      且客户端尝试真实到达服务端、目标 HTTP 零新请求，nginx 无 crash
#   6. 畸形数据 → 静默断开：零字节响应且连接被关闭（eof/reset），
#      显式区分 timeout（非静默断开，判 FAIL），无 crash
#   7. nginx -s reload 换密码 → 新密码通；旧密码经 relay 实测黑洞
#   8. nginx -s quit 干净退出：轮询 master 与预记录 worker PID 均退出，
#      核对 error_log 中 SIGQUIT 与 worker "exited with code 0"；
#      -s stop 仅作失败后的 trap 清理
#   9. 无残留进程/连接；error_log 无异常
#
# 加固说明（修复轮 1）：
#   - 验收模式无条件 make module 重建，并输出被测 .so 的 sha256，
#     杜绝"源码回退后加载旧模块假绿"。
#   - 客户端二进制做版本校验（go version -m 的 vcs.revision/modified
#     对齐 MIERU_SRC 的 git HEAD/dirty 状态，不一致即重建）；
#     MIERU_EXPECT_REV 可固定 git revision。
#   - 负路径断言基于服务端端口真实应用载荷：错误/旧密码场景经
#     tcp_relay.py 计数转发（c2s>0 且 s2c==0）；畸形数据由 raw_probe.py
#     分类 EOF/reset/timeout（探测端即服务端 TCP 对端，字节计数为真）。
#   - 只终止本轮显式启动/记录的 PID，端口做所有权校验，绝不全局 pkill。
#   - 每轮独立 RUN_DIR（runs/<时间戳>-<pid>），日志不跨轮追加。
#
# 加固说明（修复轮 2）：
#   - tcp_relay.py：connect 完成后恢复阻塞 I/O（服务端静默不再被 relay
#     自身的 5s 超时伪装成 EOF）；按 sendall 实际转发成功计数；记录每条
#     连接的 EOF/reset/timeout/oserror 事件；SIGTERM 先停 accept，再限时
#     排空双向转发线程，未排空落 "stop":"stuck" 且 exit 3 → 判 FAIL。
#   - raw_probe.py：--read-timeout 改为 time.monotonic() 绝对期限（每次
#     recv 只设剩余超时，dribble 不再吊死探测），--max-bytes 限制最大
#     接收字节数，with 上下文管理 socket；外层另有 timeout 20s 兜底
#     （rc=124 判 FAIL 而非静默通过）。
#   - 客户端进程身份（Major 3）：从本轮 SOCKS5/RPC 监听端口直接取 owner
#     （/proc exe 须解析为本轮 MIERU_BIN），保存 PID+exe+starttime 三元组；
#     readiness 失败路径也立即记录；kill 前复核身份并等待退出；RPC stop
#     只发给已验证 owner；端口所有权不符立即 die（不再记 bad 继续执行）。
#   - reload/停止（Major 4）：reload 前记录全部旧 worker，reload 后等待
#     旧代全部退出并逐个核对 "exited with code 0"；quit 前再次记录全部
#     存活 worker，逐 PID 轮询与核对（不再 head -1 只查一个；退出码 1
#     仅 notice 级、error/signal grep 捕获不到的也能发现）。
#   - 客户端版本校验（Minor 1）：worktree/submodule（.git 为文件）也能
#     识别；dirty 工作树始终重建、MIERU_EXPECT_REV 强校验模式直接拒绝；
#     源码缺失时现存二进制必须精确匹配 MIERU_EXPECT_REV 否则明确报错。
#
# 加固说明（修复轮 3）：
#   - tcp_relay.py（Major 1/2）：received 与 forwarded 分别计数，转发用
#     send(memoryview) 循环按每次返回值累计（sendall 中途失败时部分发送
#     不再漏计）；黑洞断言改为 s2c_recv==0（服务端未下发任何字节），
#     reset/oserror 事件纳入断言输出。handler 与 pipe 两级线程全部跟踪，
#     停止为"停 accept → 等 handler 完成注册 → 排空 pipe"同步屏障，
#     未排空 exit=3；shell 侧加 12s 有界等待 + SIGKILL 兜底。
#   - 进程身份（Major 3/4，控制器裁定）：客户端以 setsid 独立进程组
#     spawn，$! 即 pgid，身份在启动时刻确立，不依赖端口/readiness
#     （mieru start 以 exec.Command(self,"run") 直接 spawn daemon，无二次
#     setsid，daemon 留在本组）；每次发信号（kill/RPC stop）前重新核对
#     PID+/proc/exe+starttime 三元组；kill 经 pidfd_sig.py 用
#     os.pidfd_open 钉住 struct pid 后核对-发信号，消除 check-to-kill
#     窗口；cleanup 有界重试补记 + 进程组兜底（组内至少一名成员 exe 校验
#     为本轮客户端才组级 SIGKILL）。
#   - reload/quit worker 核对（Major 5）：以 error_log 中
#     "start worker process <pid>" 为权威清单（按 reload 日志边界分代），
#     pgrep 信号前后持续收集取并集作补充，最终逐一核对所有出现过的
#     worker 的 "exited with code 0"；存活性核对用 /proc/exe 比对防 PID
#     复用。
#   - raw_probe.py（Minor 1）：--max-bytes 严格上限（单次 recv 不超过
#     剩余额度），非正值拒绝。
#   - 自检入库（Minor 2）：tests/e2e/selfcheck.sh + fixtures/，每轮开头
#     自动运行（E2E_SKIP_SELFCHECK=1 跳过），也可 run_e2e.sh selfcheck
#     单独执行。
#
# 运行期产物全部在 build/e2e/（gitignore）。脚本可重复执行。
#
# 环境变量（均有默认值）：
#   E2E_ROOT     运行目录根        (default: <repo>/build/e2e)
#   NGINX_BIN    nginx 二进制      (default: <repo>/build/nginx-install/sbin/nginx)
#   MODULE_SO    模块 .so          (default: <repo>/build/ngx_stream_mieru_module.so)
#   MIERU_SRC    官方客户端源码树  (default: /tmp/mieru，只读)
#   MIERU_BIN    客户端二进制      (default: $E2E_ROOT/bin/mieru，缺失或过旧时自动 go build)
#   MIERU_EXPECT_REV  固定客户端 git revision（可选；设置后强校验）
#   PORT_MIERU=18999 PORT_HTTP=18080 PORT_SOCKS5=11080 PORT_RPC=18964 PORT_RELAY=18998
#   BIG_FILE_MB=100  CONCURRENCY=50
#   KEEP_E2E=1   测试结束后不清理（保留进程与日志供排查）

set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

E2E_ROOT=${E2E_ROOT:-$REPO_ROOT/build/e2e}
NGINX_BIN=${NGINX_BIN:-$REPO_ROOT/build/nginx-install/sbin/nginx}
MODULE_SO=${MODULE_SO:-$REPO_ROOT/build/ngx_stream_mieru_module.so}
DEFAULT_MODULE_SO=$REPO_ROOT/build/ngx_stream_mieru_module.so
MIERU_SRC=${MIERU_SRC:-/tmp/mieru}
MIERU_BIN=${MIERU_BIN:-$E2E_ROOT/bin/mieru}
MIERU_EXPECT_REV=${MIERU_EXPECT_REV:-}
PORT_MIERU=${PORT_MIERU:-18999}
PORT_HTTP=${PORT_HTTP:-18080}
PORT_SOCKS5=${PORT_SOCKS5:-11080}
PORT_RPC=${PORT_RPC:-18964}
PORT_RELAY=${PORT_RELAY:-18998}
BIG_FILE_MB=${BIG_FILE_MB:-100}
CONCURRENCY=${CONCURRENCY:-50}
KEEP_E2E=${KEEP_E2E:-0}

# 每轮独立运行目录：日志不跨轮追加，grep 只读本轮内容（Minor 1）。
RUN_ID=$(date +%Y%m%d-%H%M%S).$$
RUN_DIR=$E2E_ROOT/runs/$RUN_ID
LOG_DIR=$RUN_DIR/logs
MIERU_USER=alice
PASS1=s3cret-1
PASS2=s3cret-2
PASS_WRONG=wrong-pass

PASS=0
FAIL=0
HTTP_PID=""
RELAY_PID=""
RELAY_COUNTS=""
CLIENT_PIDS=""
CLIENT_PGIDS=""               # spawn 时刻确立的进程组身份（Major 3①/4）
declare -A CLIENT_IDENTITY   # pid -> "<starttime> <exe>" 身份三元组（Major 3）
declare -A WORKER_ST       # nginx worker pid -> starttime（活体记录，防 PID 复用假存活，Major 4）
MIERU_BIN_PHYS=""            # readlink -f 后的客户端二进制（版本校验后设置）
NGINX_BIN_PHYS=""
NGINX_MASTER_PID=""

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

port_owner_pids() {
    ss -tlnpH "sport = :$1" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
}

# require_port_owned_by <name> <port> <allowed-pid...>
# 端口所有权硬校验（Important 4 / Major 3）：监听者必须非空且全部在允许
# PID 集合内；任何不符立即终止本轮——预检后抢占竞态下继续执行可能接触
# 外部进程，记 bad 继续执行没有意义（修复轮 2 起由软断言改为 die）。
require_port_owned_by() {
    local name=$1 port=$2 owners o allowed found
    shift 2
    owners=$(port_owner_pids "$port")
    if [ -z "$owners" ]; then
        bad "$name：端口 $port 无监听者（或所有者不可见）"
        die "$name：端口 $port 所有权校验失败，立即终止（可能接触外部进程）"
    fi
    for o in $owners; do
        found=0
        for allowed in "$@"; do
            if [ "$o" = "$allowed" ]; then found=1; break; fi
        done
        if [ "$found" -eq 0 ]; then
            bad "$name：端口 $port 被非预期进程 pid=$o 监听（允许：$*）"
            die "$name：端口 $port 所有权不符，立即终止（可能接触外部进程）"
        fi
    done
    ok "$name：端口 $port 所有权正确（pid: $(echo $owners | tr '\n' ' ')）"
}

wait_listen() { # <port> <timeout_sec>
    local i
    for i in $(seq 1 "$2"); do
        if ! port_free "$1"; then return 0; fi
        sleep 1
    done
    return 1
}

wait_port_free() { # <port> <timeout_sec>
    local i
    for i in $(seq 1 "$2"); do
        if port_free "$1"; then return 0; fi
        sleep 1
    done
    return 1
}

render_nginx_conf() { # <password>
    sed -e "s|@MODULE_SO@|$MODULE_SO|g" \
        -e "s|@RUN_DIR@|$RUN_DIR|g" \
        -e "s|@PORT_MIERU@|$PORT_MIERU|g" \
        -e "s|@MIERU_USER@|$MIERU_USER|g" \
        -e "s|@MIERU_PASSWORD@|$1|g" \
        "$SCRIPT_DIR/nginx.conf.tpl" > "$RUN_DIR/nginx.conf"
}

render_client_conf() { # <out> <password> <server_port>
    sed -e "s|@PORT_SERVER@|$3|g" \
        -e "s|@PORT_SOCKS5@|$PORT_SOCKS5|g" \
        -e "s|@PORT_RPC@|$PORT_RPC|g" \
        -e "s|@MIERU_USER@|$MIERU_USER|g" \
        -e "s|@MIERU_PASSWORD@|$2|g" \
        "$SCRIPT_DIR/client_config.json.tpl" > "$1"
}

# 以 setsid 独立会话/进程组启动（Major 3①/4，修复轮 3）：$! 即 pgid，
# 进程身份在 spawn 时刻确立，不依赖端口发现或 readiness。上游
# pkg/cli/client.go clientStartFunc 以 exec.Command(self, "run") 直接
# spawn daemon（无二次 setsid/fork 逃逸），daemon 留在本组；start 返回前
# 会等待 daemon RPC 就绪（最长 10s），失败路径 daemon 可能仍存在但已入组。
client_start() { # <config.json> <log>
    MIERU_CONFIG_JSON_FILE=$1 setsid "$MIERU_BIN" start >> "$2" 2>&1 &
    local spawn_pid=$! rc=0
    CLIENT_PGIDS="$CLIENT_PGIDS $spawn_pid"
    wait "$spawn_pid" || rc=$?
    return $rc
}

# /proc/<pid>/stat 第 22 字段（starttime，jiffies）：comm 可含空格/括号，
# 先剥掉 "pid (comm) " 前缀后第 20 字段即 starttime。
proc_starttime() { # <pid>
    local stat
    stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    stat=${stat##*) }
    echo "$stat" | awk '{print $20}'
}

# 进程存在且非僵尸（僵尸 kill -0 仍成功，会误判为存活）。
pid_alive() { # <pid>
    local stat
    stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    stat=${stat##*) }
    [ "${stat%% *}" != "Z" ]
}

# 从 spawn 时刻确立的进程组枚举成员（Major 3①/4，修复轮 3）：身份不依赖
# 端口发现/readiness，daemon 启动后未绑定端口也能被记录（readiness 失败
# 路径反复调用，幂等）。只认 /proc exe 解析为本轮 MIERU_BIN 的成员；同 PID
# 已存在记录但 starttime 不同说明旧进程已死、PID 被复用，更新记录（pgid +
# exe + starttime 三重限定，外部进程不可能落入本组）。
record_client_pids() {
    local pgid p exe st
    for pgid in $CLIENT_PGIDS; do
        for p in $(pgrep -g "$pgid" 2> /dev/null); do
            exe=$(readlink "/proc/$p/exe" 2> /dev/null) || continue
            case "$exe" in
                "$MIERU_BIN"|"$MIERU_BIN_PHYS"|"$MIERU_BIN (deleted)"|"$MIERU_BIN_PHYS (deleted)") ;;
                *) continue ;;
            esac
            st=$(proc_starttime "$p") || continue
            case " $CLIENT_PIDS " in
                *" $p "*) ;;
                *) CLIENT_PIDS="$CLIENT_PIDS $p" ;;
            esac
            CLIENT_IDENTITY[$p]="$st $exe"
        done
    done
}

# 发信号前经 pidfd_sig.py 复核身份三元组并原子发信号（Major 3②③）：
# pidfd 钉住 struct pid，核对与 kill 之间无 PID 复用窗口；无身份记录的
# PID 绝不杀。杀后轮询等待退出（僵尸以 /proc state 判别）。
kill_verified() { # <pid> <tmo_sec>
    local p=$1 tmo=${2:-5} want st exe rc i
    want=${CLIENT_IDENTITY[$p]:-}
    if [ -z "$want" ]; then
        log "PID $p 无身份记录，跳过 kill"
        return 0
    fi
    st=${want%% *}
    exe=${want#* }
    rc=0
    python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$p" --starttime "$st" \
        --exe "$exe" --sig TERM > /dev/null 2>&1 || rc=$?
    case "$rc" in
        0) ;;
        4) return 0 ;;  # 进程已退出
        3) log "PID $p 身份已变化（记录=[$want]，疑似 PID 复用），跳过 kill"
           return 0 ;;
        *) log "pidfd_sig 内部错误（pid=$p rc=$rc）"
           return 1 ;;
    esac
    for i in $(seq 1 $((tmo * 10))); do
        pid_alive "$p" || return 0
        sleep 0.1
    done
    return 1
}

# 启动客户端并立即从 spawn 时刻确立的进程组记录本轮 daemon 身份（Major
# 3①/4）：即便 readiness 失败，已产生的 daemon 也被记录，cleanup 能精确
# 清理；socks5/RPC 两个端口都做所有权硬校验（不符即 die）。
client_start_checked() { # <config.json> <log> <名称>
    client_start "$1" "$2" || { record_client_pids; die "$3 启动失败（见 $2）"; }
    record_client_pids
    if ! wait_listen "$PORT_SOCKS5" 10; then
        record_client_pids
        die "$3：socks5 未监听 $PORT_SOCKS5"
    fi
    record_client_pids
    if ! wait_listen "$PORT_RPC" 5; then
        record_client_pids
        die "$3：RPC 未监听 $PORT_RPC"
    fi
    record_client_pids
    require_port_owned_by "$3-socks5" "$PORT_SOCKS5" $CLIENT_PIDS
    require_port_owned_by "$3-RPC" "$PORT_RPC" $CLIENT_PIDS
}

client_stop() { # <config.json> <log>
    [ -f "$1" ] || return 0
    # RPC stop 只发给通过完整三元组复核的本轮 owner（Major 3②）：membership
    # 之外还要用 pidfd 钉住进程重新核对 starttime+exe；复核失败（疑似 PID
    # 复用/外部 daemon）跳过 RPC，由 kill_verified 兜底。
    local owners o verified=0 want st exe
    owners=$(port_owner_pids "$PORT_RPC")
    for o in $owners; do
        case " $CLIENT_PIDS " in
            *" $o "*) ;;
            *) continue ;;
        esac
        want=${CLIENT_IDENTITY[$o]:-}
        [ -z "$want" ] && continue
        st=${want%% *}
        exe=${want#* }
        if python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$o" --starttime "$st" \
            --exe "$exe" --check-only > /dev/null 2>&1; then
            verified=1
        else
            log "RPC owner $o 身份复核失败（疑似 PID 复用），不作为本轮 daemon 处理"
        fi
    done
    if [ "$verified" -eq 1 ]; then
        MIERU_CONFIG_JSON_FILE=$1 "$MIERU_BIN" stop >> "$2" 2>&1
    else
        log "RPC 端口 $PORT_RPC owner（${owners:-无}）未通过身份复核，跳过 RPC stop（$1）"
    fi
}

nginx_ctl() { # <args...>
    "$NGINX_BIN" -p "$RUN_DIR" -c "$RUN_DIR/nginx.conf" "$@"
}

relay_start() { # <counts-file>
    RELAY_COUNTS=$1
    rm -f "$RELAY_COUNTS"
    nohup python3 "$SCRIPT_DIR/tcp_relay.py" \
        --listen "127.0.0.1:$PORT_RELAY" --target "127.0.0.1:$PORT_MIERU" \
        --counts-file "$RELAY_COUNTS" --drain-timeout 7 >> "$LOG_DIR/relay.log" 2>&1 &
    RELAY_PID=$!
    wait_listen "$PORT_RELAY" 5 || die "计数 relay 未监听 $PORT_RELAY（见 $LOG_DIR/relay.log）"
    require_port_owned_by "计数relay" "$PORT_RELAY" "$RELAY_PID"
    local i
    for i in $(seq 1 20); do
        [ -f "$RELAY_COUNTS" ] && break
        sleep 0.1
    done
    [ -f "$RELAY_COUNTS" ] || die "计数 relay 未落盘计数文件"
}

relay_stop() {
    [ -z "$RELAY_PID" ] && return 0
    kill "$RELAY_PID" 2>/dev/null   # SIGTERM → 停 accept → 屏障排空 → 落盘
    # 有界进程等待兜底（Major 2）：drain 期限 7s + 外层 12s；仍不退出则
    # SIGKILL 并记 FAIL，绝不无界阻塞。pid_alive 僵尸安全（relay 是本脚本
    # 子进程，退出后未被 wait 前为僵尸，kill -0 会误判存活）。
    local i rc=0
    for i in $(seq 1 120); do
        pid_alive "$RELAY_PID" || break
        sleep 0.1
    done
    if pid_alive "$RELAY_PID"; then
        kill -KILL "$RELAY_PID" 2>/dev/null
        bad "计数 relay 未在 12s 内退出，已 SIGKILL（观测无效）"
    fi
    wait "$RELAY_PID" 2>/dev/null || rc=$?
    RELAY_PID=""
    # rc=3：handler/pipe 线程未在 drain 期限内结束——观测被截断，明确判
    # FAIL，绝不把"服务端保持连接/延迟响应"当成真黑洞（Major 1/2）。
    if [ "$rc" -eq 3 ]; then
        bad "计数 relay 线程未正常排空（exit=3，观测被截断）"
    elif [ "$rc" -ne 0 ] && [ "$rc" -ne 137 ]; then
        # 137=SIGKILL 已在上面记过 FAIL
        bad "计数 relay 退出码异常（rc=$rc）"
    fi
    log "relay 计数与连接事件：$(cat "$RELAY_COUNTS" 2>/dev/null)"
    wait_port_free "$PORT_RELAY" 5 || die "relay 停止后端口 $PORT_RELAY 未释放"
}

relay_count() { # <c2s|s2c|c2s_recv|s2c_recv|conns>
    # 只提取冒号后的数值：键名本身含数字（c2s/s2c），
    # 先 grep 再 grep -o '[0-9]+' 会把键名里的数字也抠出来。
    sed -n "s/.*\"$1\": \([0-9][0-9]*\).*/\1/p" "$RELAY_COUNTS"
}

# 非 eof 结束事件（reset/oserror/timeout/dial-failed）纳入断言输出（Major 1）。
relay_flagged_events() {
    python3 - "$RELAY_COUNTS" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
except Exception:
    print("unavailable")
    sys.exit(0)
ev = [f"conn{e['conn']}/{e['dir']}:{e['event']}"
      for e in d.get("events", []) if e.get("event") != "eof"]
print("; ".join(ev) if ev else "none")
PYEOF
}

cleanup() {
    if [ "$KEEP_E2E" = 1 ]; then
        log "KEEP_E2E=1：保留进程与 $RUN_DIR"
        return
    fi
    # 只终止本轮显式记录的进程；绝不全局 pkill 清场（Important 4）。
    # -s stop 仅在此处作为失败后的兜底清理（Important 3）。
    # 客户端身份在 spawn 时刻由进程组确立（Major 3①/4），不依赖端口；
    # daemon 可能晚于 `mieru start` 返回才注册进组——有界重试补记（单次
    # 快照拿不到 PID 的遗留窗口由此消除）；RPC stop 只发给通过三元组复核
    # 的 owner。
    local i p pgid m exe ok_member members
    for i in $(seq 1 6); do
        record_client_pids
        sleep 0.5
    done
    client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1.log" 2>/dev/null
    client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" 2>/dev/null
    client_stop "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log" 2>/dev/null
    client_stop "$RUN_DIR/client1-old.json" "$LOG_DIR/client1-old.log" 2>/dev/null
    sleep 0.5
    # kill 前经 pidfd 复核 exe+starttime 三元组（无 check-to-kill 窗口），
    # 并等待退出。
    for p in $CLIENT_PIDS; do
        kill_verified "$p" 5 || log "cleanup：客户端 PID $p 5s 内未退出"
    done
    record_client_pids   # 兜底前最后补记一次
    for p in $CLIENT_PIDS; do
        kill_verified "$p" 2 || true
    done
    # 进程组兜底（Major 2，修复轮 4）：不用裸数值 PGID 发信号——组号
    # 复用会误杀新组。有界循环枚举组成员，逐个补记三元组后以 pidfd
    # 清理（借助 kill_verified / pidfd_sig.py），身份不符跳过。
    for pgid in $CLIENT_PGIDS; do
        members=$(pgrep -g "$pgid" 2>/dev/null || true)
        [ -z "$members" ] && continue
        for m in $members; do
            exe=$(readlink "/proc/$m/exe" 2>/dev/null) || continue
            case "$exe" in
                "$MIERU_BIN"|"$MIERU_BIN_PHYS"|"$MIERU_BIN (deleted)"|"$MIERU_BIN_PHYS (deleted)") ;;
                *) continue ;;
            esac
            # 身份未记录的组内成员补记三元组后逐个 pidfd 清理
            if [ -z "${CLIENT_IDENTITY[$m]:-}" ]; then
                st=$(proc_starttime "$m") || continue
                CLIENT_IDENTITY[$m]="$st $exe"
                case " $CLIENT_PIDS " in
                    *" $m "*) ;;
                    *) CLIENT_PIDS="$CLIENT_PIDS $m" ;;
                esac
                log "cleanup：组 $pgid 成员 $m 补记身份后 pidfd 清理"
            fi
            kill_verified "$m" 5 || log "cleanup：组 $pgid 成员 $m 5s 内未退出"
        done
    done
    if [ -n "$RELAY_PID" ]; then
        kill "$RELAY_PID" 2>/dev/null
        wait "$RELAY_PID" 2>/dev/null
    fi
    [ -f "$RUN_DIR/nginx.pid" ] && nginx_ctl -s stop >> "$LOG_DIR/nginx-stop.log" 2>&1
    if [ -n "$HTTP_PID" ]; then
        kill "$HTTP_PID" 2>/dev/null
        wait "$HTTP_PID" 2>/dev/null
    fi
    return 0
}
trap cleanup EXIT

# ---------------- 准备 ----------------

for cmd in curl python3 sha256sum ss go pgrep nohup make timeout readlink awk setsid; do
    command -v "$cmd" > /dev/null || die "缺少命令：$cmd"
done

# 自检子命令：run_e2e.sh selfcheck 只跑加固机制自检；完整运行每轮开头
# 自动执行自检（修复轮 3 Minor 2，E2E_SKIP_SELFCHECK=1 可跳过）。
if [ "${1:-}" = "selfcheck" ]; then
    exec "$SCRIPT_DIR/selfcheck.sh"
fi
if [ "${E2E_SKIP_SELFCHECK:-0}" != "1" ]; then
    "$SCRIPT_DIR/selfcheck.sh" || die "e2e 自检失败（tests/e2e/selfcheck.sh）"
    log "自检通过"
fi

mkdir -p "$RUN_DIR/www" "$LOG_DIR" "$(dirname "$MIERU_BIN")"

# ---- 官方客户端：版本校验与构建（Minor 1，修复轮 2） ----
# 仓库识别用 rev-parse --show-toplevel 与 MIERU_SRC 物理路径比对（兼容
# worktree/submodule 的 .git 文件形式）；dirty 工作树的内容无法用
# HEAD+vcs.modified 指纹标识 → 普通模式始终重建、强校验模式
# （MIERU_EXPECT_REV）直接拒绝；源码缺失时现存二进制必须精确匹配
# MIERU_EXPECT_REV 否则明确报错。
src_rev="" src_dirty="" src_top=""
if command -v git > /dev/null && [ -d "$MIERU_SRC" ]; then
    src_top=$(git -C "$MIERU_SRC" rev-parse --show-toplevel 2>/dev/null || true)
fi
if [ -n "$src_top" ] && [ "$src_top" = "$(cd "$MIERU_SRC" && pwd -P)" ]; then
    src_rev=$(git -C "$MIERU_SRC" rev-parse HEAD 2>/dev/null || true)
    if [ -n "$(git -C "$MIERU_SRC" status --porcelain 2>/dev/null | head -1)" ]; then
        src_dirty=1
    fi
else
    src_top=""
fi
bin_rev="" bin_mod=""
if [ -x "$MIERU_BIN" ]; then
    bin_rev=$(go version -m "$MIERU_BIN" 2>/dev/null \
        | sed -n 's/.*vcs\.revision=\([0-9a-f]*\).*/\1/p' | head -1)
    bin_mod=$(go version -m "$MIERU_BIN" 2>/dev/null \
        | sed -n 's/.*vcs\.modified=\(true\|false\).*/\1/p' | head -1)
fi
if [ -n "$MIERU_EXPECT_REV" ]; then
    if [ -n "$src_rev" ]; then
        [ "$src_rev" = "$MIERU_EXPECT_REV" ] \
            || die "客户端源码 revision $src_rev 与固定值 MIERU_EXPECT_REV=$MIERU_EXPECT_REV 不符"
        [ -z "$src_dirty" ] \
            || die "MIERU_EXPECT_REV 强校验模式拒绝 dirty 工作树（未提交改动无法用 HEAD 指纹标识），请先提交或 stash"
    elif [ -x "$MIERU_BIN" ] && [ "$bin_rev" = "$MIERU_EXPECT_REV" ] && [ "$bin_mod" = "false" ]; then
        log "强校验：源码缺失，二进制 vcs.revision 精确匹配 $MIERU_EXPECT_REV，直接采用"
    else
        die "MIERU_EXPECT_REV=$MIERU_EXPECT_REV：MIERU_SRC=$MIERU_SRC 不可用且二进制指纹（rev=${bin_rev:-none} modified=${bin_mod:-unknown}）不匹配"
    fi
fi
need_build=0
if [ ! -x "$MIERU_BIN" ]; then
    need_build=1
elif [ -z "$src_rev" ]; then
    # 源码缺失且未走强校验指纹比对 → 版本不可考，明确报错。
    if [ -z "$MIERU_EXPECT_REV" ]; then
        die "MIERU_SRC=$MIERU_SRC 不是可用 git 仓库，无法校验现存 $MIERU_BIN 的版本：请提供源码树（git clone https://github.com/enfein/mieru $MIERU_SRC）或设置 MIERU_EXPECT_REV 固定指纹"
    fi
elif [ -n "$src_dirty" ]; then
    # dirty 工作树内容无法指纹化 → 始终重建（Minor 1）。
    log "源码工作树 dirty：始终重建客户端（未提交改动无法用 HEAD 指纹标识）"
    need_build=1
elif [ "$bin_rev" != "$src_rev" ] || [ "${bin_mod:-false}" != "false" ]; then
    # 二进制 vcs 指纹与源码树状态不符（修订不同或带 dirty 构建标记）→ 重建。
    need_build=1
fi
if [ "$need_build" -eq 1 ]; then
    [ -d "$MIERU_SRC/cmd/mieru" ] \
        || die "缺少官方客户端源码：请 git clone https://github.com/enfein/mieru $MIERU_SRC（或设置 MIERU_SRC 指向源码树 / MIERU_BIN 指向已构建二进制）"
    log "构建官方客户端：$MIERU_SRC → $MIERU_BIN（src_rev=${src_rev:-unknown} dirty=${src_dirty:-0} bin_rev=${bin_rev:-none}）"
    (cd "$MIERU_SRC" && GOFLAGS=-mod=readonly go build -o "$MIERU_BIN" ./cmd/mieru) \
        || die "go build mieru 失败"
    bin_rev=$(go version -m "$MIERU_BIN" 2>/dev/null \
        | sed -n 's/.*vcs\.revision=\([0-9a-f]*\).*/\1/p' | head -1)
    if [ -n "$src_rev" ] && [ "$bin_rev" != "$src_rev" ]; then
        die "重建后二进制 vcs.revision=$bin_rev 仍 != 源码 HEAD $src_rev"
    fi
fi
client_vcs=$(go version -m "$MIERU_BIN" 2>/dev/null \
    | grep -E 'vcs\.(revision|time|modified)=' | tr -d '\t ' | tr '\n' ' ')
ok "官方客户端就绪：$MIERU_BIN（${client_vcs:-无 vcs 构建信息}）"
MIERU_BIN_PHYS=$(readlink -f "$MIERU_BIN")

# ---- 模块：验收模式无条件重建 + 输出被测 .so 哈希（Important 1） ----
log "无条件重建模块：make -C $REPO_ROOT module（增量，源码未变时秒级完成）"
make -C "$REPO_ROOT" module >> "$LOG_DIR/make-module.log" 2>&1 \
    || die "make module 失败（见 $LOG_DIR/make-module.log）"
[ -f "$DEFAULT_MODULE_SO" ] || die "模块仍缺失：$DEFAULT_MODULE_SO"
if [ "$MODULE_SO" != "$DEFAULT_MODULE_SO" ]; then
    # 外部覆盖了 MODULE_SO：用刚构建的产物刷新它，保证被测 .so == 本轮源码。
    cp -f "$DEFAULT_MODULE_SO" "$MODULE_SO" \
        || die "刷新覆盖 MODULE_SO=$MODULE_SO 失败"
fi
MODULE_SHA256=$(sha256sum "$MODULE_SO" | cut -d' ' -f1)
ok "模块就绪：$MODULE_SO"
log "被测模块 sha256=$MODULE_SHA256"
[ -x "$NGINX_BIN" ] || die "nginx 缺失：$NGINX_BIN（先 make module 生成安装树）"
NGINX_BIN_PHYS=$(readlink -f "$NGINX_BIN")

# pid_is_nginx（Major 4/5/3）：存活性核对防 PID 复用——/proc exe 必须解析为
# 本轮 nginx 二进制（master 与 worker 同一二进制）；若该 worker 的
# starttime 已记录（首次见到时钉住），复核未变，PID 复用后 starttime
# 不同即判不存活（Major 4，修复轮 4）。
pid_is_nginx() { # <pid>
    local exe st
    exe=$(readlink "/proc/$1/exe" 2>/dev/null) || return 1
    { [ "$exe" = "$NGINX_BIN_PHYS" ] || [ "$exe" = "$NGINX_BIN_PHYS (deleted)" ]; } || return 1
    st=${WORKER_ST[$1]:-}
    if [ -n "$st" ]; then
        [ "$(proc_starttime "$1")" = "$st" ] || return 1
    fi
    return 0
}

# record_worker_st（Major 4）：首次见到存活的 nginx worker 时钉住其
# /proc starttime，后续 pid_is_nginx 复核未变即排除 PID 复用假存活。
record_worker_st() { # <pid>
    local st
    [ -n "${WORKER_ST[$1]:-}" ] && return 0
    pid_is_nginx "$1" || return 1
    st=$(proc_starttime "$1") || return 1
    WORKER_ST[$1]=$st
}

# log_workers（Major 5）：error_log 中 [from_line, to_line] 区间内诞生的
# worker PID 清单（"start worker process <pid>" 为 worker 诞生的权威记录，
# 短命 worker 也不会漏）；按 reload 日志边界分代。注意：sort -u 按 PID
# 去重会丢失 PID 复用实例——退出码逐实例核验请用 worker_audit.py。
log_workers() { # <from_line> <to_line|空=EOF>
    # 定向修复 Bug 1：EOF 路径写 "${1},$p" 时 $p 被 shell 展开为变量
    # （空或遗留全局值），sed 收到无效地址静默失败，管道无 pipefail 导致
    # 空 PID 集合被当正常结果——"master 退出后重读 EOF 取并集"实际未生效。
    # 修复：转义 $ 使 sed 收到 "N,$p"（$=末行，p=打印）；检查 sed 返回码，
    # 失败时输出诊断并返回非零，禁止静默空结果。
    local range="${1},\$p"
    [ -n "${2:-}" ] && range="$1,$2p"
    local out rc
    out=$(sed -n "$range" "$RUN_DIR/nginx-error.log" 2>/dev/null) || {
        rc=$?
        echo "log_workers: sed 失败 rc=$rc range='$range' (日志不存在或范围无效)" >&2
        return $rc
    }
    printf '%s' "$out" | grep -oE 'start worker process [0-9]+' | awk '{print $NF}' | sort -u
}

# log_inode_size（Major 4）：返回 "<inode> <bytes>"，用于日志边界绑定——
# 边界后若 inode 变化（轮转）或字节偏移缩小（截断）直接判 FAIL。
log_inode_size() {
    stat -c "%i %s" "$RUN_DIR/nginx-error.log" 2>/dev/null
}

# check_log_integrity（Major 4）：验证日志自边界后未轮转/截断。
# <name> <boundary_inode> <boundary_bytes>
check_log_integrity() { # <name> <inode> <bytes>
    local cur inode bytes
    cur=$(log_inode_size)
    inode=${cur%% *}
    bytes=${cur##* }
    if [ "$inode" != "$2" ]; then
        bad "$1：error_log inode 变化（边界=$2 当前=$inode），日志轮转——权威清单失效"
        return 1
    fi
    if [ "${bytes:-0}" -lt "$3" ]; then
        bad "$1：error_log 字节偏移缩小（边界=$3 当前=$bytes），日志截断——权威清单失效"
        return 1
    fi
    ok "$1：error_log 完整（inode=$inode bytes=$bytes >= 边界 $3）"
    return 0
}

# ---- 端口预检：不做全局清场，只报占用者并退出（Important 4） ----
for p in "$PORT_MIERU" "$PORT_HTTP" "$PORT_SOCKS5" "$PORT_RPC" "$PORT_RELAY"; do
    if ! port_free "$p"; then
        owners=$(port_owner_pids "$p" | tr '\n' ' ')
        die "端口 $p 被占用（pid: ${owners:-未知}）。本脚本不做全局清场；请手动结束残留进程后重跑"
    fi
done

# 测试内容：小固定文件（仓库内）+ 大随机文件（每轮重新生成）。
cp "$SCRIPT_DIR/www/known.txt" "$RUN_DIR/www/known.txt"
BIG=$RUN_DIR/www/big.bin
log "生成 ${BIG_FILE_MB}MB 随机文件"
head -c $((BIG_FILE_MB * 1048576)) /dev/urandom > "$BIG"

render_nginx_conf "$PASS1"
render_client_conf "$RUN_DIR/client1.json" "$PASS1" "$PORT_MIERU"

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
require_port_owned_by "目标HTTP" "$PORT_HTTP" "$HTTP_PID"
curl -sf --max-time 5 "http://127.0.0.1:$PORT_HTTP/known.txt" > /dev/null \
    || die "HTTP 目标直连校验失败"
ok "本地目标 HTTP 就绪（127.0.0.1:$PORT_HTTP）"

# ---------------- 步骤 3：nginx + 模块 ----------------

nginx_ctl >> "$LOG_DIR/nginx-start.log" 2>&1 || die "nginx 启动失败"
wait_listen "$PORT_MIERU" 5 || die "nginx 未监听 $PORT_MIERU"
NGINX_MASTER_PID=$(cat "$RUN_DIR/nginx.pid")
require_port_owned_by "nginx(mieru)" "$PORT_MIERU" "$NGINX_MASTER_PID" \
    $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null)
ok "nginx 已启动（单 worker，mieru 监听 127.0.0.1:$PORT_MIERU）"

# ---------------- 步骤 4：官方客户端（正确密码） ----------------

client_start_checked "$RUN_DIR/client1.json" "$LOG_DIR/client1.log" "官方客户端"
ok "官方客户端已启动（socks5://127.0.0.1:$PORT_SOCKS5，pid:$CLIENT_PIDS）"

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
# 零字节断言基于服务端端口真实应用载荷（Important 2）：
#   客户端经计数 relay 转发到 nginx，relay 逐方向累计应用字节。
#   c2s > 0 ⇒ 客户端的尝试真实到达服务端端口（排除"根本没连上"的假阴性）；
#   s2c = 0 ⇒ 服务端零应用载荷（真黑洞；curl 空 body 可能是合法 SOCKS
#   失败响应/客户端异常等多种原因，无法证明服务端静默）。

client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1.log"
wait_port_free "$PORT_SOCKS5" 5 || die "client1 停止后 socks5 端口未释放"
curl -sf --max-time 5 "http://127.0.0.1:$PORT_HTTP/known.txt" > /dev/null  # 冲刷 http.log 管线
sleep 0.5
http_lines_before=$(wc -l < "$LOG_DIR/http.log")
relay_start "$RUN_DIR/relay-bad-counts.json"
render_client_conf "$RUN_DIR/client_bad.json" "$PASS_WRONG" "$PORT_RELAY"
client_start_checked "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log" "错误密码客户端"
rc=0; curl -sS --max-time 12 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/out-bad.txt" 2> /dev/null || rc=$?
assert_exit "错误密码客户端请求失败（黑洞）" 1 "$rc"
if [ ! -s "$RUN_DIR/out-bad.txt" ]; then
    ok "错误密码：curl 零字节响应体（辅助信号）"
else
    bad "错误密码：竟收到响应体（$(stat -c %s "$RUN_DIR/out-bad.txt") 字节）"
fi
rm -f "$RUN_DIR/out-bad.txt"
client_stop "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log"
sleep 0.5
relay_stop
c2s=$(relay_count c2s)
s2c=$(relay_count s2c)
s2c_recv=$(relay_count s2c_recv)
conns=$(relay_count conns)
flagged=$(relay_flagged_events)
if [ "${c2s:-0}" -gt 0 ]; then
    ok "错误密码：客户端尝试真实到达服务端（relay 实测 c2s=$c2s 字节 / $conns 连接）"
else
    bad "错误密码：relay 未见任何客户端→服务端字节（c2s=0），黑洞结论不成立"
fi
# 黑洞断言以 s2c_recv==0 为准（Major 1，修复轮 3）：服务端未下发任何字节，
# 而非仅"没有完整 sendall 成功"（服务端数据可能已 recv 但转发失败漏计）。
if [ "${s2c_recv:-1}" -eq 0 ]; then
    ok "错误密码：服务端零应用载荷（relay 实测 s2c_recv=0 / forwarded s2c=$s2c，真黑洞；非eof事件: $flagged）"
else
    bad "错误密码：服务端竟下发 $s2c_recv 字节应用载荷（forwarded $s2c）；非eof事件: $flagged"
fi
http_lines_after=$(wc -l < "$LOG_DIR/http.log")
if [ "$http_lines_after" = "$http_lines_before" ]; then
    ok "错误密码：目标 HTTP 零新请求（未发生上游拨号）"
else
    bad "错误密码：目标 HTTP 新增 $((http_lines_after - http_lines_before)) 条请求"
fi
require_port_owned_by "nginx(mieru)" "$PORT_MIERU" "$NGINX_MASTER_PID" \
    $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null)

# ---------------- 步骤 5e：畸形数据黑洞 ----------------
# raw_probe 直接充当服务端的 TCP 对端，字节计数即服务端真实应用载荷；
# 显式区分 eof/reset（静默断开）与 timeout（服务端挂起连接 → FAIL）。
# 不再使用 `head | timeout N nc | wc -c`：管道退出码来自 wc（无 pipefail），
# 且无法区分 EOF 与超时（Important 2）。

head -c 2048 /dev/urandom > "$RUN_DIR/garbage.bin"
# 外层 timeout 20s 兜底（Major 2）：探测内部已有绝对期限（8s monotonic
# deadline + 5s connect + max-bytes 上限），rc=124 只可能是进程级挂死，
# 判 FAIL 而非静默通过。
rc=0
probe_out=$(timeout 20 python3 "$SCRIPT_DIR/raw_probe.py" --host 127.0.0.1 \
    --port "$PORT_MIERU" --send-file "$RUN_DIR/garbage.bin" \
    --read-timeout 8 --max-bytes 1048576) || rc=$?
if [ "$rc" -eq 124 ]; then
    bad "畸形数据：探测整体挂起超 20s（外层兜底触发），服务端既未响应也未断开"
elif [ "$rc" -ne 0 ]; then
    die "畸形数据探测自身失败（rc=$rc，连接/发送/接收错误）"
else
    log "畸形探测结果：$probe_out"
    outcome=$(printf '%s' "$probe_out" | grep -oE 'outcome=[a-z]+' | cut -d= -f2)
    nbytes=$(printf '%s' "$probe_out" | grep -oE 'bytes=[0-9]+' | cut -d= -f2)
    if [ "$nbytes" = "0" ] && { [ "$outcome" = "eof" ] || [ "$outcome" = "reset" ]; }; then
        ok "畸形数据：零字节响应，连接被静默关闭（$outcome，非超时）"
    else
        bad "畸形数据：outcome=$outcome bytes=$nbytes（要求 eof/reset 且零字节；timeout/maxbytes 表示非静默断开）"
    fi
fi
require_port_owned_by "nginx(mieru)" "$PORT_MIERU" "$NGINX_MASTER_PID" \
    $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null)

# ---------------- 步骤 6：nginx 日志无异常 ----------------

if grep -qE "\[(emerg|alert|crit|error)\]|exited on signal" "$RUN_DIR/nginx-error.log"; then
    bad "nginx error_log 存在异常："
    grep -E "\[(emerg|alert|crit|error)\]|exited on signal" "$RUN_DIR/nginx-error.log" | head -5
else
    ok "nginx error_log 无 emerg/alert/crit/error"
fi

# ---------------- 步骤 7：reload 换密码 ----------------
# worker 权威清单（Major 5，修复轮 3）：不再依赖信号前一次 pgrep 快照——
# 快照后旧 worker 退出并被重新 fork 的新 worker 不在集合内，退出状态会被
# 漏核。改为三重保障：
#   ① error_log 的 "start worker process <pid>" 是 worker 诞生的权威记录，
#      以 reload 边界行号划分旧/新两代（短命 worker 也不会漏）；
#   ② 信号前后持续 pgrep 收集取并集，覆盖日志尚未落盘的尾巴；
#   ③ 存活性以 /proc/exe 比对（pid_is_nginx），防 PID 复用假存活。
# 最终逐一核对所有出现过且应退出的 worker 的 "exited with code 0"。

RELOAD_BOUNDARY=$(wc -l < "$RUN_DIR/nginx-error.log")
# 日志边界绑定 inode + 字节偏移（Major 4）：边界后若 inode 变化（轮转）
# 或字节偏移缩小（截断）直接判 FAIL——权威清单失效。
RELOAD_LOG_META=$(log_inode_size)
RELOAD_BOUNDARY_INODE=${RELOAD_LOG_META%% *}
RELOAD_BOUNDARY_BYTES=${RELOAD_LOG_META##* }
OLD_WORKERS=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
OLD_WORKERS=${OLD_WORKERS% }
if [ -z "$OLD_WORKERS" ]; then
    bad "reload 前未找到 worker（master=$NGINX_MASTER_PID 无子进程）"
else
    # 钉住旧 worker 的 starttime（Major 4）：后续 pid_is_nginx 复核防 PID 复用假存活。
    for w in $OLD_WORKERS; do record_worker_st "$w" || true; done
    log "reload 前记录 worker：$OLD_WORKERS（日志边界行 $RELOAD_BOUNDARY inode=$RELOAD_BOUNDARY_INODE bytes=$RELOAD_BOUNDARY_BYTES）"
fi

render_nginx_conf "$PASS2"
nginx_ctl -s reload >> "$LOG_DIR/nginx-reload.log" 2>&1 || bad "nginx -s reload 发送失败"

# 信号后持续收集并集 + 等旧代退出（exe + starttime 核对防 PID 复用假存活）。
SEEN_WORKERS=" $OLD_WORKERS "
old_gone=0
for i in $(seq 1 50); do
    for w in $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null); do
        case "$SEEN_WORKERS" in
            *" $w "*) ;;
            *) SEEN_WORKERS="$SEEN_WORKERS$w " ;;
        esac
        record_worker_st "$w" || true  # 新见到的 worker 也钉住 starttime
    done
    gone=1
    for w in $OLD_WORKERS; do
        if pid_is_nginx "$w"; then gone=0; break; fi
    done
    [ "$gone" -eq 1 ] && { old_gone=1; break; }
    sleep 0.2
done
sleep 0.5  # 等日志落盘/并集收尾
for w in $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null); do
    case "$SEEN_WORKERS" in
        *" $w "*) ;;
        *) SEEN_WORKERS="$SEEN_WORKERS$w " ;;
    esac
    record_worker_st "$w" || true
done
CUR_WORKERS=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')

if [ "$old_gone" -eq 1 ]; then
    ok "reload：旧 worker（$OLD_WORKERS）全部退出"
else
    bad "reload：旧 worker（$OLD_WORKERS）10s 内未全部退出"
fi
# 按权威清单再补等有界时间，确保旧代全退出后再审计日志。
for i in $(seq 1 25); do
    alldead=1
    for w in $OLD_WORKERS; do
        if pid_is_nginx "$w"; then alldead=0; break; fi
    done
    [ "$alldead" -eq 1 ] && break
    sleep 0.2
done

# 日志完整性（Major 4）：边界后未轮转/截断，否则权威清单失效。
check_log_integrity "reload日志完整性" "$RELOAD_BOUNDARY_INODE" "$RELOAD_BOUNDARY_BYTES" || true

# 退出码逐实例核验（Major 4，修复轮 4）：按"诞生日志行号+PID"保留实例，
# 关联各自退出记录——sort -u 按 PID 去重会丢失 PID 复用实例（worker A
# 退出后 PID 被新 worker B 复用，grep 只命中 A 的 code 0，B 的坏码被隐藏）。
# 旧代 worker（pgrep 发现的）作为 --alive 断言"已不存活"（starttime 复核
# 防 PID 复用假存活），并 --must-include 确保日志有对应诞生记录。
reload_alive_args=""
reload_include_args=""
for w in $OLD_WORKERS; do
    st=${WORKER_ST[$w]:-}
    [ -n "$st" ] && reload_alive_args="$reload_alive_args --alive $w:$st"
    reload_include_args="$reload_include_args --must-include $w"
done
log "reload 旧代 worker 审计（born-in 1:$RELOAD_BOUNDARY，逐实例退出码）"
reload_audit=$(python3 "$SCRIPT_DIR/worker_audit.py" --log "$RUN_DIR/nginx-error.log"     --born-in "1:$RELOAD_BOUNDARY" --require-exit     $reload_alive_args $reload_include_args 2>&1) || true
printf '%s\n' "$reload_audit" | sed 's/^/[e2e]   worker_audit: /'
reload_audit_summary=$(printf '%s' "$reload_audit" | grep -oE 'summary PASS=[0-9]+ FAIL=[0-9]+')
reload_fail=$(printf '%s' "$reload_audit_summary" | grep -oE 'FAIL=[0-9]+' | cut -d= -f2)
if [ "${reload_fail:-1}" -eq 0 ]; then
    ok "reload：旧代 worker 逐实例退出码核验通过（$reload_audit_summary）"
else
    bad "reload：旧代 worker 逐实例退出码核验失败（$reload_audit_summary）"
fi

if ss -tlnH "sport = :$PORT_MIERU" | grep -q . && pid_is_nginx "$NGINX_MASTER_PID"; then
    ok "reload 后 master 存活且监听正常"
else
    bad "reload 后 nginx 异常"
fi
require_port_owned_by "nginx(mieru)-reload后" "$PORT_MIERU" "$NGINX_MASTER_PID" \
    $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null)

render_client_conf "$RUN_DIR/client2.json" "$PASS2" "$PORT_MIERU"
client_start_checked "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" "新密码客户端"
rc=0; curl -sS --max-time 15 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/out2.txt" 2> /dev/null || rc=$?
assert_exit "reload 后新密码可用" 0 "$rc"
cmp -s "$RUN_DIR/out2.txt" "$RUN_DIR/www/known.txt" \
    && ok "reload 后内容一致" || bad "reload 后内容不一致"
rm -f "$RUN_DIR/out2.txt"
client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log"
wait_port_free "$PORT_SOCKS5" 5 || die "client2 停止后 socks5 端口未释放"

# 旧密码：经计数 relay 验证真实远端尝试 + 零服务端载荷（Important 2）。
curl -sf --max-time 5 "http://127.0.0.1:$PORT_HTTP/known.txt" > /dev/null  # 冲刷 http.log 管线
sleep 0.5
http_lines_before=$(wc -l < "$LOG_DIR/http.log")
relay_start "$RUN_DIR/relay-old-counts.json"
render_client_conf "$RUN_DIR/client1-old.json" "$PASS1" "$PORT_RELAY"
client_start_checked "$RUN_DIR/client1-old.json" "$LOG_DIR/client1-old.log" "旧密码客户端"
rc=0; curl -sS --max-time 12 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
    "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/out-old.txt" 2> /dev/null || rc=$?
assert_exit "reload 后旧密码被黑洞" 1 "$rc"
if [ ! -s "$RUN_DIR/out-old.txt" ]; then
    ok "旧密码：curl 零字节响应体（辅助信号）"
else
    bad "旧密码：竟收到响应体（$(stat -c %s "$RUN_DIR/out-old.txt") 字节）"
fi
rm -f "$RUN_DIR/out-old.txt"
client_stop "$RUN_DIR/client1-old.json" "$LOG_DIR/client1-old.log"
sleep 0.5
relay_stop
c2s=$(relay_count c2s)
s2c=$(relay_count s2c)
s2c_recv=$(relay_count s2c_recv)
conns=$(relay_count conns)
flagged=$(relay_flagged_events)
if [ "${c2s:-0}" -gt 0 ]; then
    ok "旧密码：客户端尝试真实到达服务端（relay 实测 c2s=$c2s 字节 / $conns 连接）"
else
    bad "旧密码：relay 未见任何客户端→服务端字节（c2s=0），黑洞结论不成立"
fi
if [ "${s2c_recv:-1}" -eq 0 ]; then
    ok "旧密码：服务端零应用载荷（relay 实测 s2c_recv=0 / forwarded s2c=$s2c，真黑洞；非eof事件: $flagged）"
else
    bad "旧密码：服务端竟下发 $s2c_recv 字节应用载荷（forwarded $s2c）；非eof事件: $flagged"
fi
http_lines_after=$(wc -l < "$LOG_DIR/http.log")
if [ "$http_lines_after" = "$http_lines_before" ]; then
    ok "旧密码：目标 HTTP 零新请求（未发生上游拨号）"
else
    bad "旧密码：目标 HTTP 新增 $((http_lines_after - http_lines_before)) 条请求"
fi

# ---------------- 步骤 8：会话/连接无残留 ----------------

estab=$(ss -tnH state established "( dport = :$PORT_HTTP or sport = :$PORT_HTTP )" 2>/dev/null | wc -l)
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

# ---------------- 步骤 9：干净停止（Important 3 / Major 5） ----------------
# quit 是唯一验收通道：发送失败立即记 FAIL，不再回退 -s stop（stop 只用于
# trap 兜底）。worker 权威清单（Major 5）= pgrep 并集 ∪ reload 边界后日志
# 诞生的全部 worker（重生 worker 也在清单内），逐 PID 轮询退出（exe 核对
# 防 PID 复用）并逐个核对 error_log "exited with code 0"——退出码 1 仅
# notice 级，error/signal grep 捕获不到。

QUIT_WORKERS=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
# 钉住退出前存活 worker 的 starttime（Major 4）：后续 pid_is_nginx 复核防
# PID 复用假存活。
for w in $QUIT_WORKERS; do record_worker_st "$w" || true; done
# SIGQUIT 前读一次新代清单（快照）；master 退出、日志落稳后会再次解析至
# 最终 EOF 与清单取并集（Major 4：快照后短命 worker 漏核）。
# 定向修复轮 2（Bug 1 调用点忽略状态）：log_workers 返回 sed 非零状态时
# 命令替换会静默吞掉返回码（脚本只有 set -u，无 pipefail），空结果被
# 继续使用——worker 漏核。修复：显式检查返回码，失败即记 FAIL。
if ! GEN_AFTER_RELOAD_SNAP=$(log_workers $((RELOAD_BOUNDARY + 1)) ""); then
    bad "SIGQUIT 前 log_workers 读取失败（sed/日志错误），worker 清单可能不完整"
    GEN_AFTER_RELOAD_SNAP=""
fi
QUIT_ALL=$( { for w in $QUIT_WORKERS $GEN_AFTER_RELOAD_SNAP; do echo "$w"; done } | sort -u | tr '\n' ' ')
QUIT_ALL=${QUIT_ALL% }
if [ -z "$QUIT_ALL" ]; then
    bad "未能记录 worker PID（master=$NGINX_MASTER_PID 无子进程且日志无新代 worker）"
else
    log "停止前记录：master=$NGINX_MASTER_PID worker 权威清单:$QUIT_ALL"
fi

rc=0
nginx_ctl -s quit >> "$LOG_DIR/nginx-quit.log" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    bad "nginx -s quit 发送失败（rc=$rc）"
else
    ok "nginx -s quit 已受理"
fi

# 信号后持续收集并集（垂死 master 不应再 fork worker，但并集收集成本极低，
# 宁多勿漏）+ 等 master/worker 退出（exe + starttime 核对防 PID 复用假存活）。
master_gone=0
workers_gone=1
for i in $(seq 1 50); do
    for w in $(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null); do
        case " $QUIT_ALL " in
            *" $w "*) ;;
            *) QUIT_ALL="$QUIT_ALL $w" ;;
        esac
        record_worker_st "$w" || true
    done
    pid_is_nginx "$NGINX_MASTER_PID" || master_gone=1
    workers_gone=1
    for w in $QUIT_ALL; do
        if pid_is_nginx "$w"; then workers_gone=0; break; fi
    done
    [ "$master_gone" -eq 1 ] && [ "$workers_gone" -eq 1 ] && break
    sleep 0.2
done

# master 退出、日志落稳后再次解析至最终 EOF 与清单取并集（Major 4）：
# SIGQUIT 前的快照可能漏掉快照后诞生的短命 worker。补等日志落盘后重读。
# 定向修复轮 2（Bug 1 调用点忽略状态）：显式检查返回码，失败即记 FAIL。
sleep 0.5
if ! GEN_AFTER_RELOAD_FINAL=$(log_workers $((RELOAD_BOUNDARY + 1)) ""); then
    bad "master 退出后 log_workers 重读 EOF 失败（sed/日志错误），短命 worker 可能漏核"
    GEN_AFTER_RELOAD_FINAL=""
fi
for w in $GEN_AFTER_RELOAD_FINAL; do
    case " $QUIT_ALL " in
        *" $w "*) ;;
        *) QUIT_ALL="$QUIT_ALL $w" ;;
    esac
done

if [ "$master_gone" -eq 1 ]; then
    ok "nginx master 已退出"
else
    bad "nginx master 未在 10s 内退出"
fi
for w in $QUIT_ALL; do
    if pid_is_nginx "$w"; then
        bad "nginx worker（$w）未在 10s 内退出"
    else
        ok "nginx worker（$w）已退出"
    fi
done
if grep -q "SIGQUIT" "$RUN_DIR/nginx-error.log"; then
    ok "error_log 记录 SIGQUIT（优雅退出信号）"
else
    bad "error_log 未见 SIGQUIT 记录"
fi

# 日志完整性（Major 4）：边界后未轮转/截断。
check_log_integrity "quit日志完整性" "$RELOAD_BOUNDARY_INODE" "$RELOAD_BOUNDARY_BYTES" || true

# 退出码逐实例核验（Major 4，修复轮 4）：按"诞生日志行号+PID"保留实例，
# 关联各自退出记录——sort -u 按 PID 去重丢失 PID 复用实例。审计新代
# [boundary+1, EOF] 全部诞生实例，每例须 exit code 0；QUIT_ALL 中的 pgrep
# 发现 worker 作为 --must-include 确保日志有对应诞生记录；已钉住 starttime
# 的 worker 作为 --alive 断言"已不存活"。
quit_alive_args=""
quit_include_args=""
for w in $QUIT_ALL; do
    st=${WORKER_ST[$w]:-}
    [ -n "$st" ] && quit_alive_args="$quit_alive_args --alive $w:$st"
    quit_include_args="$quit_include_args --must-include $w"
done
log "quit 新代 worker 审计（born-in $((RELOAD_BOUNDARY + 1)):EOF，逐实例退出码）"
quit_audit=$(python3 "$SCRIPT_DIR/worker_audit.py" --log "$RUN_DIR/nginx-error.log" \
    --born-in "$((RELOAD_BOUNDARY + 1)):" --require-exit \
    $quit_alive_args $quit_include_args 2>&1) || true
printf '%s\n' "$quit_audit" | sed 's/^/[e2e]   worker_audit: /'
quit_audit_summary=$(printf '%s' "$quit_audit" | grep -oE 'summary PASS=[0-9]+ FAIL=[0-9]+')
quit_fail=$(printf '%s' "$quit_audit_summary" | grep -oE 'FAIL=[0-9]+' | cut -d= -f2)
if [ "${quit_fail:-1}" -eq 0 ]; then
    ok "quit：worker 逐实例退出码核验通过（$quit_audit_summary）"
else
    bad "quit：worker 逐实例退出码核验失败（$quit_audit_summary）"
fi

# 客户端进程残留检查：只核对本轮记录且身份已验证的 PID（Important 4 /
# Major 3）；僵尸不算存活。
leftover=0
for p in $CLIENT_PIDS; do
    pid_alive "$p" && leftover=$((leftover + 1))
done
if [ "$leftover" -eq 0 ]; then
    ok "mieru 客户端无残留（本轮记录 PID 均已退出）"
else
    bad "mieru 客户端残留 $leftover 个进程"
fi

# ---------------- 汇总 ----------------

log "PASS=$PASS FAIL=$FAIL（运行目录：$RUN_DIR）"
log "指纹：module sha256=$MODULE_SHA256 client ${client_vcs:-unknown}"
[ "$FAIL" -eq 0 ]
