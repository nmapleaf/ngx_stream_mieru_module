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
#   8. WORKERS=2 时追加共享防重放验收：真实首段录制、30 个异源端口
#      连接全拒、同 size reload 继承、64m→32m reload 清空、恢复 64m；
#      每次 reload 都沿用 worker 分代/退出码/身份核验纪律。
#   9. 无残留进程/连接；error_log 无异常
#  10. nginx -s quit 干净退出：轮询 master 与预记录 worker PID 均退出，
#      核对 error_log 中 SIGQUIT 与 worker "exited with code 0"；
#      -s stop 仅作失败后的 trap 清理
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
# 加固说明（修复轮 1，V2b.2 多 worker UDP 审查 M1-M6/m1-m3）：
#   - Gate 负例（M1/M5）：early/late/udp-no-reuseport 三个变体均由 renderer
#     强制 workers=2；断言统一为“非零且非 timeout（rc=124 排除）+ 完整
#     emerg 文案（含 [emerg] 与字面 '... udp reuseport'）”。workers=1
#     无 reuseport 的合法配置单独成例（阳性放行）。
#   - reload 继承双录制包（M2）：multiworker_udp.py 用包 A（同 tuple 阳性
#     对照）与包 B（异源继承证明）两个独立录制；reload 后先验包 B 异源
#     0B（zone 无继承则必非 0B），再验包 A 同 tuple 阳性；随后的 64m→32m
#     reload 触发 zone 重建，包 B 异源重放必须被接受（fresh-zone 红面，
#     证明 0B 断言确有判别力）。
#   - 探针进程闭环（M3）：multiworker_udp.py 以 setsid 独立进程组 spawn，
#     记录 pid+pgid+starttime 身份；所有失败出口经 multiudp_stop 有界
#     停止回收（含 codec 子进程），cleanup trap 同路兑底。
#   - 严格 JSON 校验（M4）：multiudp.json 交由 validate_multiudp.py 校验
#     事件 schema、数字类型/范围、worker 关系与字节结果；负例由其
#     --self-test 证明（selfcheck 接入）。
#   - 迁移采样独立实现（M6）：multiworker_udp.migration_sampling 有界
#     16 次、按实际落点分支，“全同 worker → SKIP+warning”路径由
#     test_multiudp_logic.py 注入落点验证可达。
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
#   WORKERS=1    nginx worker 数；WORKERS=2 时启用共享防重放/reload 场景
#   REPLAY_SHM_SIZE=64m  初始/常规 reload 的共享防重放 zone 大小
#   BIG_FILE_MB=100  CONCURRENCY=50
#   E2E_SKIP_BIG_FILE=0  设为 1 跳过 100MB 大文件项（WORKERS=2 精简冒烟用）
#   KEEP_E2E=1   测试结束后不清理（保留进程与日志供排查）
#   默认基线通过后追加 quota-TCP/quota-UDP/egress/global 四个独立 nginx 运行，
#   每组端口分别为基线端口 +100/+200/+300/+400；全部端口须可用。
#   随后追加 LE UDP/TCP 独立场景（+500/+600），E2E_LE_SCENARIO=UDP|TCP 可单跑。
#   LE 为 LOW_ENTROPY_MODE_32；当前 nginx 只启用 LE 接收，因此 wire 断言
#   C2S DATA=10、S2C DATA=7（服务端 LE 发送配置另批实现）。录制仅用于小文件，
#   100MB LE UDP 负载走直连；UDP/LE UDP 大文件期限分别 600/900 秒。
#   E2E_SKIP_BIG_FILE 同时控制普通 TCP/UDP 与 LE UDP 大文件，UDP 并发始终运行。
#   E2E_V2C_SCENARIO 可单独选择上述场景（排查用，不替代默认全量验收）。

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
WORKERS=${WORKERS:-1}
REPLAY_SHM_SIZE=${REPLAY_SHM_SIZE:-64m}
BIG_FILE_MB=${BIG_FILE_MB:-100}
CONCURRENCY=${CONCURRENCY:-50}
E2E_SKIP_BIG_FILE=${E2E_SKIP_BIG_FILE:-0}
KEEP_E2E=${KEEP_E2E:-0}
# Internal isolated runs reuse the same process ownership and reload machinery.
V2C_SCENARIO=${E2E_V2C_SCENARIO:-}
case "$V2C_SCENARIO" in
    ''|quota-TCP|quota-UDP|egress|global) ;;
    *) printf 'invalid E2E_V2C_SCENARIO\n' >&2; exit 2 ;;
esac
LE_SCENARIO=${E2E_LE_SCENARIO:-}
case "$LE_SCENARIO" in ''|TCP|UDP) ;; *) printf 'invalid E2E_LE_SCENARIO\n' >&2; exit 2 ;; esac
[ -z "$LE_SCENARIO" ] || [ -z "$V2C_SCENARIO" ] || { printf 'conflicting scenarios\n' >&2; exit 2; }
source "$SCRIPT_DIR/low_entropy.sh"
REPLAY_DUMP_BYTES=1400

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
NGINX_GENERATION_START=1
RELOAD_BOUNDARY=""
RELOAD_BOUNDARY_INODE=""
RELOAD_BOUNDARY_BYTES=""
REPLAY_PROBE_OUT=""
MULTIUDP_PID=""              # 多 worker UDP 探针（本脚本直接子进程）
MULTIUDP_PGID=""             # 探针独立进程组（探针与 codec 子进程同组，M3）
MULTIUDP_ST=""               # 探针 starttime 身份（防 PID 复用，M3）

# Shared bounded retry wrapper; selfcheck invokes the same implementation.
source "$SCRIPT_DIR/worker_distribution_retry.sh"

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

render_nginx_conf() { # <password> [workers] [replay-shm-size]
    python3 "$SCRIPT_DIR/render_conf.py" nginx --module "$MODULE_SO" \
        --run "$RUN_DIR" --port "$PORT_MIERU" --user "$MIERU_USER" \
        --password "$1" --workers "${2:-$WORKERS}" \
        --replay-size "${3:-$REPLAY_SHM_SIZE}" --scenario "$V2C_SCENARIO" --udp > "$RUN_DIR/nginx.conf" \
        || die "nginx configuration rendering failed"
}

render_client_conf() { # <out> <password> <server_port> [TCP|UDP] [user] [LE mode]
    python3 "$SCRIPT_DIR/render_conf.py" client --port "$3" \
        --socks "$PORT_SOCKS5" --rpc "$PORT_RPC" --user "${5:-$MIERU_USER}" \
        --password "$2" --workers "$WORKERS" --protocol "${4:-TCP}" \
        --low-entropy "${6:-}" > "$1" \
        || die "client configuration rendering failed"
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

# /proc/<pid>/stat 剥掉 "pid (comm) " 后第 3 字段即 pgrp：setsid 后探针的
# pgid 即自身 pid；读取失败说明 spawn 形态异常（如 setsid fork），直接拒绝。
proc_pgid() { # <pid>
    local stat
    stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
    stat=${stat##*) }
    echo "$stat" | awk '{print $3}'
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

relay_start() { # <counts-file> [dump-file] [dump-bytes]
    RELAY_COUNTS=$1
    local dump_file=${2:-} dump_bytes=${3:-$REPLAY_DUMP_BYTES}
    local dump_args=()
    rm -f "$RELAY_COUNTS"
    if [ -n "$dump_file" ]; then
        rm -f "$dump_file"
        dump_args=(--dump-first-bytes "$dump_file" "$dump_bytes")
    fi
    nohup python3 "$SCRIPT_DIR/tcp_relay.py" \
        --listen "127.0.0.1:$PORT_RELAY" --target "127.0.0.1:$PORT_MIERU" \
        --counts-file "$RELAY_COUNTS" "${dump_args[@]}" --drain-timeout 7 \
        >> "$LOG_DIR/relay.log" 2>&1 &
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

# ---- 多 worker UDP 探针生命周期（M3，修复轮 1） ----
# 探针自身所有等待/收发均有内部期限，但失败出口必须回收它及其在飞的
# codec 子进程：探针以 setsid 独立进程组 spawn，探针与 codec 子进程同组；
# 有界组停止（先 TERM 后 KILL，均带僵尸安全的有界轮询），leader 已退出
# 时只按 spawn 记录的 codec PID+starttime 与固定 exe 经 pidfd 回收，
# 不按已失效的数字 PGID 枚举；无身份记录或核对失败绝不裸杀。
multiudp_stop() {
    [ -n "$MULTIUDP_PGID" ] || return 0
    local i m st extra rc failed=0
    if pid_alive "$MULTIUDP_PID"; then
        st=$(proc_starttime "$MULTIUDP_PID") || st=""
        if [ -n "$MULTIUDP_ST" ] && [ "$st" != "$MULTIUDP_ST" ]; then
            log "multiudp：探针 PID $MULTIUDP_PID 身份已变（疑似 PID 复用），放弃组回收"
            MULTIUDP_PGID=""; MULTIUDP_PID=""; MULTIUDP_ST=""
            return 0
        fi
        kill -TERM "-$MULTIUDP_PGID" 2>/dev/null || true
        for i in $(seq 1 50); do
            pid_alive "$MULTIUDP_PID" || break
            sleep 0.1
        done
        if pid_alive "$MULTIUDP_PID"; then
            kill -KILL "-$MULTIUDP_PGID" 2>/dev/null || true
            for i in $(seq 1 30); do
                pid_alive "$MULTIUDP_PID" || break
                sleep 0.1
            done
            pid_alive "$MULTIUDP_PID" \
                && bad "multi-worker UDP 探针 SIGKILL 后 3s 仍未退出"
        fi
    fi
    wait "$MULTIUDP_PID" 2>/dev/null || true
    # leader 退出后 PGID 不再证明归属。仅使用 spawn 身份三元组，
    # pidfd 同时封闭核对与发信号间的 PID 复用窗口。
    if [ -f "$RUN_DIR/multiudp.codec" ]; then
        while read -r m st extra; do
            if [[ ! "$m" =~ ^[1-9][0-9]*$ || ! "$st" =~ ^[0-9]+$ || -n "$extra" ]]; then
                log "multiudp：codec 身份记录无效，跳过 [$m $st $extra]"
                continue
            fi
            rc=0
            python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$m" --starttime "$st" \
                --exe "$REPO_ROOT/tests/bin/udp_codec" --sig KILL > /dev/null 2>&1 || rc=$?
            case "$rc" in
                0) ;;
                4) continue ;;  # 已退出
                3) log "multiudp：codec PID $m 身份已变，跳过 kill"; continue ;;
                *) bad "multiudp：pidfd_sig 内部错误（pid=$m rc=$rc）"
                   failed=1; continue ;;
            esac
            for i in $(seq 1 30); do
                pid_alive "$m" || break
                sleep 0.1
            done
            if pid_alive "$m"; then
                bad "multiudp：codec PID $m SIGKILL 后 3s 仍未退出"
                failed=1
            fi
        done < "$RUN_DIR/multiudp.codec"
    else
        log "multiudp：codec 身份文件缺失，跳过遗留进程回收"
    fi
    MULTIUDP_PGID=""; MULTIUDP_PID=""; MULTIUDP_ST=""
    return "$failed"
}

# 有界等待探针落盘指定 ready 文件；探针中途死亡或超时都返回非零，
# 由调用方 multiudp_fail 统一回收并终止。
multiudp_wait_ready() { # <ready-file> <timeout_sec> <phase>
    local file=$1 tmo=$2 phase=$3 i
    for i in $(seq 1 $((tmo * 10))); do
        [ -f "$file" ] && return 0
        if ! pid_alive "$MULTIUDP_PID"; then
            bad "multi-worker UDP 探针在 $phase 阶段退出"
            return 1
        fi
        sleep 0.1
    done
    bad "multi-worker UDP $phase 阶段未在 ${tmo}s 内就绪"
    return 1
}

# 有界等待探针自然退出并收割；超时则回收并返回 124。返回探针退出码。
multiudp_wait_done() { # <timeout_sec>
    local tmo=$1 i rc=0
    for i in $(seq 1 $((tmo * 10))); do
        pid_alive "$MULTIUDP_PID" || break
        sleep 0.1
    done
    if pid_alive "$MULTIUDP_PID"; then
        bad "multi-worker UDP 探针未在 ${tmo}s 内退出，已回收"
        multiudp_stop
        return 124
    fi
    rc=0
    # 非零自然退出仍保留身份，先回收整个进程组（leader 可能已退出，
    # 但 codec 仍在组内），再 wait/清身份；成功退出也统一经过回收。
    wait "$MULTIUDP_PID" 2>/dev/null || rc=$?
    if [ "$rc" -ne 0 ]; then
        multiudp_stop
        return "$rc"
    fi
    multiudp_stop
    return 0
}

# 所有探针相关失败出口的统一兑底：先有界回收（含 codec 子进程），再终止。
multiudp_fail() { # <message>
    multiudp_stop
    die "$1；见 $LOG_DIR/multiudp.log"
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
    client_stop "$RUN_DIR/client-udp.json" "$LOG_DIR/client-udp.log" 2>/dev/null
    client_stop "$RUN_DIR/client1.json" "$LOG_DIR/client1.log" 2>/dev/null
    client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" 2>/dev/null
    client_stop "$RUN_DIR/client_bad.json" "$LOG_DIR/client_bad.log" 2>/dev/null
    client_stop "$RUN_DIR/client1-old.json" "$LOG_DIR/client1-old.log" 2>/dev/null
    client_stop "$RUN_DIR/client-replay.json" "$LOG_DIR/client-replay.log" 2>/dev/null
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
    multiudp_stop
    le_relay_stop || log "cleanup: LE relay cleanup failed"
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
case "$WORKERS" in
    ''|*[!0-9]*|0) die "WORKERS 必须为正整数（got $WORKERS）" ;;
esac
case "$E2E_SKIP_BIG_FILE" in
    0|1) ;;
    *) die "E2E_SKIP_BIG_FILE 必须为 0 或 1（got $E2E_SKIP_BIG_FILE）" ;;
esac
if [ "$WORKERS" -eq 2 ] && [ "$REPLAY_SHM_SIZE" != "64m" ]; then
    die "WORKERS=2 防重放语义场景要求 REPLAY_SHM_SIZE=64m（got $REPLAY_SHM_SIZE）"
fi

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
# 已有同 PID 记录若不再匹配当前实例，拒绝静默覆盖；调用者必须把失败
# 纳入 FAIL 并重新取得稳定快照。
record_worker_st() { # <pid>
    local st
    if [ -n "${WORKER_ST[$1]:-}" ]; then
        pid_instance_is_nginx "$1" "${WORKER_ST[$1]}"
        return $?
    fi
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

# 钉住一个具体 nginx 进程实例；PID 被复用后 starttime 不同即视为旧实例
# 已退出。多次 reload 的旧代等待不能只依赖按 PID 键控的全局快照。
pid_instance_is_nginx() { # <pid> <starttime>
    local exe
    exe=$(readlink "/proc/$1/exe" 2>/dev/null) || return 1
    { [ "$exe" = "$NGINX_BIN_PHYS" ] || [ "$exe" = "$NGINX_BIN_PHYS (deleted)" ]; } \
        || return 1
    [ "$(proc_starttime "$1")" = "$2" ]
}

# 原子化读取当前 nginx 实例身份：starttime 前后两读一致且 exe 匹配本轮
# nginx，才返回 pid:starttime。reload 期间可同时保留同 PID 的多个实例，
# 不受 WORKER_ST 这个“当前实例快照”按 PID 唯一键的限制。
lock_nginx_instance() { # <pid>
    local pid=$1 st1 st2 exe
    st1=$(proc_starttime "$pid") || return 1
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || return 1
    { [ "$exe" = "$NGINX_BIN_PHYS" ] || [ "$exe" = "$NGINX_BIN_PHYS (deleted)" ]; } \
        || return 1
    st2=$(proc_starttime "$pid") || return 1
    [ "$st1" = "$st2" ] || return 1
    printf '%s:%s\n' "$pid" "$st1"
}

# replay_probe 内层使用 monotonic 绝对期限与严格 max-bytes；这里再加进程级
# timeout 兜底。rc=124 是探测器挂死，必须记 FAIL，绝不折算成零字节。
run_replay_probe() { # <name> <dump-file>
    local name=$1 dump_file=$2 rc=0 recv source
    REPLAY_PROBE_OUT=""
    REPLAY_PROBE_OUT=$(timeout 20 python3 "$SCRIPT_DIR/replay_probe.py" \
        --host 127.0.0.1 --port "$PORT_MIERU" --dump-file "$dump_file" \
        --read-timeout 3 --max-bytes 1048576) || rc=$?
    if [ "$rc" -eq 124 ]; then
        bad "$name：replay_probe 整体挂起超 20s（外层兜底触发）"
        return 1
    fi
    if [ "$rc" -ne 0 ]; then
        bad "$name：replay_probe 自身失败（rc=$rc）"
        return 1
    fi
    recv=$(printf '%s' "$REPLAY_PROBE_OUT" | grep -oE 'RECV_BYTES=[0-9]+' | cut -d= -f2)
    source=$(printf '%s' "$REPLAY_PROBE_OUT" | grep -oE 'SOURCE_PORT=[0-9]+' | cut -d= -f2)
    if [ -z "$recv" ] || [ -z "$source" ]; then
        bad "$name：replay_probe 输出格式无效（$REPLAY_PROBE_OUT）"
        return 1
    fi
    case "$recv" in
        *[!0-9]*) bad "$name：RECV_BYTES 非十进制（$REPLAY_PROBE_OUT）"; return 1 ;;
    esac
    case "$source" in
        *[!0-9]*) bad "$name：SOURCE_PORT 非十进制（$REPLAY_PROBE_OUT）"; return 1 ;;
    esac
    if [ "$source" -lt 1 ] || [ "$source" -gt 65535 ]; then
        bad "$name：SOURCE_PORT 超出 TCP 端口范围（$REPLAY_PROBE_OUT）"
        return 1
    fi
    log "$name：$REPLAY_PROBE_OUT"
    return 0
}

# Reload 返回前的严格闭环（R5）：
#   1. 发送 HUP 后有界等待 master 权威的 "SIGHUP received" + plural
#      "start worker processes"，以 batch marker 划分新旧代；
#   2. 信号前后每次 pgrep 观察到的 worker 都立即锁定 pid/starttime/exe；
#   3. 每个 observed 实例要么有 post-batch birth（新代），要么归旧代并
#      等待退出、要求 code 0；
#   4. 返回前取得两个连续相同的稳定快照，恰有 WORKERS 个 worker，全部
#      有 post-batch birth、身份锁定成功，且与旧实例集合不相交。
# 只有该 helper 返回后，调用点才允许运行 replay probe。
reload_nginx_checked() { # <name> <password> <replay-shm-size>
    local name=$1 password=$2 replay_size=$3
    local fail_before=$FAIL signal_line meta inode bytes boundary_out hup_line batch_line
    local observed_instances="" pre_workers="" pair pid st i
    local cur_workers cur_instances new_workers new_instances stable_instances=""
    local snapshot_ok=0 stable_rounds=0 old_instances=""
    local new_birth_pids new_birth_count new_birth_audit new_birth_instance_count
    local pair_count old_gone=0 gone observed_count classified_count
    local audit_alive_args="" audit_include_args="" audit audit_summary audit_fail audit_rc
    local current_count assigned identity_failed final_workers final_instances
    local final_birth_pids final_birth_audit final_birth_count final_birth_instance_count

    signal_line=$(wc -l < "$RUN_DIR/nginx-error.log")
    meta=$(log_inode_size)
    inode=${meta%% *}
    bytes=${meta##* }

    # 每次观察都立即锁定具体实例；同 PID 不同 starttime 作为两个实例保留。
    observe_reload_workers() { # <space-separated-pids>
        local observed_pid observed_pair known_pair known_pid known_st
        local seen_pid known_current
        for observed_pid in $1; do
            seen_pid=0
            known_current=0
            for known_pair in $observed_instances; do
                known_pid=${known_pair%%:*}
                [ "$known_pid" = "$observed_pid" ] || continue
                seen_pid=1
                known_st=${known_pair#*:}
                if pid_instance_is_nginx "$known_pid" "$known_st"; then
                    known_current=1
                    break
                fi
            done
            # 该数值 PID 当前仍是已经锁定的同一实例，无需重复读取 /proc。
            [ "$known_current" -eq 1 ] && continue

            if ! observed_pair=$(lock_nginx_instance "$observed_pid"); then
                if pgrep -P "$NGINX_MASTER_PID" 2>/dev/null \
                    | grep -qx "$observed_pid"; then
                    bad "$name：worker $observed_pid 持续可见但无法锁定 pid/starttime/exe"
                    identity_failed=1
                elif [ "$seen_pid" -eq 0 ]; then
                    # 首次 pgrep 后就在锁定前消失，没有实例 identity，不能
                    # 只靠数值 PID 猜测归宿。
                    bad "$name：首次观察 worker $observed_pid 后在身份锁定前消失"
                    identity_failed=1
                else
                    log "$name：已锁定实例 pid=$observed_pid 在重复观察时退出"
                fi
                continue
            fi
            case " $observed_instances " in
                *" $observed_pair "*) ;;
                *) observed_instances="$observed_instances $observed_pair" ;;
            esac
        done
    }

    pre_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
    pre_workers=${pre_workers% }
    identity_failed=0
    observe_reload_workers "$pre_workers"
    if [ -z "$pre_workers" ]; then
        bad "$name：reload 前未找到 worker（master=$NGINX_MASTER_PID 无子进程）"
    fi
    log "$name：发送 HUP 前 worker=$pre_workers（搜索起点行 $signal_line inode=$inode bytes=$bytes）"

    render_nginx_conf "$password" "$WORKERS" "$replay_size"
    if ! nginx_ctl -s reload >> "$LOG_DIR/nginx-reload.log" 2>&1; then
        bad "$name：nginx -s reload 发送失败"
        return 1
    fi

    # 等 master 实际处理 HUP 以及新代 plural batch marker。等待期间仍持续
    # 锁定实例；最终代际归类由 birth 日志相对 batch marker 的行号决定，
    # 因而不受 master 日志对读取方的可见性延迟影响。
    boundary_out=""
    for i in $(seq 1 50); do
        boundary_out=$(python3 "$SCRIPT_DIR/worker_audit.py" \
            --log "$RUN_DIR/nginx-error.log" --master-pid "$NGINX_MASTER_PID" \
            --reload-boundary-after "$signal_line" 2>/dev/null) && {
                cur_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
                cur_workers=${cur_workers% }
                observe_reload_workers "$cur_workers"
                break
            }
        cur_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
        cur_workers=${cur_workers% }
        observe_reload_workers "$cur_workers"
        sleep 0.2
    done
    if [ -z "$boundary_out" ]; then
        bad "$name：10s 内未见 master HUP + start worker processes 权威标记"
        return 1
    fi
    hup_line=$(printf '%s' "$boundary_out" | grep -oE 'hup_line=[0-9]+' | cut -d= -f2)
    batch_line=$(printf '%s' "$boundary_out" | grep -oE 'batch_line=[0-9]+' | cut -d= -f2)
    if [ -z "$hup_line" ] || [ -z "$batch_line" ] || [ "$batch_line" -le "$hup_line" ]; then
        bad "$name：reload 权威边界输出无效（$boundary_out）"
        return 1
    fi
    check_log_integrity "$name 权威边界日志完整性" "$inode" "$bytes" || true
    log "$name：master 权威边界 hup_line=$hup_line batch_line=$batch_line"

    # 等当前快照连续两轮稳定且其中每个实例都身份锁定；同时持续收集并集。
    # 稳定快照仍须在分类后通过 post-batch birth 与 old-set 不相交校验。
    for i in $(seq 1 50); do
        cur_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
        cur_workers=${cur_workers% }
        observe_reload_workers "$cur_workers"
        cur_instances=""
        snapshot_ok=1
        for pid in $cur_workers; do
            if ! pair=$(lock_nginx_instance "$pid"); then
                # pgrep→/proc 之间退出说明本轮快照不稳定；重取快照。若 PID
                # 持续可见却锁不住，observe_reload_workers 已记 FAIL。
                snapshot_ok=0
                continue
            fi
            cur_instances="$cur_instances $pair"
        done
        pair_count=$(printf '%s\n' $cur_instances | sed '/^$/d' | wc -l)
        if [ "$pair_count" -ne "$WORKERS" ]; then snapshot_ok=0; fi
        if [ "$snapshot_ok" -eq 1 ] && [ "$cur_instances" = "$stable_instances" ]; then
            stable_rounds=$((stable_rounds + 1))
        elif [ "$snapshot_ok" -eq 1 ]; then
            stable_instances=$cur_instances
            stable_rounds=1
        else
            stable_instances=""
            stable_rounds=0
        fi
        [ "$stable_rounds" -ge 2 ] && break
        sleep 0.2
    done
    if [ "$stable_rounds" -lt 2 ]; then
        bad "$name：未取得连续两轮相同且恰含 $WORKERS 个已锁定 worker 的稳定快照"
    fi

    new_birth_pids=$(log_workers $((batch_line + 1)) "") || {
        bad "$name：读取 post-HUP birth 权威清单失败"
        new_birth_pids=""
    }
    new_birth_pids=$(printf '%s\n' "$new_birth_pids" | tr '\n' ' ')
    new_birth_pids=${new_birth_pids% }
    # 再取一次进程快照并立即锁定，闭合“第二个稳定快照 → 读取日志”窗口。
    # 此后出现的任何额外实例都会在旧代等待期间触发未归宿 FAIL。
    cur_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
    cur_workers=${cur_workers% }
    observe_reload_workers "$cur_workers"
    new_birth_count=$(printf '%s\n' $new_birth_pids | sed '/^$/d' | wc -l)
    new_birth_audit=$(python3 "$SCRIPT_DIR/worker_audit.py" \
        --log "$RUN_DIR/nginx-error.log" --born-in "$((batch_line + 1)):" 2>&1) || {
        bad "$name：读取 post-HUP birth 实例失败"
        new_birth_audit=""
    }
    new_birth_instance_count=$(printf '%s\n' "$new_birth_audit" | grep -c '^pid=')
    new_instances=""
    for pair in $observed_instances; do
        pid=${pair%%:*}
        assigned=0
        # 只有最终稳定 serving 集合中的具体实例，且其 PID 有权威的
        # post-batch birth，才归新代。所有过渡/退出实例一律归旧代审计；
        # 这也能在数值 PID 复用时按 (pid,starttime) 区分实例。
        case " $stable_instances " in
            *" $pair "*)
                case " $new_birth_pids " in
                    *" $pid "*)
                        new_instances="$new_instances $pair"
                        assigned=1
                        ;;
                esac
                ;;
        esac
        if [ "$assigned" -eq 0 ]; then
            old_instances="$old_instances $pair"
        fi
    done

    # 当前稳定实例必须逐个有 post-batch birth，且不得与旧实例集合相交。
    for pair in $stable_instances; do
        pid=${pair%%:*}
        case " $new_birth_pids " in
            *" $pid "*) ;;
            *) bad "$name：当前实例 $pair 无 post-HUP birth，拒绝完成 reload" ;;
        esac
        case " $old_instances " in
            *" $pair "*) bad "$name：当前实例 $pair 与旧实例集合相交" ;;
        esac
    done
    current_count=$(printf '%s\n' $stable_instances | sed '/^$/d' | wc -l)
    if [ "$new_birth_count" -ne "$WORKERS" ] \
        || [ "$new_birth_instance_count" -ne "$WORKERS" ]; then
        bad "$name：post-HUP birth PID=$new_birth_count/实例=$new_birth_instance_count，期望均为 WORKERS=$WORKERS"
    fi
    if [ "$identity_failed" -ne 0 ]; then
        bad "$name：存在未锁定身份的 observed worker，reload 闭环失败"
    fi
    # 分类总数必须等于 observed 实例总数；不允许第三类归宿。
    observed_count=$(printf '%s\n' $observed_instances | sed '/^$/d' | wc -l)
    classified_count=$(printf '%s\n' $old_instances $new_instances | sed '/^$/d' | wc -l)
    if [ "$observed_count" -ne "$classified_count" ]; then
        bad "$name：observed=$observed_count 但 old+new=$classified_count，存在未归宿实例"
    fi

    # observed 并集中不属于 post-batch birth 的每个具体实例全部归旧代；
    # 先将本轮完整分类固化，再等待并审计。此后若又观察到任何不在稳定
    # current set 的实例，闭环直接 FAIL，避免动态扩集后漏加 audit 参数。
    for pair in $old_instances; do
        pid=${pair%%:*}
        st=${pair#*:}
        audit_alive_args="$audit_alive_args --alive $pid:$st"
        audit_include_args="$audit_include_args --must-include $pid"
    done
    for i in $(seq 1 50); do
        gone=1
        for pair in $old_instances; do
            pid=${pair%%:*}
            st=${pair#*:}
            if pid_instance_is_nginx "$pid" "$st"; then gone=0; break; fi
        done
        [ "$gone" -eq 1 ] && { old_gone=1; break; }
        cur_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
        cur_workers=${cur_workers% }
        cur_instances=""
        for pid in $cur_workers; do
            if ! pair=$(lock_nginx_instance "$pid"); then
                bad "$name：旧代等待期间 worker $pid 身份锁定失败"
                identity_failed=1
                continue
            fi
            cur_instances="$cur_instances $pair"
            case " $stable_instances " in
                *" $pair "*) ;;
                *)
                    case " $old_instances " in
                        *" $pair "*) ;;  # 已归类旧实例，等待其自然退出
                        *) bad "$name：分类完成后出现未归宿实例 $pair"
                           identity_failed=1 ;;
                    esac
                    ;;
            esac
        done
        sleep 0.2
    done
    log "$name：observed instances=$(echo $observed_instances)"
    log "$name：归类 old=$(echo $old_instances) new=$(echo $new_instances)"
    if [ "$old_gone" -eq 1 ]; then
        ok "$name：所有未获 post-HUP birth 证明的旧实例全部退出（$old_instances）"
    else
        bad "$name：旧实例 10s 内未全部退出（$old_instances）"
    fi

    check_log_integrity "$name 完成日志完整性" "$inode" "$bytes" || true
    log "$name：旧代 worker 审计（born-in $NGINX_GENERATION_START:$batch_line，逐实例退出码）"
    audit=""
    audit_rc=1
    # /proc 身份消失可能略早于 master 写出 SIGCHLD/exit 行；有界等待日志
    # 落盘，避免把正常 code-0 退出的日志时序误判为 missing-exit。
    for i in $(seq 1 25); do
        audit=$(python3 "$SCRIPT_DIR/worker_audit.py" --log "$RUN_DIR/nginx-error.log" \
            --born-in "$NGINX_GENERATION_START:$batch_line" --require-exit \
            $audit_alive_args $audit_include_args 2>&1)
        audit_rc=$?
        [ "$audit_rc" -eq 0 ] && break
        sleep 0.2
    done
    printf '%s\n' "$audit" | sed 's/^/[e2e]   worker_audit: /'
    audit_summary=$(printf '%s' "$audit" | grep -oE 'summary PASS=[0-9]+ FAIL=[0-9]+')
    audit_fail=$(printf '%s' "$audit_summary" | grep -oE 'FAIL=[0-9]+' | cut -d= -f2)
    if [ "$audit_rc" -eq 0 ] && [ "${audit_fail:-1}" -eq 0 ]; then
        ok "$name：旧代 worker 逐实例退出码核验通过（$audit_summary）"
    else
        bad "$name：旧代 worker 逐实例退出码核验失败（$audit_summary）"
    fi

    # 最终再读取一次实际 serving 集合；它必须逐实例等于此前的稳定新代
    # 快照。这样 old-gone / audit 期间的退出或 respawn 不会被漏过。
    final_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
    final_workers=${final_workers% }
    final_instances=""
    for pid in $final_workers; do
        if ! pair=$(lock_nginx_instance "$pid"); then
            bad "$name：返回前 worker $pid 身份锁定失败"
            identity_failed=1
            continue
        fi
        final_instances="$final_instances $pair"
    done
    if [ "$final_instances" != "$stable_instances" ]; then
        bad "$name：返回前 serving 实例变化（stable=[$stable_instances] final=[$final_instances]）"
    fi
    final_birth_pids=$(log_workers $((batch_line + 1)) "") || {
        bad "$name：返回前重读 post-HUP birth PID 失败"
        final_birth_pids=""
    }
    final_birth_pids=$(printf '%s\n' "$final_birth_pids" | tr '\n' ' ')
    final_birth_pids=${final_birth_pids% }
    final_birth_audit=$(python3 "$SCRIPT_DIR/worker_audit.py" \
        --log "$RUN_DIR/nginx-error.log" --born-in "$((batch_line + 1)):" 2>&1) || {
        bad "$name：返回前重读 post-HUP birth 实例失败"
        final_birth_audit=""
    }
    final_birth_count=$(printf '%s\n' $final_birth_pids | sed '/^$/d' | wc -l)
    final_birth_instance_count=$(printf '%s\n' "$final_birth_audit" | grep -c '^pid=')
    if [ "$final_birth_count" -ne "$WORKERS" ] \
        || [ "$final_birth_instance_count" -ne "$WORKERS" ]; then
        bad "$name：返回前 post-HUP birth PID=$final_birth_count/实例=$final_birth_instance_count，期望均为 $WORKERS"
    fi
    for pair in $final_instances; do
        pid=${pair%%:*}
        case " $final_birth_pids " in
            *" $pid "*) ;;
            *) bad "$name：返回前 serving 实例 $pair 无 post-HUP birth" ;;
        esac
    done

    # ownership 校验无论闭环成功与否都必须执行。只采用调用时 master 的当前
    # 子进程作为 worker 白名单，不把可能已退出/被复用的 final_instances PID
    # 留在失败路径白名单中；失败时自然退化为 master + 可观察子进程。
    new_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
    new_workers=${new_workers% }
    require_port_owned_by "$name-nginx(mieru)" "$PORT_MIERU" "$NGINX_MASTER_PID" \
        $new_workers

    if [ "$stable_rounds" -ge 2 ] && [ "$current_count" -eq "$WORKERS" ] \
        && [ "$final_instances" = "$stable_instances" ] \
        && [ "$identity_failed" -eq 0 ] \
        && [ "$FAIL" -eq "$fail_before" ] \
        && ss -tlnH "sport = :$PORT_MIERU" | grep -q . \
        && pid_is_nginx "$NGINX_MASTER_PID"; then
        ok "$name：当前恰有 $current_count 个 post-HUP、身份锁定的新代实例"

        # 只有完整闭环成功时才提交下一轮依赖的 generation state。失败路径
        # 必须保留上一份 proven state，避免后续 reload/quit 基于未证明代际。
        WORKER_ST=()
        for pair in $final_instances; do
            pid=${pair%%:*}
            st=${pair#*:}
            WORKER_ST[$pid]=$st
        done
        RELOAD_BOUNDARY=$batch_line
        RELOAD_BOUNDARY_INODE=$inode
        RELOAD_BOUNDARY_BYTES=$bytes
        NGINX_GENERATION_START=$((batch_line + 1))
        return 0
    fi

    bad "$name：reload 后新代闭环失败（stable=$stable_rounds current=$current_count expected=$WORKERS）"
    return 1
}

# Validate the complete port plan before any processes are launched. Each
# isolated run still performs the existing TCP/UDP occupancy and owner checks.
python3 - "$V2C_SCENARIO$LE_SCENARIO" "$PORT_MIERU" "$PORT_HTTP" "$PORT_SOCKS5" "$PORT_RPC" "$PORT_RELAY" <<'PY'
import sys
ports = [int(p) for p in sys.argv[2:]]
offsets = [0] if sys.argv[1] else [0, 100, 200, 300, 400, 500, 600]
plan = [p + offset for offset in offsets for p in ports]
if len(set(plan)) != len(plan) or any(p < 1 or p > 65535 for p in plan):
    sys.exit('e2e baseline/V2c/LE port plan must contain distinct ports in 1..65535')
PY
[ "$?" -eq 0 ] || die "invalid e2e port plan"

# ---- 端口预检：不做全局清场，只报占用者并退出（Important 4） ----
for p in "$PORT_MIERU" "$PORT_HTTP" "$PORT_SOCKS5" "$PORT_RPC" "$PORT_RELAY"; do
    if ! port_free "$p"; then
        owners=$(port_owner_pids "$p" | tr '\n' ' ')
        die "端口 $p 被占用（pid: ${owners:-未知}）。本脚本不做全局清场；请手动结束残留进程后重跑"
    fi
done

# UDP sockets occupy a separate namespace from TCP; preflight both.
for p in "$PORT_MIERU" "$PORT_HTTP" "$PORT_SOCKS5" "$PORT_RPC" "$PORT_RELAY"; do
    if ss -ulnH "sport = :$p" | grep -q .; then
        die "UDP port $p occupied; choose a dedicated port, never kill its owner"
    fi
done

# 测试内容：小固定文件（仓库内）+ 大随机文件（每轮重新生成）。
# WORKERS=2 精简冒烟可用 E2E_SKIP_BIG_FILE=1 跳过 100MB 项；默认 0 的
# 单 worker 全量回归仍生成并校验完整大文件，行为不变。
cp "$SCRIPT_DIR/www/known.txt" "$RUN_DIR/www/known.txt"
BIG=$RUN_DIR/www/big.bin
if [ "$E2E_SKIP_BIG_FILE" -eq 0 ]; then
    log "生成 ${BIG_FILE_MB}MB 随机文件"
    head -c $((BIG_FILE_MB * 1048576)) /dev/urandom > "$BIG"
else
    log "E2E_SKIP_BIG_FILE=1：跳过 ${BIG_FILE_MB}MB 大文件生成/下载项"
fi

render_nginx_conf "$PASS1"
render_client_conf "$RUN_DIR/client1.json" "$PASS1" "$PORT_MIERU"

# ---------------- UDP gate acceptance (R1/R2): -t only ----------------
# M1/M5（修复轮 1）：early/late/udp-no-reuseport 三个负例变体均由 renderer
# 强制 workers=2（与实际运行 WORKERS 无关），统一要求“非零且非 timeout +
# 完整 emerg 文案（含 [emerg] 与字面 '... udp reuseport'）”；timeout
# （rc=124）不是拒绝证据。workers=1 无 reuseport 的合法配置单独成例
# （阳性放行），不再借 gate 变体覆盖。
if [ "$WORKERS" -ge 1 ]; then
    for gate in early late udp-no-reuseport; do
        gate_dir=$RUN_DIR/gate-$gate
        mkdir -p "$gate_dir/logs"
        python3 "$SCRIPT_DIR/render_conf.py" nginx --module "$MODULE_SO" \
            --run "$gate_dir" --port "$PORT_MIERU" --user "$MIERU_USER" \
            --password "$PASS1" --workers 1 --replay-size "$REPLAY_SHM_SIZE" \
            --gate "$gate" --udp > "$gate_dir/nginx.conf" || die "gate rendering failed"
        rc=0
        timeout 15 "$NGINX_BIN" -p "$gate_dir" -c "$gate_dir/nginx.conf" -t \
            > "$LOG_DIR/gate-$gate.log" 2>&1 || rc=$?
        if [ "$rc" -eq 124 ]; then
            cat "$LOG_DIR/gate-$gate.log"
            die "UDP gate $gate：nginx -t 超时（timeout 不是拒绝证据）"
        elif [ "$rc" -eq 0 ]; then
            cat "$LOG_DIR/gate-$gate.log"
            die "UDP gate $gate unexpectedly accepted (workers=2 must be rejected)"
        elif grep -q '\[emerg\]' "$LOG_DIR/gate-$gate.log" \
            && grep -qF 'mieru UDP with multiple workers requires listen ... udp reuseport' \
                "$LOG_DIR/gate-$gate.log"; then
            ok "UDP gate $gate：nginx -t 拒绝且 emerg 文案完整（[emerg] + '... udp reuseport'）"
        else
            cat "$LOG_DIR/gate-$gate.log"
            die "UDP gate $gate rejected without the mandated emerg wording (rc=$rc)"
        fi
    done
    # workers=1 阳性放行单独成例（M1）：无 reuseport 的单 worker UDP 合法。
    gate_dir=$RUN_DIR/gate-udp-single-worker
    mkdir -p "$gate_dir/logs"
    python3 "$SCRIPT_DIR/render_conf.py" nginx --module "$MODULE_SO" \
        --run "$gate_dir" --port "$PORT_MIERU" --user "$MIERU_USER" \
        --password "$PASS1" --workers 1 --replay-size "$REPLAY_SHM_SIZE" \
        --udp > "$gate_dir/nginx.conf" || die "gate rendering failed"
    rc=0
    timeout 15 "$NGINX_BIN" -p "$gate_dir" -c "$gate_dir/nginx.conf" -t \
        > "$LOG_DIR/gate-udp-single-worker.log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        ok "UDP workers=1 无 reuseport：nginx -t 放行（合法单 worker 配置，单独成例）"
    else
        cat "$LOG_DIR/gate-udp-single-worker.log"
        die "UDP workers=1 no-reuseport positive case unexpectedly rejected (rc=$rc)"
    fi
    render_nginx_conf "$PASS1"
fi

# ---------------- V2c quota configuration rejection matrix ----------------
if [[ "$V2C_SCENARIO" = quota-* ]]; then
    for invalid in days-zero mb-zero days-33 unpaired; do
        invalid_dir=$RUN_DIR/quota-invalid-$invalid
        mkdir -p "$invalid_dir/logs"
        python3 "$SCRIPT_DIR/render_conf.py" nginx --module "$MODULE_SO" \
            --run "$invalid_dir" --port "$PORT_MIERU" --user "$MIERU_USER" \
            --password "$PASS1" --workers "$WORKERS" --udp \
            --scenario "$V2C_SCENARIO" --quota-invalid "$invalid" \
            > "$invalid_dir/nginx.conf" || die "quota negative rendering failed"
        rc=0
        timeout 15 "$NGINX_BIN" -p "$invalid_dir" -c "$invalid_dir/nginx.conf" -t \
            > "$LOG_DIR/quota-invalid-$invalid.log" 2>&1 || rc=$?
        message='invalid quota in mieru_user'
        [ "$invalid" = unpaired ] && message='quota_days and quota_mb must be paired'
        if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ] \
            || ! grep -q '\[emerg\]' "$LOG_DIR/quota-invalid-$invalid.log" \
            || ! grep -qF "$message" "$LOG_DIR/quota-invalid-$invalid.log"; then
            die "quota invalid $invalid: rc=$rc or missing precise emerg"
        fi
        ok "V2c nginx -t quota $invalid rejected: $message"
    done
fi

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
START_WORKERS=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
START_WORKERS=${START_WORKERS% }
require_port_owned_by "nginx(mieru)" "$PORT_MIERU" "$NGINX_MASTER_PID" \
    $START_WORKERS
START_WORKER_COUNT=$(printf '%s\n' $START_WORKERS | sed '/^$/d' | wc -l)
if [ "$START_WORKER_COUNT" -eq "$WORKERS" ]; then
    ok "nginx 已启动（worker=$START_WORKER_COUNT，mieru 监听 127.0.0.1:$PORT_MIERU）"
else
    bad "nginx worker 数量异常（实得 $START_WORKER_COUNT，期望 $WORKERS）"
fi
WORKER_ST=()
for w in $START_WORKERS; do
    record_worker_st "$w" || bad "nginx 启动 worker $w 身份锁定失败"
done

udp_result_field() {
    python3 - "$1" "$2" <<'PY'
import json,sys
try:
 d=json.loads(sys.argv[1]); k=sys.argv[2]; v=d[k]
 if k in ('recv_bytes','source_port','original_source_port') and (not isinstance(v,int) or v<0): raise ValueError(k)
 print(v)
except Exception as e: print('invalid UDP replay JSON: '+str(e),file=sys.stderr); sys.exit(2)
PY
}

# Verify UDP ownership for both the baseline and isolated V2c scenarios.
udp_owners=$(ss -ulnpH "sport = :$PORT_MIERU" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
[ -n "$udp_owners" ] || die "UDP listener has no visible owner"
for owner in $udp_owners; do
    case " $NGINX_MASTER_PID $START_WORKERS " in
        *" $owner "*) ;;
        *) die "UDP listener owned by unexpected pid=$owner" ;;
    esac
done
ok "UDP listener ownership verified after gate recovery"

if [ -n "$LE_SCENARIO" ]; then
    run_low_entropy
elif [ -n "$V2C_SCENARIO" ]; then
    source "$SCRIPT_DIR/quota_egress.sh"
    run_v2c_scenario
else
# UDP interoperability/replay baseline runs in both worker configurations.
if [ "$WORKERS" -ge 1 ]; then
    render_client_conf "$RUN_DIR/client-udp.json" "$PASS1" "$PORT_MIERU" UDP
    client_start_checked "$RUN_DIR/client-udp.json" "$LOG_DIR/client-udp.log" "UDP client"
    rc=0
    curl --noproxy '' -sS --max-time 20 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/udp-known.out" \
        2> "$LOG_DIR/udp-curl.log" || rc=$?
    if [ "$rc" -ne 0 ] || ! cmp -s "$RUN_DIR/udp-known.out" "$RUN_DIR/www/known.txt"; then
        die "UDP interoperability failed (rc=$rc); R10: stop for glue investigation"
    fi
    ok "UDP SOCKS5 known.txt byte-exact"
    # Same UDP-only daemon and SOCKS listener; each curl opens its own session.
    if [ "$E2E_SKIP_BIG_FILE" -eq 0 ]; then
        curl --noproxy '' -sS --max-time 600 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
            -o "$RUN_DIR/udp-big.dl" "http://127.0.0.1:$PORT_HTTP/big.bin" \
            2> "$LOG_DIR/udp-big.log" || die "UDP big file download failed"
        h1=$(sha256sum "$BIG" | cut -d' ' -f1)
        h2=$(sha256sum "$RUN_DIR/udp-big.dl" | cut -d' ' -f1)
        [ "$h1" = "$h2" ] || die "UDP big file sha256 mismatch"
        ok "UDP ${BIG_FILE_MB}MB sha256 consistent ($h1)"
    fi
    udp_pids=""
    for i in $(seq 1 "$CONCURRENCY"); do
        curl --noproxy '' -sS --max-time 60 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
            "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/udp-cc-$i.out" \
            2> "$LOG_DIR/udp-cc-$i.log" &
        udp_pids="$udp_pids $!"
    done
    udp_fail=0
    for p in $udp_pids; do wait "$p" || udp_fail=$((udp_fail + 1)); done
    for i in $(seq 1 "$CONCURRENCY"); do
        cmp -s "$RUN_DIR/udp-cc-$i.out" "$RUN_DIR/www/known.txt" || udp_fail=$((udp_fail + 1))
    done
    [ "$udp_fail" -eq 0 ] || die "UDP concurrency failed ($udp_fail errors)"
    ok "UDP $CONCURRENCY concurrent connections byte-exact"
    cp "$LOG_DIR/client-udp.log" "$LOG_DIR/client-udp-load.log"
    timeout 5 python3 "$SCRIPT_DIR/assert_transport.py" log "$LOG_DIR/client-udp-load.log" \
        || die "UDP load client unexpected close"
    ok "UDP load client log: no unexpected close"
    UDP_CTL=$RUN_DIR/udp-replay.sock
    UDP_READY=$RUN_DIR/udp-replay.ready
    UDP_COUNTS=$RUN_DIR/udp-replay.json
    UDP_DUMP=$RUN_DIR/udp-replay.bin
    python3 "$SCRIPT_DIR/replay_probe_udp.py" serve --control "$UDP_CTL" \
        --listen-port "$PORT_RELAY" --target-port "$PORT_MIERU" --dump "$UDP_DUMP" \
        --counts "$UDP_COUNTS" --ready "$UDP_READY" > "$LOG_DIR/udp-replay.log" 2>&1 &
    UDP_RELAY_PID=$!
    for i in $(seq 1 50); do
        [ -f "$UDP_READY" ] && break
        kill -0 "$UDP_RELAY_PID" 2>/dev/null || die "UDP replay relay exited before ready"
        sleep 0.1
    done
    [ -f "$UDP_READY" ] || die "UDP replay relay not ready within 5s"
    render_client_conf "$RUN_DIR/client-udp-replay.json" "$PASS1" "$PORT_RELAY" UDP
    client_stop "$RUN_DIR/client-udp.json" "$LOG_DIR/client-udp.log"
    client_start_checked "$RUN_DIR/client-udp-replay.json" "$LOG_DIR/client-udp-replay.log" "UDP replay client"
    curl --noproxy '' -sS --max-time 20 -x "socks5h://127.0.0.1:$PORT_SOCKS5" http://127.0.0.1:$PORT_HTTP/known.txt > /dev/null || die "UDP replay recording failed"
    same=$(timeout 20 python3 "$SCRIPT_DIR/replay_probe_udp.py" replay --control "$UDP_CTL") || die "R4 replay probe timeout/failure"

    [ "$(udp_result_field "$same" recv_bytes)" = 0 ] || die "R4 replay failed"
    ok "R4 UDP same tuple replay 0B"
    moved=$(timeout 20 python3 "$SCRIPT_DIR/replay_probe_udp.py" replay --control "$UDP_CTL" --migrate) || die "R5 replay probe timeout/failure"

    [ "$(udp_result_field "$moved" recv_bytes)" = 0 ] || die "R5 replay failed"
    ok "R5 UDP migrated source replay 0B"
    curl --noproxy '' -sS --max-time 20 -x "socks5h://127.0.0.1:$PORT_SOCKS5" http://127.0.0.1:$PORT_HTTP/known.txt > /dev/null || die "R5 session was broken"
    ok "R5 original UDP session remains usable"
    reload_nginx_checked "UDP 同 size reload" "$PASS1" "$REPLAY_SHM_SIZE" \
        || die "R6 UDP reload 闭环失败"
    post_reload=$(timeout 20 python3 "$SCRIPT_DIR/replay_probe_udp.py" replay --control "$UDP_CTL") || die "R6 replay probe timeout/failure"

    [ "$(udp_result_field "$post_reload" recv_bytes)" -gt 0 ] \
        || die "R6 valid same-tuple replay did not produce response"
    ok "R6 same-size reload retained valid replay (positive control)"
    migrated_reload=$(timeout 20 python3 "$SCRIPT_DIR/replay_probe_udp.py" replay --control "$UDP_CTL" --migrate) || die "R6 migrated replay probe timeout/failure"

    [ "$(udp_result_field "$migrated_reload" recv_bytes)" = 0 ] \
        || die "R6 shm replay history was not inherited"
    ok "R6 same-size reload retained replay history for migrated source (0B)"
    client_stop "$RUN_DIR/client-udp-replay.json" "$LOG_DIR/client-udp-replay.log"
    render_client_conf "$RUN_DIR/client-udp-reconnect.json" "$PASS1" "$PORT_RELAY" UDP
    client_start_checked "$RUN_DIR/client-udp-reconnect.json" "$LOG_DIR/client-udp-reconnect.log" "UDP reload reconnect client"
    curl --noproxy '' -sS --max-time 20 -x "socks5h://127.0.0.1:$PORT_SOCKS5" http://127.0.0.1:$PORT_HTTP/known.txt > /dev/null \
        || die "R6 UDP reconnect failed"
    ok "R6 UDP client reconnected after reload"
    client_stop "$RUN_DIR/client-udp-reconnect.json" "$LOG_DIR/client-udp-reconnect.log"
    kill "$UDP_RELAY_PID" 2>/dev/null || true
    wait "$UDP_RELAY_PID" 2>/dev/null || true
    wait_port_free "$PORT_SOCKS5" 5 || die "UDP client socks5 port not released"
fi

# ---------------- V2b.2: WORKERS=2 UDP reuseport affinity ----------------
# Lightweight even under E2E_SKIP_BIG_FILE; leave the existing TCP stages intact.
# 修复轮 1：M2 两段握手（同 size reload 继承 + 64m→32m fresh-zone 红面反例），
# M3 setsid 探针进程组与全部失败出口有界回收，M4 validate_multiudp.py
# 严格校验（worker 关系取 reload 前后各代并集）。
if [ "$WORKERS" -eq 2 ]; then
    make -C "$REPO_ROOT/tests" bin/udp_codec > "$LOG_DIR/udp-codec-build.log" 2>&1 \
        || die "UDP codec build failed"
    udp_live_workers=$(pgrep -P "$NGINX_MASTER_PID" | tr '\n' ' ')
    # M3：setsid 独立进程组 spawn（探针与 codec 子进程同组），记录
    # pid+pgid+starttime 三元组身份；setsid 建组完成前 pgrp 仍是本脚本的
    # 组——轮询到 pgrp==pid 才认领组号，绝不拿本脚本组号发组信号。
    setsid python3 "$SCRIPT_DIR/multiworker_udp.py" \
        --codec "$REPO_ROOT/tests/bin/udp_codec" --user "$MIERU_USER" --password "$PASS1" \
        --workers "$udp_live_workers" --access "$RUN_DIR/mieru-access.log" \
        --known "$RUN_DIR/www/known.txt" --port "$PORT_MIERU" --http "$PORT_HTTP" \
        --ready "$RUN_DIR/multiudp.ready" --resume "$RUN_DIR/multiudp.resume" \
        --ready2 "$RUN_DIR/multiudp.ready2" --resume2 "$RUN_DIR/multiudp.resume2" \
        --codec-identities "$RUN_DIR/multiudp.codec" \
        --result "$RUN_DIR/multiudp.json" > "$LOG_DIR/multiudp.log" 2>&1 &
    MULTIUDP_PID=$!
    MULTIUDP_PGID=""
    for i in $(seq 1 50); do
        pg=$(proc_pgid "$MULTIUDP_PID") || { sleep 0.1; continue; }
        if [ "$pg" = "$MULTIUDP_PID" ]; then
            MULTIUDP_PGID=$pg
            break
        fi
        sleep 0.1
    done
    [ -n "$MULTIUDP_PGID" ] \
        || multiudp_fail "multi-worker UDP probe spawn failed（setsid 进程组未建立）"
    MULTIUDP_ST=$(proc_starttime "$MULTIUDP_PID") \
        || multiudp_fail "multi-worker UDP probe spawn failed（starttime 不可读）"
    multiudp_wait_ready "$RUN_DIR/multiudp.ready" 60 "pre-reload" \
        || multiudp_fail "multi-worker UDP pre-reload phase failed"
    reload_nginx_checked "multi-worker UDP same-size reload" "$PASS1" "$REPLAY_SHM_SIZE" \
        || multiudp_fail "multi-worker UDP reload audit failed"
    # 原子握手：先写 .tmp 再 mv，避免探针 exists() 竞态读到空文件。
    pgrep -P "$NGINX_MASTER_PID" > "$RUN_DIR/multiudp.resume.tmp" \
        && mv -f "$RUN_DIR/multiudp.resume.tmp" "$RUN_DIR/multiudp.resume"
    # M2 第一段：reload 继承证据——异源包 B 0B 在前、同 tuple 包 A 阳性在后。
    multiudp_wait_ready "$RUN_DIR/multiudp.ready2" 120 "inheritance" \
        || multiudp_fail "multi-worker UDP inheritance phase failed"
    # M2 红面反例：64m→32m 触发 zone 重建，同一异源包 B 重放必须被接受，
    # 证明 0B 断言在 zone 清空时确实会红。
    reload_nginx_checked "multi-worker UDP fresh-zone reload(64m→32m)" "$PASS1" "32m" \
        || multiudp_fail "multi-worker UDP fresh-zone reload audit failed"
    pgrep -P "$NGINX_MASTER_PID" > "$RUN_DIR/multiudp.resume2.tmp" \
        && mv -f "$RUN_DIR/multiudp.resume2.tmp" "$RUN_DIR/multiudp.resume2"
    multiudp_wait_done 120 || multiudp_fail "multi-worker UDP probe failed rc=$?"
    # M4：严格校验事件 schema、数字类型/范围、worker 关系与字节结果；
    # worker 集取 reload 前后各代并集（探针事件跨代出现）。
    multiudp_union="$udp_live_workers $(cat "$RUN_DIR/multiudp.resume" 2>/dev/null) $(cat "$RUN_DIR/multiudp.resume2" 2>/dev/null)"
    python3 "$SCRIPT_DIR/validate_multiudp.py" --result "$RUN_DIR/multiudp.json" \
        --workers $multiudp_union || die "multi-worker UDP result failed strict validation"
    cat "$LOG_DIR/multiudp.log"
    ok "multi-worker UDP affinity/distribution/migration/cross-worker replay/reload inheritance + fresh-zone counterexample"
    client_start_checked "$RUN_DIR/client-udp.json" "$LOG_DIR/client-udp.log" "multi-worker UDP reload reconnect"
    curl --noproxy '' -sS --max-time 20 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/multiudp-reconnect.out" \
        || die "multi-worker UDP reconnect failed"
    cmp -s "$RUN_DIR/multiudp-reconnect.out" "$RUN_DIR/www/known.txt" \
        || die "multi-worker UDP reconnect content mismatch"
    ok "multi-worker UDP client reconnected after audited reload"
    client_stop "$RUN_DIR/client-udp.json" "$LOG_DIR/client-udp.log"
    # 恢复常规 zone 大小：fresh-zone 反例后不把 32m 留给后续阶段。
    reload_nginx_checked "multi-worker UDP 恢复 size reload(32m→64m)" "$PASS1" "$REPLAY_SHM_SIZE" \
        || die "multi-worker UDP restore-size reload audit failed"
fi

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

if [ "$E2E_SKIP_BIG_FILE" -eq 0 ]; then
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
fi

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
# reload_nginx_checked 复用同一套日志边界分代、旧身份等待、逐实例 exit 0
# 审计、/proc/exe 防 PID 复用与端口所有权核验；后续 V2a 三次 reload 同路。
reload_nginx_checked "换密码 reload" "$PASS2" "$REPLAY_SHM_SIZE"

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

# ---------------- V2a：多 worker 共享判重 + reload 语义 ----------------
# 只在明确的 WORKERS=2 验收轮启用；WORKERS=1 默认全量路径的场景与计数
# 不变。录制到 30 次重放、同 size/diff size 重放结束必须落在 PBKDF2 密钥
# 时间窗（±4min）内；实测为秒级。若意外跨窗，3b 的 RECV_BYTES>0 会假红，
# 不会让“全拒”假绿。
#
# dump 上限固定 1400（与 tpl mieru_mtu 相同），且必须实得 >=96B，避免首段
# metadata 单元不完整造成全拒假绿。场景 3b 的 fresh-zone RECV_BYTES>0 同时
# 是充分性对照：dump 不足/不可解密会让 3b 假红，因此整体不会假绿。HTTP
# 目标从步骤 2 至此始终在线，fresh zone 下 openSessionRequest 可真实穿透并
# 收到加密 openSessionResponse。
if [ "$WORKERS" -eq 2 ]; then
    wait_port_free "$PORT_SOCKS5" 5 || die "防重放录制前 socks5 端口仍被占用"
    REPLAY_DUMP=$RUN_DIR/replay-first.bin
    relay_start "$RUN_DIR/relay-replay-counts.json" "$REPLAY_DUMP" "$REPLAY_DUMP_BYTES"
    render_client_conf "$RUN_DIR/client-replay.json" "$PASS2" "$PORT_RELAY"
    client_start_checked "$RUN_DIR/client-replay.json" "$LOG_DIR/client-replay.log" \
        "防重放录制客户端"
    rc=0
    curl -sS --max-time 15 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/replay-record.out" \
        2> /dev/null || rc=$?
    assert_exit "多 worker：经 relay 录制真实正常会话" 0 "$rc"
    if cmp -s "$RUN_DIR/replay-record.out" "$RUN_DIR/www/known.txt"; then
        ok "多 worker：录制会话内容逐字节一致"
    else
        bad "多 worker：录制会话内容不一致"
    fi
    rm -f "$RUN_DIR/replay-record.out"
    client_stop "$RUN_DIR/client-replay.json" "$LOG_DIR/client-replay.log"
    wait_port_free "$PORT_SOCKS5" 5 || die "防重放录制客户端停止后 socks5 端口未释放"
    sleep 0.5
    relay_stop

    # TCP has its own source-port namespace; retain every TCP generation but
    # avoid aliasing historical UDP peers that happened to use the same port.
    REPLAY_ACCESS_LOG=$RUN_DIR/mieru-tcp-access.log
    REPLAY_PROBES=$RUN_DIR/replay-probes.tsv
    : > "$REPLAY_PROBES"
    replay_dump_size=$(stat -c %s "$REPLAY_DUMP" 2>/dev/null || echo 0)
    replay_valid=0
    if [ "$replay_dump_size" -ge 96 ] && [ "$replay_dump_size" -le "$REPLAY_DUMP_BYTES" ]; then
        replay_valid=1
        ok "多 worker：dump 充分且有界（$replay_dump_size 字节，要求 96..$REPLAY_DUMP_BYTES）"
    else
        bad "多 worker：dump 为 $replay_dump_size 字节（要求 96..$REPLAY_DUMP_BYTES，判重结论无效）"
    fi

    if [ "$replay_valid" -eq 1 ]; then
        rejected=0
        unique_sources=0
        probe_errors=0
        source_ports=""
        for i in $(seq 1 30); do
            if run_replay_probe "多 worker replay $i/30" "$REPLAY_DUMP"; then
                recv_bytes=$(printf '%s' "$REPLAY_PROBE_OUT" \
                    | grep -oE 'RECV_BYTES=[0-9]+' | cut -d= -f2)
                source_port=$(printf '%s' "$REPLAY_PROBE_OUT" \
                    | grep -oE 'SOURCE_PORT=[0-9]+' | cut -d= -f2)
                printf '%s\t%s\t%s\n' "$i" "$recv_bytes" "$source_port" \
                    >> "$REPLAY_PROBES"
                if [ "$recv_bytes" -eq 0 ]; then rejected=$((rejected + 1)); fi
                case " $source_ports " in
                    *" $source_port "*) log "多 worker replay：源端口重复 $source_port" ;;
                    *) source_ports="$source_ports $source_port"
                       unique_sources=$((unique_sources + 1)) ;;
                esac
            else
                printf '%s\tERROR\t-\n' "$i" >> "$REPLAY_PROBES"
                probe_errors=$((probe_errors + 1))
            fi
        done
        if [ "$rejected" -eq 30 ] && [ "$unique_sources" -eq 30 ] \
            && [ "$probe_errors" -eq 0 ]; then
            ok "多 worker 共享判重：30/30 个唯一源端口新连接均 RECV_BYTES=0"
        else
            bad "多 worker 共享判重：拒绝 $rejected/30、唯一源端口 $unique_sources/30、探测错误 $probe_errors"
        fi

        # $remote_port 是 relay 到 nginx 的 upstream 本地端口；结合 $pid
        # access log 将 recording connection 与每个 replay probe 绑定到
        # 实际 accept worker。校验器还要求每个 live worker 至少命中一次，
        # 并要求至少五次跨 recording worker，避免只凭端口唯一性推断分布。
        live_workers=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
        live_workers=${live_workers% }
        distribution_out=""
        if distribution_out=$(check_replay_worker_distribution \
            "$REPLAY_ACCESS_LOG" "$RELAY_COUNTS" "$REPLAY_PROBES" \
            "$live_workers"); then
            log "$distribution_out"
            ok "多 worker：access_log 严格证明 source-port→worker 分布（每 worker 命中，跨 recording worker >=5）"
        else
            bad "多 worker：access_log/source-port worker 分布校验失败（$distribution_out）"
        fi

        # 同轮真流量对照：排除 nginx/HTTP 已死导致 30/30 全拒的假绿。
        client_start_checked "$RUN_DIR/client2.json" "$LOG_DIR/client2.log" \
            "多 worker 存活对照客户端"
        rc=0
        curl -sS --max-time 15 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
            "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/replay-live.out" \
            2> /dev/null || rc=$?
        assert_exit "多 worker：30 次重放后真实客户端仍成功" 0 "$rc"
        cmp -s "$RUN_DIR/replay-live.out" "$RUN_DIR/www/known.txt" \
            && ok "多 worker：存活对照内容一致" \
            || bad "多 worker：存活对照内容不一致"
        rm -f "$RUN_DIR/replay-live.out"
        client_stop "$RUN_DIR/client2.json" "$LOG_DIR/client2.log"
        wait_port_free "$PORT_SOCKS5" 5 || die "存活对照客户端停止后 socks5 端口未释放"

        # 3a：同 size reload 必须继承 zone；旧代 2 workers 全部退出且 code 0。
        if reload_nginx_checked "防重放同 size reload(64m)" "$PASS2" "64m"; then
            if run_replay_probe "同 size reload 后 replay" "$REPLAY_DUMP"; then
                recv_same=$(printf '%s' "$REPLAY_PROBE_OUT" \
                    | grep -oE 'RECV_BYTES=[0-9]+' | cut -d= -f2)
                [ "$recv_same" -eq 0 ] \
                    && ok "同 size reload：RECV_BYTES=0（zone 继承）" \
                    || bad "同 size reload：RECV_BYTES=$recv_same（期望 0）"
            fi
        else
            log "同 size reload 未完成实例闭环：跳过 replay probe（已有 FAIL）"
        fi

        # 3b：64m→32m 产生 fresh zone；同段应解密并回 openSessionResponse。
        if reload_nginx_checked "防重放异 size reload(64m→32m)" "$PASS2" "32m"; then
            if run_replay_probe "异 size reload 后 replay" "$REPLAY_DUMP"; then
                recv_fresh=$(printf '%s' "$REPLAY_PROBE_OUT" \
                    | grep -oE 'RECV_BYTES=[0-9]+' | cut -d= -f2)
                [ "$recv_fresh" -gt 0 ] \
                    && ok "异 size reload：RECV_BYTES=$recv_fresh >0（fresh zone 真穿透）" \
                    || bad "异 size reload：RECV_BYTES=$recv_fresh（期望 >0；dump/密钥窗对照失败）"
            fi
        else
            log "异 size reload 未完成实例闭环：跳过 replay probe（已有 FAIL）"
        fi
        sleep 0.5

        # 3c：恢复 64m 后不再复用旧 dump；后续只有残留检查与优雅退出。
        # 3b 已把旧签名写入 32m zone，而本次 size 变化会再次重建空 64m zone。
        reload_nginx_checked "防重放恢复 size reload(32m→64m)" "$PASS2" "64m"

        # fresh-zone 穿透会真实建立到 HTTP 的上游连接；探测 socket 关闭与
        # 旧 worker 排干后的 TCP 状态收敛是异步的。仅做有界等待，不放宽
        # 后面的“必须为零”断言，避免把正常 teardown 竞态误报成泄漏。
        for i in $(seq 1 50); do
            replay_estab=$(ss -tnH state established \
                "( dport = :$PORT_HTTP or sport = :$PORT_HTTP )" 2>/dev/null | wc -l)
            [ "$replay_estab" -eq 0 ] && break
            sleep 0.1
        done
        log "fresh-zone 穿透连接排干后 HTTP established=${replay_estab:-0}"
    fi
fi

fi # baseline / isolated V2c scenario

# ---------------- 步骤 9：会话/连接无残留 ----------------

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

# ---------------- 步骤 10：干净停止（Important 3 / Major 5） ---------------
# quit 是唯一验收通道：发送失败立即记 FAIL，不再回退 -s stop（stop 只用于
# trap 兜底）。worker 权威清单（Major 5）= pgrep 并集 ∪ reload 边界后日志
# 诞生的全部 worker（重生 worker 也在清单内），逐 PID 轮询退出（exe 核对
# 防 PID 复用）并逐个核对 error_log "exited with code 0"——退出码 1 仅
# notice 级，error/signal grep 捕获不到。

QUIT_WORKERS=$(pgrep -P "$NGINX_MASTER_PID" 2>/dev/null | tr '\n' ' ')
# 钉住退出前存活 worker 的 starttime（Major 4）：后续 pid_is_nginx 复核防
# PID 复用假存活。
for w in $QUIT_WORKERS; do
    record_worker_st "$w" || bad "SIGQUIT 前 worker $w 身份锁定失败"
done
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
        record_worker_st "$w" || bad "SIGQUIT 等待期间 worker $w 身份锁定失败"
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

# 日志完整性（Major 4）：只有成功 reload 提交过 inode/bytes 基线时才校验。
# 首次 reload 闭环失败时保留空的 proven state，quit 仍须继续 worker 审计。
if [ -n "$RELOAD_BOUNDARY_INODE" ] && [ -n "$RELOAD_BOUNDARY_BYTES" ]; then
    check_log_integrity "quit日志完整性" "$RELOAD_BOUNDARY_INODE" "$RELOAD_BOUNDARY_BYTES" || true
else
    log "quit日志完整性：无成功 reload 基线，跳过"
fi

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

if [ -n "$V2C_SCENARIO" ]; then
    python3 "$SCRIPT_DIR/assert_quota_egress.py" audit --run "$RUN_DIR" \
        --scenario "$V2C_SCENARIO" --initial-workers "$START_WORKERS" \
        || die "V2c access/session worker audit failed"
    ok "V2c requests correlated with nginx worker access logs"
fi

# Run each V2c scenario in a separate nginx lifetime and distinct port set.
# Child runs execute the identical pidfd cleanup and reload/quit audit paths.
if [ -z "$V2C_SCENARIO$LE_SCENARIO" ] && [ "$FAIL" -eq 0 ]; then
    offset=100
    for scenario in quota-TCP quota-UDP egress global; do
        env E2E_V2C_SCENARIO="$scenario" E2E_SKIP_BIG_FILE=1 E2E_SKIP_SELFCHECK=1 \
            PORT_MIERU=$((PORT_MIERU + offset)) PORT_HTTP=$((PORT_HTTP + offset)) \
            PORT_SOCKS5=$((PORT_SOCKS5 + offset)) PORT_RPC=$((PORT_RPC + offset)) \
            PORT_RELAY=$((PORT_RELAY + offset)) WORKERS="$WORKERS" \
            bash "$SCRIPT_DIR/run_e2e.sh" || die "isolated V2c $scenario failed"
        ok "isolated V2c $scenario completed"
        offset=$((offset + 100))
    done
fi

if [ -z "$V2C_SCENARIO$LE_SCENARIO" ] && [ "$FAIL" -eq 0 ]; then
    offset=500
    for protocol in UDP TCP; do
        env E2E_LE_SCENARIO="$protocol" E2E_SKIP_SELFCHECK=1 \
            PORT_MIERU=$((PORT_MIERU + offset)) PORT_HTTP=$((PORT_HTTP + offset)) \
            PORT_SOCKS5=$((PORT_SOCKS5 + offset)) PORT_RPC=$((PORT_RPC + offset)) \
            PORT_RELAY=$((PORT_RELAY + offset)) WORKERS="$WORKERS" \
            bash "$SCRIPT_DIR/run_e2e.sh" || die "isolated LE $protocol failed"
        ok "isolated LE $protocol completed"
        offset=$((offset + 100))
    done
fi

# ---------------- 汇总 ----------------

log "PASS=$PASS FAIL=$FAIL（运行目录：$RUN_DIR）"
log "指纹：module sha256=$MODULE_SHA256 client ${client_vcs:-unknown}"
[ "$FAIL" -eq 0 ]
