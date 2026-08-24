# SDD ledger — plan: docs/superpowers/plans/2026-08-23-ngx-stream-mieru-module.md

Ruling (pre-flight): 任务 1 的 PBKDF2-64 期望值原计划"由任务 2 goldvec 生成后回填"；裁定改用 python3 hashlib.pbkdf2_hmac 当场生成权威参考值（两者均实现 RFC 2898），消除任务间前向依赖，任务顺序不变。
Task 0: fix round 1/5 (2 addressed, 0 open — config DYNAMIC 精确判断; libsodium 本地源码构建替代 shim; commits 67d3e71..0406462)
Task 0: complete (commits 9b1f34a..0406462, review clean)
Note (task 12 设计待定): preread gate 已被接受用于任务 0；任务 12 需按审查裁定在"独占接管"与"识别后回退"间最终确定，并注意 preread 的 MSG_PEEK 路径与 NGX_DONE 语义。
Task 1: complete (commits 0406462..9a9592d, review clean)
Task 1: minor (deferred): pbkdf2 NULL 拒绝分支无测试覆盖; memcpy(NULL,0) 理论 UB; block_index 无 2^32 上限检查; tests/Makefile CFLAGS ?= 可被环境覆盖
Task 2: complete (commits 9a9592d..ea040a5, review accept-with-minor)
Task 2: minor (deferred): key 自检 matchWindowKey 未钉住中心窗顺序; 向量 .c 文件行尾空格致 git diff --check 非零
Plan fix: 任务 3 头注释 floor 公式改为 Round 就近舍入（审查确认 Go time.Round 语义）
Task 3: complete (commits 2fc7316..465c551, review accept-with-minor)
Task 3: minor (deferred): uint64+60 极端回绕; 复合字面量清零误导; test_key fixture 自检无实际观察; 报告断言数 45 实为 34
Task 4: fix round 1/5 (4 addressed, 0 open — encrypt 长度预检; init 拒绝超长用户名改返回错误; sodium_init 失败显式处理; 测试补强; commits 44383a8..65cdacc)
Task 4: complete (commits 465c551..65cdacc, review clean)
Task 5: fix round 1/5 (4 addressed, 1 open — hash-flooding 加固/OOM 双 free/构造锚定/内存钉住; commits 26de86e..55f1118)
Task 5: fix round 2/5 (渐进式 rehash + 种子 fail-closed; commits 55f1118..93a0365)
Task 5: fix round 3/5 (迁移游标冻结 + count==0 转正把关; commits 93a0365..aaf63db)
Task 5: fix round 4/5 (回归测试游标独立性重构; commits aaf63db..38b1cfc)
Task 5: complete (commits 65cdacc..38b1cfc, review clean)
Note: mieru_replay 接口已演进为 new(capacity, expire_interval_sec, initial_now, seed)；now 必须单调非递减（任务 12 用 ngx_current_msec）。README 需注明 4M 容量内存需求（任务 14）。
Task 6: fix round 1 (解析期保留命令字 + host_len + NEED_MORE 重定义 + 测试加固; commits 2f0c664..481bb4b)
Task 6: complete (commits 38b1cfc..481bb4b, review clean)
Note: CONNECT-only 拒绝决策移交任务 9 会话层（mieru_socks 解析期不再拒绝命令）；mieru_socks_addr 含 host_len，消费者必须用 host_len
Task 7: NEEDS_CONTEXT → 控制器核实并裁定（goldvec 用 rsync 拷贝+export_goldvec.go wrapper；session protocol 2..5/payload<=1024；ts ±1min 参数化；LE 线序 body 编码 tag 随后）
Task 7: fix round 1 (padding 分布移植 FixedIntV/VH + tag canary; commits f316e54..8129ec1)
Task 7: fix round 2 (跨主机向量回归：hostname 二元组对拍; commits 8129ec1..09ef9d6)
Task 7: complete (commits 481bb4b..09ef9d6, review clean)
Note: mieru_segment unmarshal 接口含 now_min 参数（任务 12 接线传 ngx_time()/60）；mieru_fixed_int_vh 已移植（gethostname）
Task 8: fix round 1 (用户名唯一性 fail-fast + 边界断言; commits 7237998..fcd7a67)
Task 8: complete (commits 09ef9d6..fcd7a67, review clean)
Note: serveruser.go 实际路径为 pkg/protocol/serveruser/registry.go
Task 9: fix round 1 (R1-R8: 删除 TCP 重排/ACK/窗口门控/idle 对齐 Go stream 路径 + open 响应先于 dial + error close 零输出; commits a2de8c3..a787da7)
Task 9: fix round 2 (window_size 填接收容量 + control 队列分离; commits a787da7..a1640b4)
Task 9: fix round 3 (response 紧急直连 + request 按 seq 归并 + CLOSING 冲刷后清; commits a1640b4..db9c0dc)
Task 9: complete (commits fcd7a67..db9c0dc, review Accept with minor)
Task 9: minor (deferred): close 线序测试补 response/request seq 断言 (test_session.c:706-750,798-828,911-966)
Note: v1 TCP 无 idle 超时/无 ACK 段/无窗口门控（Go 事实）；open payload 可跨段，10s 上限；window_size=接收队列容量快照
Task 10: fix round 1 (replay 单调时钟 + 哈希索引 + 逐字节/三会话/全生命周期测试; commits 61bed50..2893999)
Task 10: complete (commits db9c0dc..2893999, review clean)
Note: replay 用 CLOCK_MONOTONIC、协议时间戳用墙钟（双时钟域）；mux 会话表=链表+哈希索引
Task 11: fix round 1 (add_rule 错误路径泄漏修复 + 模偏差/Atoi 注释; commits 3318ee4..cd65853)
Task 11: complete (commits 2893999..cd65853, review clean)
Task 11: deferred: 私网/环回预检 rejectPrivateAndLoopbackIPAction 留待引入 per-user 配置的任务（Important 跟踪项）
Note: worker/reviewer 默认模型路由（Codex/glm/gpt-5.6-sol）触达用量上限，当前改用 general-purpose(kimi-coding/k3-256k) 承担实现与审查
Task 12: 前人中断留中间产物 → 接续完成 (commits cd65853..201d461)
Task 12: fix round 1 (read event 注册 + 多地址连接关闭 + snprintf 契约 + 密码哈希即存 + 上游事件维护; commits 201d461..8ca2dcf)
Task 12: fix round 2 (密码全失败路径清零 + up_flush AGAIN 错误传播; commits 8ca2dcf..74fa99d)
Task 12: fix round 3 (mux 回调重入 UAF 重查模式 + cf->args 全 token 清零 + stub 事件状态机 + 高水位断言; commits 74fa99d..3de54a2)
Task 12: complete (commits cd65853..3de54a2, review Accept with minor)
Task 12: minor (deferred): ①connect_peer stub 自动注册丢弃错误应失败关闭 ②Case6 绕过 NGX_CONF_TAKE2 arity 检查（真实配置不可达多 password= 场景）③高水位测试 drain 前断言 + post 计数 ④REJECT 测试随机密文扫描碰撞 ~1e-5 改帧边界验证
Note: nginx 1.28.0 源码树已在 /tmp（make module + nginx -t 验证通过）
Task 13: fix round 1 (e2e 无条件重建+服务端字节证明+quit 严格核验+PID 作用域; commits 0f61561..ca0dacc)
Task 13: fix round 2 (relay 阻塞/绝对 deadline/PID 三元组/reload 逐 worker; commits ca0dacc..5237ad7)
Task 13: fix round 3 (received/forwarded 分离+线程屏障+setsid/pidfd 身份+日志分代权威清单; commits 5237ad7..e9f40c9)
Task 13: fix round 4 (pidfd_send_signal syscall 424+枚举清理+自检有界+worker 实例审计; commits e9f40c9..3a749f5)
Task 13: 控制器亲自验证 run_e2e.sh PASS=53 FAIL=0 rc=0、selfcheck PASS=15
Task 13: 4 轮修复后复审仍 Reject（7 Major 全在测试基建进程管理严谨性）→ 按规则上报用户定夺
Task 13: 定向修复（用户拍板范围）(sed \$p + worker_audit 配对 + rc=124; commits 3a749f5..b74c4e7)
Task 13: 定向修复轮 2 闭环 (all_births 全局 next_bl + bounded_wait 复查 + log_workers 状态检查; commits b74c4e7..4ae8fbb)
Task 13: complete (commits 3de54a2..4ae8fbb, review Accept with minor)
Task 13: 技术债务（用户拍板接受）：组级 kill 复用窗口 / 日志 inode 前缀哈希原子性 / relay setup-error 全局标志 / pidfd gone 用例同步点 / FakeDst sendall 仿真 / selfcheck 闭环2 GREEN 手刻分支 / 闭环1 RED 模拟早期逻辑 / 报告覆盖范围表述
Task 13: 关键协议修复：官方客户端两种握手模式都需先读 socks5 成功响应（bind=getsockname 真实地址，失败退回零绑定），对齐 Go handleConnect；失败路径黑洞保留（v1 裁定）
Task 14: complete (commits db07758, 5ddcf60, review fix round 1)
Task 14: fix round 1 — 环境降级：本机无 clang/libFuzzer，采用 gcc standalone corpus-loop driver（ASan/UBSan smoke 级，无覆盖引导）；smoke 命令：`bash fuzz/build.sh` 或 `fuzz/bin/fuzz_segment --corpus fuzz/corpus --duration 300 --max-len 70000 --rss-limit 512 --seed 0xC0FFEE11`（300s 单调时钟主终止，1.5M execs，0 crash）
Task 14: 遗留限制（已知）：①standalone 驱动器无覆盖引导，完整 fuzz campaign 需 clang/libFuzzer 或 AFL++；②low-entropy (dataC2SLowEntropy/dataS2CLowEntropy) wire 种子缺失——goldvec 流 fixture 不含低熵段，low_entropy_vectors 为编码载荷非完整 wire 帧，需 custom mutator（解密-变异-重加密）方能覆盖合法加密低熵解码路径，当前声明为已知限制；③metadata 字段语义变异需 custom mutator，当前仅字节级变异
Task 14: fix round 1 (README 真实化 + fuzz duration/RSS/算子 + corpus 累计 wire + harness abort + 计划勾选; commits 5ddcf60..483c83a)
Task 14: fix round 2 (load_module/MTU 诚实 + ASan 重建命令 + g_last_input 越界 + RSS 假绿 + death callback; commits 483c83a..f566e03)
Task 14: fix round 3 (checkpoint 进程外方案 + RSS 全出口覆盖; commits f566e03..182d05d)
Task 14: fix round 4 (checkpoint_write fail-open 修复 + 故障注入红绿; commits 182d05d..a9e933b)
Task 14: complete (commits 4ae8fbb..a9e933b, review clean)
Note: LICENSE 与 mieru GPL-3.0 逐字一致（mieru 实为 GPL-3.0）；fuzz 为手写 standalone 驱动器（本机无 clang），libFuzzer target 已保留；低熵 wire fuzz 覆盖缺口为已知限制
ALL 14 TASKS COMPLETE. 进入最终整分支审查。
Final review: REJECT→fix (mux 回调栈 UAF 延迟 teardown + 事件错误传播 + array NULL + test UAF; commit 4f11bef) → re-review clean APPROVE
