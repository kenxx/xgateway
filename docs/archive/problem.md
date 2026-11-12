# 工程实现与代码抽象问题清单

> 历史归档：记录当时的设计或验证结果，不作为当前实现与部署契约。现行说明见[代码结构与职责](../architecture.md)、[管理 API](../api-v0.2.md)和[部署说明](../deployment.md)。

审查日期：2026-10-20。基线：[main / a66ddd1](https://github.com/kenxx/xgateway/tree/a66ddd19426c89218c308c581de07c277c5d2594)，已包含多 LAN、DNS 多协议和代理组内 DIRECT / REJECT。

本轮阅读了用户态核心、eBPF/common、控制 API、React 前端、部署和发布脚本，以及相关已有测试。**原始清单来自静态代码审查；修复与测试记录见 [工程修复记录](engineering-fixes.md)。** 下文的“代码事实”来自实现；故障场景是沿调用链推演，不能当作线上复现结果。性能问题只说明复杂度和阻塞位置，不给未经测量的吞吐数字。问题依据链接固定到审查基线，避免后续改动导致行号指向错误实现。

P1 表示优先修复的状态正确性或持续不可用问题；P2 表示应安排处理的行为、恢复能力或抽象问题；P3 表示后续工程完善。它们不是安全漏洞等级。以下正文保留审查时的问题描述，不能作为当前分支仍未修复的判断；当前实现、验证及保留边界见修复记录。

## 1. 总体判断

现有工程基础值得保留：`common` / 用户态 / eBPF 的 crate 划分清晰；配置准备与发布分开；存在 generation、cookie、不可变配置快照、会话 owner、回滚、持久 intent/outbox、冻结分页和真实内核验证。这些机制已经解决了大量基础正确性问题。

主要负担在于：**若干约束在一个入口里成立，换到启动、诊断、自动任务、部署工具或退出路径后，又由另一套逻辑重新实现。** 模块已经分文件，但数据的最终写入者、失败后的收尾者，以及跨模块共享的业务规则仍不够明确。

优先改进四个边界：

1. **状态只有一个提交所有者。** 对象构造、配置准备和页面 hook 不应偷偷成为第二个持久状态或幂等状态管理者。
2. **决策计算与副作用分开。** 选路、健康、截止时间的判断共用纯逻辑；实时路径负责执行和提交，预览负责解释。
3. **资源按实际生命周期组织。** 接受的 operation、LAN 的接口实例、租约占用、内核清理，都需要明确的完成、失败、恢复和释放状态。
4. **跨边界保留类型与证据。** 不把结构化错误还原成字符串，不丢弃采样完整性，不让 Rust、OpenAPI、TS 和 Python 各自猜同一个模型。

没有足够依据要求现在拆微服务、继续拆 crate、替换前端框架或统一重写数据库层。下面建议尽量沿已有机制小步收敛。

## 2. 优先级索引

| 编号 | 优先级 | 问题 | 主要边界 |
|---|---|---|---|
| E01 | P1 | 启动构造器提前改写持久代理选择 | 准备 / 发布 |
| E02 | P1 | 纯 select 节点熔断后没有自动恢复闭环 | 健康 / 调度 |
| E03 | P1 | intent 创建后的错误出口可能留下无人处理的发布状态 | 事务 / supervisor |
| E04 | P1 | DHCP 分配器没有使用最长 ACK 承诺判断占用 | 租期 / 持久化 |
| E05 | P2 | 已接受 operation 的任务缺少在线监督与收尾 | HTTP / 任务生命周期 |
| E06 | P2 | FLOW 到期清理的原子条件缺少时间戳 | 用户态 / 内核 |
| E07 | P2 | 持久 TCP guardian 越界执行 UDP 分片策略 | 活动策略 / 持久保护 |
| E08 | P2 | 同名 LAN 接口重建没有完整资源恢复协议 | 接口 / socket / cleanup |
| E09 | P2 | 单 flow 预留包含全表回收，批量操作重复扫描 | BPF 控制 / 维护 |
| E10 | P2 | auto 预览与真实选择的驻留、容差语义漂移 | 决策 / 解释 |
| E11 | P2 | 控制命令和错误通过路径、JSON、字符串反复解释 | 协议 / 领域 |
| E12 | P2 | DNS 应用错误与代理节点健康错误混用 | DNS / 出口健康 |
| E13 | P2 | DNS 多层重试没有单查询总预算 | 重试 / 并发容量 |
| E14 | P2 | 累计计数身份不断增长，缺少容量和保留模型 | 会话 / 统计 |
| E15 | P2 | Prometheus 丢失采样完整性且另走一套统计归属 | 观测 / 展示 |
| E16 | P2 | Rust、OpenAPI、公共 TS 与页面 TS 契约已不一致 | API / 前端 |
| E17 | P2 | 两层幂等键管理在页面切换时失去恢复语义 | 页面 / 连接状态 |
| E18 | P2 | 只处理最后一条 SSE 事件会遗漏批次内失效通知 | 事件 / 查询缓存 |
| E19 | P2 | 部署工具使用不同 YAML 规则重写用户配置 | Python / Rust 配置 |
| E20 | P2 | 本地 SS 背压补丁缺少针对原触发条件的确定性回归 | vendor / 测试边界 |

## 3. 状态正确性与恢复

### E01 · 启动构造器提前改写持久代理选择

**依据：** [`group/mod.rs:215`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/group/mod.rs#L215) 的 `with_store_and_options` 在加载选择、构造内存状态后立即 `replace_selections`；[`store.rs:288`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/store.rs#L288) 用全表替换保存筛选后的覆盖值。启动在 [`supervisor.rs:48`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/supervisor.rs#L48) 调用它，早于 `bootstrap_inputs`、真实规则编译和 BPF 加载，随后第 73 行再次调用。

**场景与影响：** 原配置有 API 选择覆盖 `Proxy -> hk1`；磁盘上的新 YAML 合法但移除了 `hk1`，随后 provider 准备或 BPF 加载失败。启动没完成，旧覆盖已被删除，恢复旧 YAML 也无法恢复它。有待恢复配置 intent 且磁盘 YAML 仍合法时，第一次构造还发生在选择冻结配置之前，可能先按磁盘配置清理恢复所需的状态。

**已有保护及缺口：** 热重载 `prepare_reload` 不写库，启动发布也已有 [`bootstrap.rs:161`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/bootstrap.rs#L161) 的失效覆盖清理事务和 revision 推进。问题是构造器的更早写入绕过了这条正确路径，使后面的事务看不到已删记录。

**建议：** 构造器只加载和生成内存状态；将无效覆盖清理统一交给配置发布事务，收窄旧的直接持久化入口。

**验收：** 在启动的 provider、编译、BPF 加载阶段分别失败，数据库选择及 revision 不变；成功发布才清理并审计；恢复冻结配置时不受未发布磁盘配置影响。

### E02 · 纯 select 节点熔断后没有自动恢复闭环

**依据：** [`group/mod.rs:623`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/group/mod.rs#L623) 的 `failure_at` 达到默认三次失败后设置 `available=false` 和 `next_probe`；[`schedule:917`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/group/mod.rs#L917) 对 `Select` 返回 `None`；`due_targets` 只遍历已存在的探测计划；[`resolve_uncached:1040`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/group/mod.rs#L1040) 对不可用节点直接拒绝，未检查退避是否已结束。

**场景与影响：** SS 节点仅由 select 或嵌套 select 引用，没有 auto/fallback/lb 祖先提供计划。短暂网络故障触发熔断后，即使远端恢复，新连接仍在选择阶段失败；相同定义热更新还会继承不可用状态。

**已有保护及缺口：** 主动探测组、已有在途成功、管理员手动测速或重启可以恢复。select 不自动换成员是合理语义，但不能因此没有“重新尝试同一个成员”的机会。此项不涉及 DIRECT 被动扣健康：现有代码仅对真实代理节点报告被动失败。

**建议：** 为无探测计划的不可用节点建立有限退避恢复，或允许退避到期后的单次半开连接；健康状态转换必须保证恢复执行者存在。

**验收：** 纯 select 达阈值后能自行恢复原成员；失败持续时保留退避；并发恢复尝试有上限，热更新不丢恢复计划。

### E03 · intent 创建后的普通错误出口可能留下无人处理的发布状态

**依据：** [`publication.rs:134`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/publication.rs#L134) 在配置 intent 已持久化后设置 `updating=true`，然后 `set_phase(...).await?`。若写入失败，会直接返回普通错误。第 168、179 行的回滚收尾也先 `fail_intent(...).await?`，成功后才清标志。[`reload.rs:275`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/reload.rs#L275) 只将 `FatalReloadError` 交给 supervisor 停机，其他错误按普通拒绝继续服务。

**场景与影响：** 上述位置出现一次性数据库写失败，数据库随后恢复，但 pending config intent 和更新标志可能留下。新的控制 intent 被正确阻止，旧 intent 却没有在线处理者，控制面可能持续不可用直至重启。第一个例子尚未应用新配置，不应误称为新旧配置已经混用。

**已有保护及缺口：** pending intent 的写入隔离、重启恢复、内核回滚失败转 fatal、最终发布不确定转 fatal 都已实现；缺少的是 intent 准备之后**每一个退出分支**都遵循相同收尾规则。

**建议：** 用小型发布阶段对象表达 `Prepared → Applying → Applied → Confirmed / RecoveryRequired`。应用前错误须确认 fail intent；无法确认收尾时走受监督恢复或 fatal，不能返回普通拒绝后遗留状态。

**验收：** 在 set_phase、fail_intent、最终 publish 注入故障，结果只能是确认回滚、受监督恢复或停止待重启恢复；operation、updating、generation、outbox 与运行态一致。

### E04 · DHCP 分配器没有使用最长 ACK 承诺判断地址占用

**依据：** [`dhcp/mod.rs:500`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dhcp/mod.rs#L500) 保存本次租期 `expires_at`，同时在 identity 中保留最长 `ack_deadline_ms` / `ack_expires_at`。但 [`cleanup:262`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dhcp/mod.rs#L262) 只按 UTC 的 `expires_at` 删除租约及 identity；[`persistence.rs:85`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dhcp/persistence.rs#L85) 的 SQL 清理和 [`store.rs:177`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/store.rs#L177) 的恢复查询也只按 UTC 到期判断。

**场景与影响：** 服务器时间向前跳，客户端实际持有的租约还没结束；或者租期从一小时缩短为一分钟，新短租 ACK 已落盘但发送失败/丢失，客户端仍按旧 ACK 使用地址。分配器可能先删除占用，再把 IP 分给另一 MAC，即使记录过的最长承诺仍未结束。

**已有保护及缺口：** ACK/identity 同事务、单 actor、撤销 guard 的 boottime 保护均存在。已有“短续租保留最长承诺”测试随后验证的是 revoke；普通自然到期和重新分配没有使用同一保护条件。

**建议：** 统一租约占用判断：同 boot 用最长 ACK 的单调截止时间；跨 boot 明确可信 UTC 与保守恢复策略。分开“本次对外租期”和“服务器不得复用地址的截止时间”，让内存、SQL、恢复和视图共用语义。

**验收：** 时钟跳变、短 ACK 丢失、同 boot 重启及跨 boot 恢复时，在承诺截止前不能把地址发给另一 MAC，截止后可以正常回收。此项需故障注入确认，本轮未发包复现。

### E05 · 已接受 operation 的任务缺少在线监督与收尾

**依据：** [`server/operations.rs:148`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/server/operations.rs#L148) 持久化 accepted operation 后，用不保存 JoinHandle 的 `tokio::spawn` 执行。第 180 行 start 失败直接退出；第 198 行 finish 失败只记日志。[`automation.rs:37`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/automation.rs#L37) 也有独立 start/execute/finish 路径，忽略最终 finish 结果。

**场景与影响：** 接受之后、start 之前的短暂存储故障即可留下 pending；finish 失败则可能留下 running。任务已退出，同幂等键只重放原 operation，不重新取得处理权，客户端可能一直轮询。

**已有保护及缺口：** 接受与幂等绑定事务、执行并发许可、重启时 `recover_interrupted` 都存在。缺少的是进程继续存活时的任务收尾。它与 E03 不同：此处尚未创建任何业务 intent 也能发生。

**建议：** 由轻量 operation runner 统一 HTTP/自动入口，持有任务并监督退出；对无副作用的 start 和已有结果的 finalize 做有界重试，区分业务已执行、intent 未确认和根本未执行，避免直接重跑副作用。

**验收：** start/finish 写失败、任务 panic/取消后，无需重启即可查询终态或明确恢复状态；相同幂等键始终对应原操作，副作用不重复。

## 4. 内核与主机资源边界

### E06 · FLOW 到期清理的原子条件缺少时间戳

**依据：** [`bpf/flows.rs:59`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/bpf/flows.rs#L59) 先找过期 entry，再二次读取比较，随后发送 `CONTROL_EVICT`。控制命令只传 key/cookie；[`eBPF main.rs:213`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway-ebpf/src/main.rs#L213) 在锁内只核对 cookie，未核对期望 `last_seen_ns`。数据包会刷新同 cookie 的时间戳。

**风险场景：** 数据包恰好在用户态二次读取后、控制程序取锁前刷新时间，控制程序仍可能淘汰已重新活跃的 FLOW。UDP 后续包可能重新按策略建流；TCP 进入 FLOW 丢失处理路径。**这是静态确认的竞态窗口，未测量发生频率或复现最终业务影响。**

**已有保护及缺口：** cookie CAS 防止误删新 incarnation，SESSION_META/guardian 保护代理 TCP；它们不能证明同 incarnation 仍满足过期条件。

**建议与验收：** 把过期清理与人工失效区分，在 FlowLock 内同时验证 cookie 和期望时间戳/截止条件。定向交错 touch 与 eviction，确保活跃 entry 保留，旧 cookie 不影响新流，TCP FIN 固定截止保持有效。

### E07 · 持久 TCP guardian 越界执行 UDP 分片策略

**依据：** [`packet.rs:92`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway-common/src/packet.rs#L92) 为 TCP/UDP 分片返回 Packet；[`xgateway_guard:403`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway-ebpf/src/main.rs#L403) 在检查 TCP/guard 前就丢弃所有 fragmented Packet。普通 classifier 的 PASS 转为 TCX_NEXT，后置 guardian 仍执行；[`attachment.rs:279`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/bpf/attachment.rs#L279) 停机只移除普通 classifier，持久 guardian 保留。

**场景与影响：** 面向网关本机、主 classifier 本来允许的 UDP 分片仍可能被 guardian 丢弃；普通 classifier 卸载后，这项 UDP 行为继续存在。它超出了持久 TCP 终止保护的职责，也与 README 声明的“非本机 IPv4 分片丢弃”边界不同。上述包路径由代码推得，尚未发包复现。

**已有保护及缺口：** 持久 guardian 和对不可判定 TCP 分片的保守保护有用途，不能通过直接卸载 guardian 来修复。

**建议与验收：** 将 guardian 范围收窄为 TCP，活动期间 UDP 策略由 classifier 管理。覆盖 guard 空/非空、classifier 在线/卸载、本机/跨 LAN/外部 UDP 分片，同时保证旧 TCP 包与新 SYN 交接没有保护缺口。

### E08 · 同名 LAN 接口重建没有完整资源恢复协议

**依据：** [`reconcile_attachment:56`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/bpf/attachment.rs#L56) 可识别新 ifindex 并更新 BPF；HostManager 按当前接口名修复地址。最终 [`management/host.rs:90`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/management/host.rs#L90) 只合并 host/attachment 检查。DHCP socket 在 [`dhcp/mod.rs:640`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dhcp/mod.rs#L640) 绑定设备后持续复用；[`network.rs:344`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/network.rs#L344) 缓存启动时 AddressMessage，cleanup 第 492 行仍用该旧对象。

**场景与影响：** VLAN/虚拟接口删除后同名重建，ifindex 改变。repair 更新了地址和 BPF，退出清理账本仍指向旧实例；DHCP 没有 rebind 协议，“host 同步”不能证明整个 LAN 服务恢复。清理账本脱节可从代码确认，旧 socket 在具体内核事件下的表现需 netns 验证。

**已有保护及缺口：** 主动变更 LAN 拓扑要求重启，但同一配置下接口实例变化已经被 BPF 修复路径接受，配置 diff 无法涵盖它。

**建议与验收：** 短期检测实例变化并明确返回需要重启。后续以每 LAN 的资源 owner 管理 ifindex、socket、地址与 cleanup 记录，统一发布新一代资源。隔离环境中删除重建接口，验证 DHCP 收发、BPF、退出清理及其他 LAN 不受影响。

### E09 · 单 flow 预留包含全表回收，批量操作重复扫描

**依据：** [`reserve_tcp_guard_new:18`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/bpf/protection.rs#L18) 每次都核对接口并 `reclaim_guards`；第 83 行扫描 TCP_GUARD 和 SESSION_META。后者 `.filter_map(...).take(10_000)` 限制匹配结果数量，不能限制遇到大量存活项时的扫描步数。[`safely_close_target:119`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/maintenance.rs#L119) 和 session termination 对多条流重复走此路径。

**影响：** N 条终止请求、M 条 map entry 可产生近似 N×M 的重复扫描，并占用共享同步 BPF mutex；每秒维护也存在完整清理。新会话注册、DNS map 写入和管理读取会竞争同一资源。**结构和锁范围已确认；实际延迟、吞吐损失尚未测量。**

**已有保护及缺口：** FLOW batch cursor、不完整扫描时保守延后回收都应保留；它们不等于一次批量操作具有工作预算。

**建议与验收：** 批量操作先做一次 preflight/reclaim，再执行 N 次窄范围 CAS；维护采用跨轮 cursor 和扫描/删除预算。先观测 syscall 数与锁等待，验证扫描接近 M+N，再决定是否引入串行 BPF worker；容量不足、批量回滚和持续保护语义不变。

## 5. 决策、协议与观测抽象

### E10 · auto 预览与真实选择的驻留、容差语义漂移

**依据：** 核心 [`group/mod.rs:1105`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/group/mod.rs#L1105) 会在 minimum_dwell 满足且延迟改善超过 tolerance 后改选；[`views/selection.rs:169`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/views/selection.rs#L169) 只要当前成员可用且非 REJECT 就 `selected.or(best)`，没有这两个判断。`GroupSnapshot` 也没有判断驻留所需的 `switched_at`。

**场景与影响：** auto 当前为 a，健康数据表明 b 明显更快，驻留已满但尚无新业务连接触发重新选择；预览仍确定为 a，同一状态下核心会选 b。这不是要求预测未来健康变化，而是同一捕获状态的两套计算已有差异。

**已有保护及缺口：** round-robin 不消耗真实游标、缺输入返回 indeterminate、DAG 缓存和 REJECT 优先级已有处理；共享 hash/ring 辅助函数尚不足以共用策略语义。

**建议与验收：** 抽取输入为不可变状态、连接上下文和显式时间的决策核心，实时路径提交变化，预览输出解释。短期缺少时间证据时不要返回假确定性。覆盖驻留/容差边界、失效、REJECT 恢复和嵌套组的决策等价性，并确认预览无副作用。

### E11 · 控制命令和错误通过路径、JSON、字符串反复解释

**依据：** [`api/mod.rs:22`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/mod.rs#L22) 的 `Command` 保留 HTTP method/path/query 和任意 Value；[`write_validation.rs:7`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/server/write_validation.rs#L7)、runtime `execute_inner`、automatic_command 分别解释路径。已出现自动 provider 更新使用 `provider.update`、HTTP 使用 `rule_provider.update` 的名称差异。更直接的行为损失是 [`reload.rs:281`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/reload.rs#L281) 用 `anyhow!("{error}")` 擦除结构化错误，再由 `map_error` 按 substring 猜 code。

**影响：** [`resources/mod.rs:95`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/resources/mod.rs#L95) 已构造的安全容量/重试 details 在 reload 返回路径丢失；新错误若未加入字符串表可能变成 500。添加一个命令需同步多个路由分支、字段读取、操作名称和校验约定，类型系统无法约束这些同步。

**已有保护及缺口：** HTTP 校验严格，`ApiError` 已有 code/status/details，map_error 也能保留未被擦除的类型。问题不是要求放开错误全文：配置和秘密脱敏仍是必要约束。

**建议：** 先保留原错误类型，统一安全错误类别；再逐条将通过 HTTP 校验的输入转为 `ControlCommand` 枚举，路径解析留在适配层。自动任务调用同一命令构造器，业务层返回具名结果，operation 名称由命令定义。

**验收：** 真实 reload 的 rate/budget 错误保留 details；增加上下文不改变 code/status；HTTP 与自动入口有相同命令名称、校验和结果，日志不暴露秘密。

### E12 · DNS 应用错误与代理节点健康错误混用

**依据：** [`ProxyDnsTransport::exchange_with:253`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/proxy/transport.rs#L253) 将整个传输 Result 映射为节点成功/失败。UDP 返回前做来源/ID 等检查，完整 DNS 解码在后层；TCP/DoT/DoH 在 [`stream.rs:262`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dns/stream.rs#L262) 已完整验证，DoH 还验证 HTTP 状态和 Content-Type，这些应用错误也触发代理被动失败。

**场景与影响：** 正常 SS 链路转发的 DoH 服务连续返回 503，可能使共享 SS 节点被判不可用，影响无关业务。切换 UDP/DoH 还会改变同类错误的健康口径。错误 UDP 响应最终仍会被 DNS 层拒绝，不能把它描述为绕过响应校验。

**已有保护及缺口：** 无效 stream 帧不能回池，DIRECT 不被当作 SS 节点扣健康，REJECT 已有类型化终止错误；这些应保留。

**建议与验收：** 区分代理连接、TLS 对端、HTTP 上游、DNS 格式/匹配、超时及策略拒绝；分别决定连接复用、上游重试和节点健康。HTTP 503/错误 question 不应误伤健康代理，真实代理失败仍触发熔断；超时统计也应取自类别而非字符串。

### E13 · DNS 多层重试没有单查询总预算

**依据：** [`dns/mod.rs:474`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dns/mod.rs#L474) 逐服务器重试；[`transport.rs:177`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dns/transport.rs#L177) 逐 bootstrap 地址重试；代理路径也逐地址重新给予超时。业务 [`server.rs:65`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dns/server.rs#L65) 共享 1024 permits，查询外侧没有总 deadline。TCP 读/写帧超时不覆盖 query；诊断路径已有自己的总预算。

**场景与影响：** DIRECT 配置中 8 个服务器各 2 个无响应地址，按默认单次 3 秒可累积约 48 秒，尚未计额外协议回退；这是串行预算推算，未实测。故障查询长时间持有 permit，容量满后新请求在入口被丢弃。

**已有保护及缺口：** 单次超时、并发上限和停机取消都存在，因此并非无限任务或无限等待；缺的是冗余地址数量不能任意放大单查询占用时间的约束。

**建议与验收：** query 建立绝对 deadline，下传服务器、bootstrap、协议回退和池重连，每层使用剩余预算。增加地址数不突破总预算，超时释放 permit，REJECT 继续立即终止，不必同时引入并发竞速。

### E14 · 累计计数身份不断增长，缺少容量和保留模型

**依据：** [`sessions.rs:50`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/proxy/sessions.rs#L50) 的 CounterKey 包含 generation、rule、group、node 和 definition；[`registry.rs:271`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/proxy/sessions/registry.rs#L271) 为每个新组合插入 `attributed_counters`，在当前 SessionRegistry 生命周期内持续保留。现有 prune 清理会话行，没有清理此表。另 [`traffic.rs:23`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/proxy/traffic.rs#L23) 的进程全局 REGISTRY 按 group/node 名累积，也没有保留策略。

**场景与影响：** 长期运行并反复发布代次、变更规则/节点会增长统计 key，即使活跃与关闭会话都在容量内。管理视图每次复制、聚合整个 attributed 表，成本跟历史组合数增长。这里确认缺少上限和回收路径，不声称已发生 OOM。

**已有保护及缺口：** 活跃/关闭 session、历史配置与 BPF map 有容量策略；它们不会自动约束另存的累计计数。直接删计数会破坏累计语义，不能当作普通缓存随意淘汰。

**建议与验收：** 定义 instance 累计总量、活跃代次明细和归档明细的保留关系；对明细 key 设预算、归档/聚合或显式 overflow，不影响总量与现存会话。长序列 reload 后内存 key 数可控，API 能表达已归档/不完整，当前代次计数仍正确。

### E15 · Prometheus 丢失采样完整性且另走一套统计归属

**依据：** [`runtime/metrics.rs:16`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/metrics.rs#L16) 对 `bounded_stats` / `bounded_flows` 直接取 `.items`，丢弃 complete/scanned。[`sampling.rs:22`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/bpf/sampling.rs#L22) 达 10,000 条、50,000 次扫描或 100ms 即返回不完整；metrics 仍输出 `xgateway_flows` 等无完整性说明的值。第 115 行还使用旧的按名称全局 traffic registry；API 使用按 definition/generation 归属的 session 计数。

**场景与影响：** 大表或高变动时，监控消费者无法判断流数量只是样本。节点同名换定义后，Prometheus 名称聚合与 API 定义归属也难直接对齐。已采到的单条计数本身未必错误，问题是总体完整性和身份语义未随数据输出。

**已有保护及缺口：** API `/stats` 已保留 complete、sample 值和未知状态，数据面 overflow 也已有指标；样本不完整与计数容量 overflow 是两种不同情况。

**建议与验收：** 提取共享观测模型，由 API/Prometheus 分别渲染；明确 instance、定义身份、累计/样本、完整性。保留已有按名称累计指标的兼容语义，避免将无限历史 generation/definition 直接扩成指标标签。截断采样应有显式指标或命名，不能冒充完整总量。小容量/限时采样夹具及同名换定义场景中，两个出口的语义可核对。

## 6. 前端和跨语言契约

### E16 · Rust、OpenAPI、公共 TS 与页面 TS 契约已不一致

**依据：** [`api/types.ts:201`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/api/types.ts#L201) 的 Rule counters 允许 boolean、不允许 number；[`serviceTypes.ts:78`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/pages/serviceTypes.ts#L78) 的同类字段允许 number、不允许 boolean。实际 [`statistics.rs:188`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/management/views/statistics.rs#L188) 输出数值 open，第 231 行输出布尔完整性。DNS answers 又分别为 Json[]、string[] 和 OpenAPI 的任意 items。[`openapi.rs:489`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/openapi.rs#L489) 的宽松 schema 没有要求列表消费者依赖的 items/snapshot。

**影响：** TS 构建通过不代表 wire contract 一致。维护者要同步 Rust JSON、手写 OpenAPI 和多份 TS；缺字段/改类型不一定被发现。不能据此宣称当前 daemon 实际遗漏列表字段。

**已有保护及缺口：** 已有部分明确 schema、OpenAPI 检查、身份/operation 运行时形状检查和 TS 编译。缺少的是实际返回值、schema 和消费者模型的同一来源。

**建议与验收：** 先收敛分页 envelope、rules counters、DNS cache，明确 required/nullability，删除页面重复 wire type；再从唯一契约生成 TS 或 schema。真实 Rust fixture 应通过契约校验，删除 snapshot 或改变 counter 类型应失败，生成物漂移可被现有 CI 检出。

### E17 · 两层幂等键管理在页面切换时失去恢复语义

**依据：** [`useGateway.tsx:258`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/hooks/useGateway.tsx#L258) 在连接范围保留未确认请求的恢复键，但显式 `idempotencyKey` 优先；[`ServiceUi.tsx:125`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/pages/ServiceUi.tsx#L125) 又保存页面级 map，并在第 157、165 行生成、传入自己的显式键。

**场景与影响：** 清 DNS 缓存已被接受，响应全部丢失；用户离开页面查看操作中心，再返回重试。页面 map 已丢，新键覆盖连接层留存的旧键，服务器可接受第二次清理，连新产生的缓存也被清掉。重复执行依赖“首次已接受但响应未知”等条件，本轮未模拟网络丢包。

**已有保护及缺口：** 当前页面内和客户端自动重试都会复用键，mounted/client/ticket 保护旧响应；问题是两个生命周期管理同一个业务恢复状态。

**建议与验收：** Provider 统一管理签名、键和 accepted operation ID，页面只持操作句柄，明确区分恢复与主动新操作。跨路由重试仍用原键且只有一个 operation，确认完成后主动再执行才生成新键。

### E18 · 只处理最后一条 SSE 事件会遗漏批次内失效通知

**依据：** [`events.ts:49`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/api/events.ts#L49) 在同一 read buffer 中逐条同步分发事件，Provider 累积日志；[`useQuery.ts:79`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/hooks/useQuery.ts#L79) 和第 147 行只取 `events.at(-1)`，查询/列表 hook 仅判断最后一项。

**场景与影响：** 同批次先 `group.switched`、后无关 DNS 事件，若这批更新合并成一次 React 渲染，组视图只看到尾项，未刷新也未标 stale。完整事件仍在日志中，Last-Event-ID 也已前进，传输重放不能补回消费遗漏。

**已有保护及缺口：** 500ms 合并、重连重放、snapshot_required、列表冻结快照都已有；它们解决传输和分页，不保证应用消费了每条失效通知。

**建议与验收：** 将展示日志与失效分发分开，在 Provider 按 family 累加 revision，另设全局 resync revision；或按消费游标遍历新增事件并处理截断。一个 chunk 交错多个 family、resync 后跟无关事件、超过日志窗口时，相关视图均正确失效，冻结分页规则保留。

### E19 · 部署工具使用不同 YAML 规则重写用户配置

**依据：** [`config.rs:18`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/config.rs#L18) 明确 strict_booleans、拒绝重复键；已有用例接受 `name: on` / `via: on` 字符串。[`web.py:68`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/deploy/python/xgateway_deploy/web.py#L68) 却用默认 PyYAML safe_load/safe_dump 读写整份配置，标量规则不同，未加引号的 on 会被当布尔值。

**场景与影响：** 对合法的 LAN/组名配置执行 `--enable-web`，Python 可拒绝它或改变非 API 字段的解释。与“只修改 API 设置”的承诺不一致。

**已有保护及缺口：** [`setup.py:135`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/deploy/python/xgateway_deploy/setup.py#L135) 停服和写入前调用 daemon --check，常见结果是维护失败、旧服务保留，不能宣称必然静默损坏。

**建议与验收：** 先统一 YAML resolver、重复键与非 API 字段保留规则；后续由 Rust 配置模块提供受限修改入口，Python 专注部署编排。两端共享 on 等标量、重复键和引用用例，启用 Web 前后业务字段语义一致。

### E20 · 本地 SS 背压补丁缺少针对原触发条件的确定性回归

**依据：** [`aead_2022.rs:698`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/vendor/shadowsocks/src/relay/tcprelay/aead_2022.rs#L698) 的补丁保存 plaintext_len，防止底层 Pending 后调用者扩大输入，错误返回本次 buf.len() 而确认未消费字节。现有 [`proxy/tests/transport.rs:15`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/proxy/tests/transport.rs#L15) 使用固定缓冲区 write_all；CI 专门执行的 vendor lib 回归针对 padding 下界，未确定构造“Pending 后输入变长”。

**影响：** 当前补丁不因此被判错误；风险在于 vendor 升级/rebase 时重新带入已知字节丢失，却没有稳定失败的最小回归。保留的 vendor integration targets 还引用 manifest 已移除的 env_logger，默认 workspace 和 --lib 检查不会发现该维护入口问题。

**已有保护及缺口：** 已保留上游来源、原始 manifest、校验和及补丁说明，也有真实三 cipher TCP/UDP 和握手测试。需要补的是精确触发条件及可执行的 vendor 维护范围。

**建议与验收：** 用可控 AsyncWrite 在部分写后返回 Pending，再给扩大的输入，覆盖首帧/后续帧；还原旧长度返回行为后用例必须确定失败。沿用现有 vendor 测试 job；声明的测试目标要么具有完整依赖闭包，要么明确仅作参考，避免直接增加依赖外网的整套上游测试。

## 7. 后续工程项与待专项核查项

以下不应挤占前述状态正确性修复，但也有具体位置可继续处理。

| 项目 | 代码依据与边界 | 后续动作 |
|---|---|---|
| P2：主机 ownership 缺少释放代次 | [`ownership.rs:64`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/api/host/ownership.rs#L64) 保留首次 sysctl baseline；[`network.rs:474`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/network.rs#L474) 正常清理未释放记录。stop 后管理员改值，再 start/stop 仍可能恢复第一次的值。host_id 和 compare-before-restore 已有，但不能区分干净释放与崩溃遗留。 | 先明确永久托管还是每次接管；为正常释放/崩溃恢复分别建模，用 acquisition epoch 或 released 状态核对。 |
| P2：慢查询可能被轮询持续取消 | [`useQuery.ts:85`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/hooks/useQuery.ts#L85) refresh 改 revision 后 abort 当前请求；[`OverviewPage.tsx:38`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/pages/OverviewPage.tsx#L38) 每 5 秒刷新统计。耗时持续 6 秒的请求可能始终无结果。 | 同查询在途只记 dirty，完成后最多补发一次；查询身份变化仍立即取消。验证慢响应和高频事件最终能够收敛。 |
| P2：--force 使用错误的旧 UDS | [`setup.py:121`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/deploy/python/xgateway_deploy/setup.py#L121) 非 enable-web 路径把 previous_socket 写死为默认值；活动旧服务使用自定义 UDS 时，替换在停服前失败。 | 分别从旧/新配置取得 readiness 端点，回滚后核对旧端点与旧 digest。现有失败位置保护了活动服务，应保留。 |
| P3：冻结续页仍依赖实时采集 | [`views/mod.rs:53`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/runtime/management/views/mod.rs#L53) 在 cursor 分支前等待 commit_gate、读 metadata/selections/pending。冻结结果没变，但续页受无关数据库故障影响。 | server 将首次 capture 与经验证 cursor 的缓存读取分开，保留身份、签名、查询和过期校验。 |
| P3：SSE 无空闲超时 | [`events.ts:49`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/web/src/api/events.ts#L49) 可一直等 read；live 状态没有 heartbeat deadline。正常 EOF/错误重连已实现。 | 对首帧和空闲设置独立 watchdog，静默断流进入现有重连流程，处理后台标签页计时暂停。 |
| P3：DNS policy 匹配仍持独占锁 | [`dns/mod.rs:88`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/xgateway/src/dns/mod.rs#L88) 在 selectors mutex 内执行已编译 selector 的只读匹配。预编译已存在，实际吞吐影响未测。 | 锁内仅取 Arc，锁外匹配；后续直接将编译后的 policy 放入不可变 snapshot，再测并发尾延迟。 |
| P3：裸打包入口缺少产物来源核对 | [`release_artifacts.py:45`](https://github.com/kenxx/xgateway/blob/a66ddd19426c89218c308c581de07c277c5d2594/scripts/release_artifacts.py#L45) 用当前版本给已有 ELF 打包，主要校验架构；旧 target/dist 可混入本地包。正式 CI 固定 checkout 后完整构建已有缓解。 | 统一 source SHA、版本、架构及 payload hash 的构建记录，裸打包核对记录；复用现有发布流程。 |

## 8. 建议实施顺序和完成标准

**第一阶段：先闭合已有状态机。** 分别处理 E01/E03、E02、E04；每个改动先有原路径失败的定向回归，再修最小入口。E05 与 E03 可共享 operation owner，但不要用“统一 runner”扩大成全控制面重写。

**第二阶段：修复跨边界行为。** E06/E07 走真实 Linux 包路径及交错验证；E08 先明确需要重启的边界；E10/E12/E17/E18 分别收敛决策、失败分类、幂等状态、事件消费。优先处理已经能说明具体差异的用例，再推广抽象。

**第三阶段：收敛契约和资源预算。** 按资源逐步推进 E11/E16，保留 API 兼容；给 E13/E14 建立可配置或明确固定的预算；E09/E15 用可重复负载和观测数据决定后续优化。部署/vendor 项沿现有 CI 补最小契约和回归，不为每项新建 workflow。

每项关闭时应在对应 PR 记录：

- 哪个不变量由哪个模块唯一负责，删去了哪条重复入口或补齐了哪条恢复路径。
- 原触发条件如何验证，已有正常路径及失败保护是否继续成立。
- 兼容性或迁移影响；若仅缩小了支持范围，应同步 API、配置和部署说明。
- 性能优化提供相同环境、配置、流量下的数据；未测试的场景仍明确保留。

本清单不覆盖实际 PVE/VLAN 拓扑、运营商链路、硬件 offload 差异或全部内核版本；也不把上轮已修复的 DIRECT/REJECT 诊断归属、REJECT 终止重试再列为未解决问题。后续修复应从此基线逐项确认，避免代码演进后仅按旧行号机械修改。
