# 工程审查修复记录

> 历史归档：记录当时的设计或验证结果，不作为当前实现与部署契约。现行说明见[代码结构与职责](../architecture.md)、[管理 API](../api-v0.2.md)和[部署说明](../deployment.md)。

日期：2026-10-20。对应 [problem.md](problem.md) 的 E01–E20 及附录七项。
实现分支：`fix/engineering-findings`，基于 `a66ddd1` 和审查文档提交 `d15cc7d`。

## 实现与归属

| 项目 | 已实施的边界 | 回归覆盖 |
|---|---|---|
| E01 | GroupManager 构造只加载选择；持久化清理归配置发布事务；旧直接写入口仅测试可用 | 真实 with_store 冻结配置恢复、provider 准备失败，选择和 revision 保持不变 |
| E02 | select 独占的熔断节点也进入退避恢复调度；每节点单次在途探测 | 嵌套 select、并发领取、退避、热更新、恢复后停止常规探测 |
| E03 | intent 创建后所有普通失败必须确认拒绝；确认失败或发布不确定进入 Fatal/recovery | SQLite trigger 注入 set_phase、fail_intent、publish 失败，验证 fence、revision 和恢复 |
| E04 | 内存分配、SQL 清理、重启加载、revoke、视图和指标使用同一最长占用承诺 | 短续租 ACK 丢失、UTC 前跳/回拨、同 boot 重开、跨 boot 保守恢复、revoke |
| E05 | runner 持有接受与任务交接；业务执行一次；仅重试 start/finalize，失败通知 supervisor | start/finish 瞬时和永久故障、panic、取消、丢失接受响应、重复提交、遗留 intent |
| E06 | 到期清理在内核 FlowLock 内比较 cookie、last_seen 和过期条件；手动删除保持独立语义 | 真实 map/packet 交错中，新流量 touch 后旧过期请求不能删除流 |
| E07 | 持久 guardian 的分片保护限定为 TCP；UDP 分片仍由活动 classifier 按策略处理 | 活动/解绑 classifier、本地/外部、TCP/UDP 分片矩阵 |
| E08 | 同名 LAN 的 ifindex 变化拒绝在线修复并返回 restart_required；清理不碰替代接口 | veth 删除重建后 reconcile/cleanup，检查地址和 sysctl |
| E09 | 每 adapter/protocol 批次检查一次保护能力；批量 reserve；维护每轮有扫描/动作上限 | 批量调用次数、部分失败/回滚、并发 terminate、每轮扫描/删除预算和最终回收 |
| E10 | live 和 preview 共用 auto 纯决策；同一锁内捕获选择、延迟及驻留时间 | tolerance、dwell、纳秒边界、嵌套、REJECT、RR 不变更、缺证据返回不确定 |
| E11 | 统一 CommandRoute/ControlCommand；配置和 provider 输入类型化；保留 ApiError/status/details | HTTP/自动任务同操作名、预条件验证、真实资源错误结构化返回 |
| E12 | 区分 SS 原始连接/I/O 与 TLS、HTTP、DNS 内容、超时等错误 | 真实 SS 链路上的 503、错误 question、证书失败不熔断；SS I/O 故障仍熔断 |
| E13 | 单查询固定 10 秒绝对 deadline，bootstrap、servers、fallback、池重连共享；查询/会话/任务各有容量 | 可控时间、多地址、迟到响应、池失效、真实 TCP/UDP permit 释放 |
| E14 | 明细只保留会话引用和有界闲置记录；全局累计独立；名称累计使用固定容量 ledger | 连续 6000 代次仍有界，全局/活动计数不丢失；名称达到容量后已有累计不变 |
| E15 | 指标保留完整性、scanned/captured；不完整 FLOW 输出 sample；按流代次解释归属；名称累计来自会话计数 | 部分 map sample 不输出假总数，历史名称累计和明细压缩互不影响 |
| E16 | 共享 JSON 契约生成关键 TS 模型和 OpenAPI；分页响应运行时校验；移除页面重复定义 | 真实分页、Node 完整/压缩计数、DNS answers、RuleCounters fixture 和类型漂移 |
| E17 | 连接 provider 唯一持有幂等 key、已接受 operation 和在途 Promise | 丢失响应、跨页面恢复、重复点击共用请求、已接受后轮询失败恢复 |
| E18 | 入口按事件族累积 revision，resync 单独计数；不依赖最后一条事件或 200 条展示窗口 | 同批相关/无关事件、resync 后紧接其他事件、大批事件 |
| E19 | Python 使用 strict boolean/重复键规则；Web 开启只替换 API 源码片段，保留业务 scalar | Rust/Python 共用 YAML fixture、on/off 名称、重复键、alias/merge、原始业务文本保留 |
| E20 | 可控 AsyncWrite 在部分写后 Pending，再扩大 plaintext 重试，覆盖首帧和后续帧 | 三 cipher × 两种帧，共 6 项；旧返回长度实现确定失败，修复版通过 |

相关新增测试分布在 `xgateway/src/**/tests*`、`web/tests`、`deploy/tests`、
`scripts/tests` 与 `vendor/shadowsocks/src/relay/tcprelay/aead_2022.rs`。

## 附录项

- **主机 ownership：** 正常确认恢复后释放记录，下次接管重新采集 baseline；失败和崩溃保留记录用于恢复。真实内核用例覆盖管理员在两次运行间改 sysctl。
- **慢请求轮询：** 同一查询在途只记录 dirty，结束后合并补发；查询身份切换才取消旧请求。
- **旧 UDS：** 备份/核对旧服务使用旧配置端点，新服务 readiness 使用新配置端点。
- **冻结续页：** 认证后直接验证缓存 cursor，保留签名、过滤条件、过期和实例约束；不再读取实时 metadata。
- **SSE 空闲：** 首帧 20 秒、已建立流空闲 45 秒 watchdog，超时进入现有重连；页面恢复可见时重新检查。
- **DNS policy 锁：** 锁内只取 Arc，编译和匹配移到锁外。
- **发布来源：** 新增 `python3 scripts/build-release.py TARGET`，构建全部输入后写入 source SHA、版本、架构和 payload hash；tar/deb 拒绝来源不符或陈旧产物。参见 [部署文档](../deployment.md)。

## 兼容性与运行边界

1. **配置与版本：** 未增加必填 YAML 字段；新增 patch changeset，不直接改版本号或发布 release。
2. **接口重建：** 目前需要重启 daemon，未实现在线重绑 DHCP socket。持久 TCP guardian 保留。
3. **DNS：** 总预算为固定实现常量，不是可配置项。已建立 SS 后的无响应不能证明代理故障，因此归 DNS timeout，不让它单独触发共享节点熔断。
4. **select 恢复：** 无主动组计划时使用现有默认 gstatic URL 和 300 秒基础间隔，仍依赖该探测目标可达。
5. **计数：** 闲置明细保留 4096 条，另保留活动/历史会话引用和写入批次缓冲。压缩后按定义累计值是 `null`，保留 sample 和 `proxy_counters_complete=false`；open 和进程累计保持准确。
6. **名称计数：** 最多收录 8192 个 `(group/node, name)` 身份，已有身份累计不清零。新名称超限进入 overflow；overflow 按归属计数，不能当作不重复业务字节。
7. **Prometheus：** 不完整 FLOW 改输出 `xgateway_flow_sample_*`，监控应检查 `xgateway_map_sample_complete`。已收录的 group/node 累计系列保持名称兼容。
8. **抽象推进范围：** 已统一写命令路由与操作类型，配置/provider payload 已类型化；其他 mutation 仍携带经严格验证的 JSON。共享契约先覆盖分页和已发现漂移的模型，未宣称全部 API 自动生成。
9. **构建：** 正式产物要求干净、已提交源码；原裸打包命令只对已经通过统一入口构建的输出工作。CI 复用现有 job，没有新增 workflow。

## 验证

本次验证结果：

| 验证 | 结果 |
|---|---|
| Rust workspace/all-targets | 496 通过、0 失败；特权 helper 在普通宿主测试中按设计忽略，另在 VM 中执行 |
| Rust 格式与 Clippy `-D warnings` | 通过 |
| vendor lib / 声明的 integration targets 编译 | 10 通过；所有声明目标编译通过，未运行需要公网的上游 integration tests |
| SS2022 旧实现对照 | 隔离源码仅还原 `buf.len()` 返回，6 项背压回归全部确定失败；修复版全部通过 |
| Web Node 回归 / TypeScript / Vite 生产构建 | 14 项回归通过；类型检查和构建通过 |
| 部署 YAML / 旧新 UDS | Python 9 项通过；同一 YAML fixture 的 Rust 侧也通过 |
| 发布来源 | Python 11 项通过，包括真实 tar 打包、manifest 随包携带、陈旧资产拒绝 |
| eBPF 构建 / 对象 schema | 通过 |
| Linux 6.12.107 VM | `XGATEWAY_GUEST_PASS`；真实 TCX、多 LAN、管理 API、重启和 daemon smoke 均通过 |

完整测试日志保存在执行环境 `/tmp/xgateway-engineering-*.log`，
VM 串口记录在 `/workspace/kernel-validation/kernel-tests.log`。
这些路径是本轮验证证据，不属于安装包。可重复执行的入口：

```bash
cargo fmt --all -- --check
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p shadowsocks --lib --locked
cargo check -p shadowsocks --tests --locked
pnpm --dir web test
pnpm --dir web build
PYTHONPATH=deploy/python python3 -m unittest discover -s deploy/tests -v
python3 -m unittest discover -s scripts/tests -p 'test_*.py' -v
./scripts/build-ebpf.sh
XGATEWAY_EBPF_OBJECT=target/bpfel-unknown-none/release/xgateway-ebpf \
  cargo test -p xgateway --lib bpf_object_schema -- --ignored
cargo build -p xgateway --bins --locked
python3 scripts/kernel-vm.py --daemon target/debug/xgatewayd
```

**验证边界：** 不把单测和固定操作预算当作吞吐提升证据；未做性能压测、
浏览器端到端自动化、真实 PVE/VLAN 拓扑验证或全内核矩阵验证。启动持久选择
已验证 provider 失败与冻结恢复；未注入真实 BPF 启动加载失败。打包测试验证
实际 tar 流程及来源拒绝逻辑，不等同于两个架构的完整 release 构建。

维护预算限制的是每轮交付控制逻辑的行数和回收动作数；底层 hash batch 为保持
bucket 游标前进，极端碰撞时会扩大读取缓冲区。因此不把该预算描述为严格的
内核执行时间或每次 syscall 工作量上限。
