# xgateway

## 0.2.0

### Minor Changes

- e8c25ef: 为 LAN 添加可选 return-gateway 和 return-networks，支持跨子网 PBR 自动回程，保留 internal-routes 与主表直连路由。

## 0.1.9

### Patch Changes

- da88f90: Add optional per-LAN internal IPv4 routes via a same-LAN Core gateway, retaining source IP and preserving ordinary WAN NAT.

## 0.1.8

### Patch Changes

- e2dfd1a: Allow disabling DHCP per LAN without disabling gateway services. Combine active static reservations with their leases, and show conservative revocation protection without marking DHCP degraded.

## 0.1.7

### Patch Changes

- 2428cc6: Report which policy-routing checks are missing or unknown, and count targets without a probe result. Give snapshot quota errors an actionable Retry-After and correlate them with request IDs in the service log.

## 0.1.6

### Patch Changes

- db4471d: 管理后台概览优先呈现异常组件及排查入口，区分健康检查失败与实时事件断线。手机端可直接查看 DHCP 设备与 IP，展开租约详情并跳转到对应 LAN 和 IP 的流量。流量页将所选时段置于首位，图表支持触屏和键盘选择时间点；移动导航支持键盘关闭和焦点恢复。
  
  继续打磨节点流量口径、配置发布回执、设备到连接排查、操作记录跳转、手机登录、键盘与小屏宽表、策略和缓存确认、分页失败恢复，并按页面延迟加载。
- d0793a9: 减少访问目标报表在 SQLite 查询与 Top N 排序中的重复工作，保留完整匹配流量总量。让事件订阅和会话保留测试直接验证状态与边界，减少固定等待。
  
  继续减少统计和 SSE 的重复编码，给配置监听通知加上容量边界，按规则集隔离自动刷新失败，并改进后端异步测试的确定性。

## 0.1.5

### Patch Changes

- dbb97e2: DHCP 静态租约支持为固定 IPv4 地址指定 SS2022 出口节点。该设备经网关转发的 TCP、UDP 和 QUIC 流量绕过分流规则与代理组，发往网关的 DNS 查询也经同一节点转发。节点故障时阻止直连回退。升级时需同时更新 daemon 和 eBPF 对象，新增或修改出口绑定后需重启服务。

## 0.1.4

### Patch Changes

- 40f0852: Prepare DHCP changes before publishing candidate routing and report possible partial effects when routing is restored after a failed write. Fence DNS replies and cached answers when the upstream policy changes. Track destination traffic coverage per query window. Require an explicit new request when an accepted operation can no longer be queried.

## 0.1.3

### Patch Changes

- fcddaa2: 统一管理后台输入框、下拉框和按钮的字号、行高及尺寸，修复全局字体继承覆盖组件样式的问题，并优化下拉箭头的右侧留白。流量筛选、复选框及图标按钮改用公共控件，保持窄屏布局和键盘操作一致。
- d4c7216: 新增按客户端 IP、目标 IPv4 和 DNS 关联域名统计上下行流量的访问目标明细，支持时间范围及目标筛选、历史持久化与容量不足提示。域名标明为 DNS 推测；需同时升级 daemon 与 eBPF 对象，升级前的目标流量无法补算。

## 0.1.2

### Patch Changes

- bc6e580: 共享不可变规则和 Geosite 分类内容，提前结束无变化的规则集更新；历史归属不再保留完整规则库和编译索引。按存活对象去重计算配置额度，为候选编译预留限额，支持配置预算、准备并发、回收宽限期和失败退避。自动刷新仅更新到期规则集，分批扫描内核引用并保留旧连接定义；后台审计详情在对应记录下展开并直接显示错误。
- b71e192: Fix event-stream reconnection cursors, provider refresh scheduling, traffic-counter retirement after capacity-triggered commits, and lifecycle collection beyond management sampling limits.
  
  Reduce repeated rule parsing, provider and group copies, DNS eviction scans, and event subscriber database polling. Preserve traffic reports during rolling refreshes, share mutation lifecycle handling across management pages, and run backend contract checks when the shared schema changes.
- 04632e6: Make xgatewayd --check validate only the local YAML syntax, schema and static configuration constraints, without network access or reading provider, cache or token files. Full dependency validation remains part of startup and reload.
- d463c0d: 统一域名规则与 DNS/API 的 IDNA 规范化，提前校验节点/组名及 DNS 容量，拒绝超出保留期的流量历史查询；修复初次配置失败后的重试、流量挂载健康报告和后台慢查询刷新。补齐请求体超时契约与共享契约 CI 检查，精简旧测试接口、历史文档及发行包内容。
- 0fc2b33: 优化代理转发与流量统计热路径，复用 UDP 载荷和 SS 节点配置，修复 SS2022 UDP 密码缓存键，改善 TCP 下载与短连接性能，并为 UDP 突发缓冲设置共享内存预算。新增丢包诊断及可复现的 benchmark；远端 shadowsocks-rust 服务的缓存缺陷需在对应服务端同步修复。

## 0.1.1

### Patch Changes

- cc783a9: 保留 5 秒流量采样，将历史数据改为每 30 秒批量提交，过期清理降为每 5 分钟。报表和 Prometheus 叠加未提交增量，保留分钟归属、失败重试与停机提交；限制采样缓冲区大小，并在 API 与 Prometheus 之间共享 5 秒内核扫描缓存，减少重复扫描和数据库写入。
- 7319196: 按采样窗口及数据库版本共享预聚合的待提交流量增量，减少报表与 Prometheus 的重复检查点查询、身份计算和缓冲复制。统计写入复用预编译 SQL 并借用采样数据，客户端 ID 编码保持兼容并避免逐字节格式化分配。覆盖缓存失效、外部并发提交、多次计数回绕和用户归属回归测试。

## 0.1.0

### Minor Changes

- 4fca76d: 新增按 LAN/IP 的双向 IPv4 总流量及按实际代理节点的有效载荷统计，提供 48 小时分钟明细、31 天小时汇总、持久累计、管理后台可视化和 Prometheus 指标，并预留未来用户归属。统计查询使用独立只读连接，避免占用 DHCP/管理写连接。daemon 和 eBPF 对象需一同升级。

### Patch Changes

- 551c881: 修复 Linux 配置监听将只读打开误判为配置变更的问题，避免查看系统状态或读取配置后反复校验、编译规则和写入暂存文件，导致 CPU、内存与磁盘负载升高。正常配置写入、原子替换和监听溢出后的重新检查仍会触发重载。
- 509e59a: Bound audit and traffic history, reclaim reusable database space, and report database capacity pressure. Preserve the failing stage and safe cause of node health probes, distinguish DIRECT health from configured nodes, and show recent probe failures before the unavailable threshold is reached.

## 0.0.3

### Patch Changes

- f7eb22e: 支持将内置 DIRECT 和 REJECT 加入 select、auto、fallback、lb 代理组及嵌套组。完善直连转发、拒绝策略、健康探测、DNS/provider 出口和管理后台的选择展示，保留内置名称并补充配置说明。
- b77a9d0: 重设计 Web 管理界面：统一方角组件、紧凑导航和表格、规整的页面网格，以及更高信息密度的概览、DNS 上游和连接页面。
- 0580ebf: 修复配置发布和操作任务的恢复边界、纯 select 熔断恢复、DHCP 最长租约占用以及 eBPF 流过期和持续保护；限制 DNS 查询总预算与统计明细容量，统一管理页面契约、幂等恢复和事件失效，核对部署 YAML 与发布产物来源，并加入对应回归测试。
- da810f5: 加入进程级文件描述符预算，为 DNS 和管理接口预留容量；资源耗尽时监听器退避恢复，避免关闭整个网关，并避免把本机资源不足误记为代理节点故障。统一 socket 与预算额度的生命周期，补充 FD 观测指标及 systemd 文件描述符限额。
- 56e954c: 支持同一实例服务多个 LAN：新增兼容旧配置的 lans 列表，每个 LAN 独立网关地址、DHCP 地址池、租约与固定绑定，共享 DNS 缓存、规则、出口与 SS 节点。扩展多接口 eBPF、宿主状态修复、配置热更新、管理 API 和后台 LAN 筛选，并迁移旧租约到 default LAN。LAN 之间默认正常路由互通。

## 0.0.2

### Patch Changes

- 4e3aed4: 支持在 DNS policy 中通过 `rule-set:provider-name` 或 `RULE-SET:provider-name` 引用已配置的规则集，复用预编译的域名匹配索引选择 DNS 上游。仅显式配置的 DNS policy 参与匹配，混合集合忽略 IP 规则，并校验引用的 provider 名称。补充配置示例与使用说明。
- 2f9a35f: 支持通过 URL 显式配置 UDP、TCP、DoH 和 DoT DNS 上游，上游协议独立于客户端连接方式。所有协议遵循 DIRECT/代理组策略，支持域名 bootstrap 和 TCP/TLS/HTTPS 连接复用，并在后台展示协议与配置说明。
  
  修复 SS2022 仅发送目标地址的首包随机使用零 padding 导致的偶发连接失败，保留服务器先发数据的协议支持。
- e1b0a7d: 补齐 systemd 服务的 CAP_PERFMON，并移除常驻 daemon 对 CAP_SYS_ADMIN 的依赖：TCX 查询直接读取程序 ID，保护程序恢复通过程序/link pin 获取 FD；基于已有 FD 验证原 TCP_GUARD map 身份，并原子更新保护 link。提供停止服务后显式执行的一次性旧版程序 pin 迁移命令。
  
  修复宿主策略路由检查，将 ip -N -j 返回的数值类型 2（包括数字和字符串）识别为 local 路由，避免 host_state 误报降级及重复规划路由修复。
- b32b2f9: 修复 SS2022 TCP 在发送背压下丢失字节的问题：保存待发送加密帧的原始明文长度，避免把 Tokio 后续追加、尚未发送的字节误报为已发送，导致上传等流量的 TLS bad-record-MAC 错误。

## 0.0.1

### Patch Changes

- 5663e56: 提供管理 API v0.2、xgatewayctl、持久操作和审计、配置候选、稳定分页及 SSE 恢复。
  
  代理 session 具有不可变归属，TCP 终止使用持续内核保护，UDP 终止保留共享 socket；统计按 generation 区分。
  
  增加由 Changesets 驱动的 GitHub Actions 发布：生成版本 PR，合并后构建 Linux amd64/arm64 的 daemon、CLI 和 eBPF，发布带 SHA256 校验文件的 GitHub Release。
  
  按职责拆分运行时、管理 API、持久化、代理会话、BPF 和配置模块。提供 amd64/arm64 Debian 包及首次配置工具，自动处理依赖、私有目录、bpffs 和 systemd 服务；支持配置与数据保留的升级。
  
  增加 pnpm、Vite、TypeScript、React 和 Tailwind CSS 管理后台，提供策略组控制、连接、DNS、DHCP、规则集、配置候选、宿主状态、审计和操作跟踪。由 daemon 同源提供页面，Deb/tar 包含完整静态资源；支持保留已有配置的后台启用工具与只读身份。
  
  更新全部直接 Rust 依赖到当前最新稳定版，同步 Cargo.lock，并适配 Aya、DNS、MMDB、YAML、SQLite、HMAC/SHA 和 Tokio 接口。
