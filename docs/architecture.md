# 代码结构与职责

xgateway 的用户态代码按领域和资源所有权组织。模块门面保留稳定的导出路径，内部实现按职责放在子模块中；HTTP 层、运行时发布和内核资源操作分别维护自己的边界。

## 模块地图

| 模块 | 职责 |
|---|---|
| `config/` | 配置类型与默认值、分领域校验、时长编码和秘密脱敏；解析不会修改宿主网络 |
| `runtime/` | 启动与恢复、服务监督、配置准备/发布/回滚、监听器与资源维护 |
| `runtime/management/` | 将 API 命令适配到运行中的网关；捕获一次观测，再交给各领域视图渲染 |
| `runtime/resources/` | 运行时资源准备、激活与清理，配置发布仍由运行时统一负责 |
| `api/server/` | HTTP 路由、身份边界、请求校验、响应、监听器和 SSE |
| `api/server/static_ui.rs` | TCP 同源静态页面；限定资源路径、文件类型和体积，不接管 API 路由 |
| `api/views/` | 不可变读取模型、过滤与分页参数、规则与选择预览、脱敏输出 |
| `api/persistence/` | operation、幂等、generation、commit intent、selection、audit、event outbox 和保留策略 |
| `api/history/` | 定义归档、容量配额、引用及垃圾回收；为旧 generation 提供可解释元数据 |
| `api/host/` | 宿主状态观察、命令执行、nftables 解析、所有权判定和修复计划 |
| `proxy/sessions/` | session 不可变归属、计数、生命周期、TCP/UDP 终止及回滚 |
| `bpf/` | BPF 加载与 attachment、map ABI、策略/DNS/flow 操作、持续 TCP 保护与采样 |
| `dns/`、`dhcp/`、`group/`、`rules/` | 各自领域的协议、业务状态和规则判定 |
| `scripts/release/` | 版本同步、GitHub API、发布计划、产物校验和 draft 发布 |
| `deploy/python/xgateway_deploy/` | 安装配置、宿主前置检查、包升级/移除生命周期 |
| `web/src/api/`、`web/src/hooks/` | 类型化 API、内存凭据、SSE 恢复、操作生命周期和冻结分页 |
| `web/src/pages/`、`web/src/components/` | React 管理页面、权限控制、操作确认及共享控件 |

```mermaid
flowchart LR
  HTTP[API server] --> Backend[运行时管理适配]
  Web[React 管理后台] --> HTTP
  Backend --> Runtime[配置与资源发布]
  Backend --> Store[operation / intent / audit / outbox]
  Runtime --> Domain[DNS / DHCP / group / proxy]
  Runtime --> Kernel[BPF / network]
  Capture[一次观测捕获] --> Views[领域视图]
  Views --> HTTP
```

## 修改代码时的边界

- 路由只处理协议和身份，业务操作通过 `Backend` 交给运行时；不要在 handler 中另建配置发布路径。
- 配置准备可以并行进行，generation 与资源激活/回滚由现有发布流程串行负责。
- selection 的 intent、operation、audit 与 outbox 发布保持同一数据库事务，不能拆成相互独立的写入。
- 读取请求共享一次捕获的配置、flow、统计和 DNS 观测。带 cursor 的继续分页使用已有快照。
- BPF attachment、pin、owner 和持续 TCP 保护由 `bpf/` 管理；代理终止通过既有 flow control 接口调用。
- TCP 和 UDP 共用归属与计数模型，但分别保留持续 TCP 保护和 UDP incarnation 校验语义。
- 内部辅助只在所需模块范围可见。新功能先归到所属领域，只有存在多个真实调用者时再提取共享抽象。

现有测试随职责放入对应模块的 `tests` 子目录，夹具单独维护。生成的 `docs/openapi.json` 是接口产物，来源仍在 `api/openapi.rs`。

## 数据面与判定约束

- 内核完成 IPv4 直连和分流，透明代理流量进入用户态。规则按原始序号首次匹配，域名索引和 IP LPM 的结果也按序号比较。
- DOMAIN 与 DOMAIN-SUFFIX、DNS 查询、API 域名参数共用 IDNA ASCII 规范化；正则和关键词仍按各自表达式语义匹配。
- FLOW 在首包固定规则、出口和 generation，配置或组选择更新只作用于新连接。需要重建时显式终止；TCP 依靠持续保护阻止旧包回落 DIRECT。
- DNS_IP 保存某个 IP 最近一次域名判定；共享 IP 不等于域名身份，无法区分同一 CDN 地址上的不同域名。更新规则时重判映射，不以清空所有缓存替代。
- 多个互不重叠的 LAN 共用规则、DNS 缓存和代理出口，DHCP 身份与流量累计以稳定 LAN 名称隔离。
- 管理候选和 provider 更新使用隔离选择器；准备阶段不发布缓存。测速可显式共享 live DNS，冻结配置准备不读取 live DNS，避免未发布状态泄漏。

## 构建、发布与部署

Changesets 以 `main` 为发布分支。开发代码和 changeset 先通过代码 PR 合并，再由 Actions 生成版本 PR；版本 PR 合并后才编译并公开 Release。产品版本见根 `package.json` 与 `CHANGELOG.md`，由版本 PR 统一维护。

Tar 和 Debian 包共用 `scripts/release_artifacts.py` 的版本、架构和 ELF 检查。两个架构的四个包、各自校验文件和汇总校验全部通过后，draft 才成为公开 Release。

发行包的当前文档和部署 helper 由 `scripts/package_contents.py` 明确列出；历史设计与修复记录留在源码的 `docs/archive/`，测试夹具不随包分发。

部署入口为 Debian 包和 `xgateway-setup`，详见 [部署说明](deployment.md)；版本与发布过程详见 [发布说明](releases.md)。

Web 通过 pnpm/Vite 构建，Deb/tar 包含完整静态资源。`xgatewayd` 的 TCP 管理入口提供页面，API 仍验证 Bearer 权限；UDS 与 metrics 不提供页面。后台开启和只读凭据见 [后台部署说明](web-deployment.md)。
