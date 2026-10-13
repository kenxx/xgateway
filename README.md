# xgateway

**xgateway 是一个仍处于设计阶段的 Linux VLAN 代理网关项目。** 当前仓库尚无可运行实现；本文档描述的是计划中的目标和架构，不代表功能已经交付。

本文档根据维护者提供的 xgateway 设计稿 v0.2 整理；该设计稿尚未纳入此仓库。

## 项目目标

为单个 SSID 对应的 VLAN 提供三层网关能力，并在 Linux 内核中完成流量分流决策。预期由单进程 `xgatewayd` 管理网络状态、规则、DNS、DHCP、代理和监控：

- 为 VLAN 客户端提供 DHCP 地址、网关和 DNS。
- 根据域名、IP/CIDR、GeoIP、Geosite 和规则集选择直连、阻断或代理组。
- 使用 eBPF 处理数据面分流；直连流量由内核转发。
- 支持 Shadowsocks 2022（TCP 和 UDP）节点及 `select`、`auto`、`fallback`、`lb` 代理组。
- 提供管理 API 和 Prometheus 指标。

## 计划范围

首个版本计划仅支持 IPv4 和单个 VLAN。IPv6、多 VLAN、自研 Shadowsocks 2022 协议实现、自研 NAT 均不在首版范围内。IPv6 AAAA 查询计划返回空应答。

设计目标环境为 Debian 13、Linux 内核 6.12 或更新版本。设计依赖 tcx（内核 6.6 起）和 `bpf_sk_assign`（内核 5.7 起）。这些要求尚未在实现中验证。

## 预期工作方式

规划中的流量路径如下：

1. 客户端通过 DHCP 获取地址，并将 DNS 请求发送到网关。
2. DNS 转发器按有序规则选择上游；对解析得到的 IPv4 地址应用规则，并将结果写入 eBPF map。
3. tc/eBPF 根据 DNS 地址映射、CIDR 规则及默认目标，选择直连、丢弃或代理组。
4. 代理组选择可用 Shadowsocks 2022 节点。代理组选择和 DHCP 租约计划保存到 SQLite。

规则采用**从上到下首次匹配**语义。计划兼容 Clash 风格的域名/IP 规则，以及 GeoIP、Geosite 和部分 Clash rule-provider 格式。具体支持范围仍以实现为准。

## 配置与运行

目前没有配置文件、构建脚本、安装包或可运行命令，因此暂时无法构建或启动 xgateway。设计稿中的 YAML 片段仅为配置草案，格式和字段可能变化。

网络配置、策略路由、nftables、eBPF 程序、DHCP、DNS、代理监听和管理 API 都尚未实现。请勿将当前仓库部署到网络环境中。

## 计划组件

- **数据面：** Rust eBPF 程序，计划使用 Aya 和 tcx。
- **控制面：** Tokio 异步运行时下的 `xgatewayd`。
- **服务：** DHCP、DNS、透明 TCP/UDP 代理、管理 API、Prometheus metrics。
- **存储：** SQLite，用于 DHCP 租约和手动代理组选择。
- **规则：** 有序规则模型，编译 IP 前缀到 LPM trie，并提供域名匹配器及规则集加载器。

上述为设计选型，依赖及最终实现尚未确定或验证。

## 开发状态

当前阶段是架构设计和风险验证。关键待验证事项包括透明代理下 TCP 后续包的 socket 关联、UDP 回包源地址、DNS 与 eBPF map 的更新时序、CDN 共享 IP 对域名策略的影响，以及有序 IP 规则编译到 LPM trie 后的语义一致性。

在这些问题解决并有可运行代码之前，不提供兼容性承诺或生产环境使用建议。

## 设计与贡献

项目架构、部署拓扑、规则语义、代理组、数据面 map 和配置草案详见维护者的 xgateway 设计稿。贡献流程、开发环境和测试方式将在实现启动后补充。

## License

许可证尚未确定。项目发布许可证前，请先联系维护者确认使用条件。
