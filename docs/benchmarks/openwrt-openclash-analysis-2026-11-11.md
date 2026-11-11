# OpenWrt / OpenClash / mihomo：可借鉴的性能设计

研究日期：2026-11-11。xgateway 对照为 main `21794ff`；本文核查固定提交的上游源码，**不代表用户正在运行的 OpenWrt / OpenClash 版本与配置**。实测基线见 [main 基线](main-baseline-2026-11-11.md)。

代理核心的进一步逐项对照见 [xgateway 与 mihomo：数据路径与性能设计](xgateway-vs-mihomo-2026-11-11.md)。补充核查发现了 UDP 每次接收分配 64KiB、统计多层原子更新和节点静态配置反复解析等具体差异。

## 先说结论

值得借鉴的是：让可直连流量尽量留在内核、实时计数留在内存、历史持久化单独控制成本，以及让统计包装不妨碍高效复制。不能据两张不同流量的 PVE 截图判断协议栈快几倍，也不能把 OpenWrt 的低写盘简单归功于“采集更慢”。

xgateway 已经有内核 DIRECT、软件 flowtable、per-CPU 客户端计数、内存聚合、批量持久化；下一步应优化这些机制的实际成本，而不是重复添加。

## 三者怎样配合

```mermaid
flowchart LR
  OC[OpenClash 配置与服务管理] -.配置与规则.-> FW[OpenWrt 防火墙 / 路由]
  OC -.生成配置并启动.-> MH[mihomo]
  LAN[LAN 数据包] --> FW
  FW -->|规则允许内核直通| DIRECT[Linux 转发与 NAT]
  FW -->|REDIRECT / TPROXY / TUN，取决于模式| MH
  MH -->|规则选 DIRECT 或代理节点| WAN[出口网络]
  DIRECT --> WAN
  IF[内核网卡累计计数] --> LUCI[LuCI 界面流量图]
  MH -->|内存中的代理流量计数| DASH[代理 Dashboard]
```

OpenClash 的 shell / LuCI 是控制面，不是每包转发器。它设置 DNS 劫持、排除地址与设备集合、mark、透明代理入口等；实际数据处理由内核和 mihomo 完成。是否提前绕过 mihomo，取决于运行模式与访问控制规则，不能假设所有国内连接都提前绕过核心。mihomo 规则选择 DIRECT 的连接也可能已经进入用户态。

源码证据：[OpenClash init](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/etc/init.d/openclash)，尤其 `localnetwork`、访问控制集合、reply 排除及 TPROXY / REDIRECT 规则。

## “流量统计”至少有四种，不能混着比

| 统计内容 | 上游实现 | 周期 / 持久化 | 与 xgateway 的差异 |
|---|---|---|---|
| 接口速率图 | LuCI `luci-bwc` 读取 `/sys/class/net/*/statistics/*` | 后端 1 秒一步、60 个样本；带宽页面 3 秒轮询 | 接口总量，不是客户端 × 节点 × 时间的历史账本 |
| 代理实时总速率 | mihomo 读写时加原子计数，manager 每秒交换临时计数 | 每秒的处理是几个原子变量交换；`/traffic` 按秒输出内存结果 | 不会每秒遍历所有连接并写一批历史 SQL |
| 当前连接详情 | mihomo 活跃连接表中的 tracker | HTTP 请求时快照；WebSocket 默认每 1000 ms 快照，可指定 interval | 获取完整连接详情仍是 O(活跃连接数)，前端轮询也有成本 |
| 可选的全 LAN 历史用量 | 独立软件 nlbwmon 经 conntrack netlink 收集 | OpenWrt packages 默认刷新 30s、提交 24h、数据库条目上限 10000 | 这是另外一个组件；不是 OpenClash 默认提供了等价的精细历史统计 |

证据：

- [LuCI collector](https://github.com/openwrt/luci/blob/a7e26c4c7deb27f114f0bab9227be077cf62aeb7/modules/luci-mod-status/src/luci-bwc.c)：`STEP_COUNT=60`、`STEP_TIME=1`、`DB_PATH=/var/lib/luci-bwc`、sysfs 读取、mmap 固定窗口；[带宽页面](https://github.com/openwrt/luci/blob/a7e26c4c7deb27f114f0bab9227be077cf62aeb7/modules/luci-mod-status/htdocs/luci-static/resources/view/status/bandwidth.js) 的 `pollInterval=3`；[RPC](https://github.com/openwrt/luci/blob/a7e26c4c7deb27f114f0bab9227be077cf62aeb7/modules/luci-base/root/usr/share/rpcd/ucode/luci) 调用 `luci-bwc`。
- [mihomo manager](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/statistic/manager.go)：`PushUploaded/Downloaded`、`handle`、`Snapshot`；[tracker](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/statistic/tracker.go) 在成功读写后更新统计。
- [mihomo `/traffic`](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/hub/route/server.go) 的 `traffic`；[connections](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/hub/route/connections.go) 的 `getConnections`。
- [nlbwmon 配置](https://github.com/openwrt/packages/blob/7e5a4ffef248ebcdd17d20fdf7257ee970ba8cfa/net/nlbwmon/files/nlbwmon.config) 与[设计说明](https://github.com/jow-/nlbwmon/blob/29236be687927b0c81ee6e2642e7caa8787c4ad3/README.md)：内存数据库、netlink 读取及销毁事件补账。conntrack 方案与软件/硬件 offload 的统计一致性也需要验证，不能直接替换 eBPF 客户端计数。

`yml_stats_get.sh` 实际是在汇总订阅 YAML 的节点、组和规则数量，**不是流量采集器**。[源码](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/usr/share/openclash/yml_stats_get.sh)。

xgateway 当前 `SAMPLE_SECONDS=5`、`FLUSH_SECONDS=30`，分钟数据保留 48 小时、历史保留 31 天；L3 字节和代理 payload 分开计量。5 秒采集是否昂贵，取决于采集量、扫描、分配与查询，不由这个数字单独决定。mihomo 的 1 秒更新便宜，是因为做的工作少。

## 为什么写盘看起来特别低

OpenClash 日志路径是 `/tmp/openclash.log`。OpenWrt 的默认构建在未启用 `CONFIG_TARGET_ROOTFS_PERSIST_VAR` 时将 `/var` 链接到 `/tmp`；LuCI 的临时图表数据库因此通常也落在易失存储中。可持久化的缓存、配置和历史仍可能产生写盘。

- [OpenWrt base-files](https://github.com/openwrt/openwrt/blob/d068e4608f83361fb4a6ae8a8cc4b46d81219bbe/package/base-files/Makefile) 的 `/var` 布局分支。
- [OpenClash 日志及启动管理](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/etc/init.d/openclash)。
- [mihomo cache](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/component/profile/cachefile/cache.go) 使用 bbolt，包含 selector / fake-IP 等状态；[OpenClash history](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/usr/share/openclash/openclash_history_get.sh) 的某些存储模式会将临时 cache.db 复制回历史路径。因此不能说“mihomo 完全不写盘”。

把 xgateway 的数据库整体搬到 tmpfs 会改变重启恢复和掉电丢失语义，不应当作无代价优化。先定位截图中持续写入的具体文件与进程，再决定是否把可丢的运行日志、实时图表和可恢复缓存与持久状态分离。

## flowtable 与硬件加速：核查后修正一个常见推断

OpenWrt firewall4 支持软件 flowtable，硬件支持时可请求 `flags offload`。**上游配置解析默认值中 `flow_offloading` 和 `flow_offloading_hw` 均为 0**；不能假定用户截图中的 OpenWrt 已开启。

证据：[fw4 defaults 与设备解析](https://github.com/openwrt/firewall4/blob/3722eadc088c3ab81389596ca9796112b436583a/root/usr/share/ucode/fw4.uc)；[生成的 flowtable 模板](https://github.com/openwrt/firewall4/blob/3722eadc088c3ab81389596ca9796112b436583a/root/usr/share/firewall4/templates/ruleset.uc)。

xgateway main 的 `network::nft_rules_with_metrics` **已经生成软件 flowtable**。SS 连接需要用户态加解密，不能用 NAT flowtable 把这一步消掉。PVE 上是否有可用硬件 offload 更不能由支持该选项推出。

## 从 xgateway 代码里看到的具体候选

这些是源码依据下的优化假设，不是已经验证的根因或收益承诺。

| 优先级 | 借鉴与实施方向 | xgateway 依据 | 如何证明有效 / 必须保留的语义 |
|---|---|---|---|
| P0 | 用固定工作负载同时记录业务、CPU、RSS、BPF map 和写入 | 本次真实 daemon + BPF + SS 基线 | 同 SHA、同二进制构建、同限速/包长/并发，复测吞吐和尾延迟；生产异常必须用对应时段采样 |
| P1 | 减少 TC 每包重复解析和查表，优先测 DIRECT | `xgateway_ingress` 先 `packet::parse`，返回普通放行后 `traffic::account` 再解析；计数还查 LAN trie、进行本机目的地址 FIB 检查 | 先做复用已解析信息的实验；仍需正确处理 ICMP、分片、GSO、VLAN、本机别名和双向字节；不能删安全判断换分数 |
| P1 | 保持统计包装可优化，测 TCP 复制缓冲与调度 | 当前 `CountingStream` 包装 `copy_bidirectional`（锁定 Tokio 1.53.3 默认双向各 8KiB 缓冲）；mihomo tracker 暴露 `UnwrapReader/Writer` 及计数回调 | 先比较 8/32/64KiB 的 CPU 与吞吐，并计算并发连接的内存代价，再测三种 cipher 的上/下行与 P95；正确处理部分写入、背压、半关闭、被动健康和流量归属。加密流不能承诺通用零拷贝 |
| P1 | UDP 缓冲复用与受控队列，后续再考虑批量收发 | UDP 队列为 `Vec<u8>`，每个会话有 64KiB 接收缓冲 | 小包 PPS、丢包、延迟、内存随活跃会话增长曲线；不能用无限队列掩盖过载 |
| P1 | 按部署规模提供 map 容量档位，评估规则内存 | FLOW 262144、DNS_IP 65536、CLIENT_TRAFFIC 16384；per-CPU map 随可用 CPU 数放大 | `bpftool` 实测 map 内存、容量耗尽和归属不完整指标；不能缩小 guardian 后破坏连接终止保护，非预分配 map 也不能按理论最大值算成已用内存 |
| P2 | 持久化策略可配置，保持查询读路径轻 | main 已是 5s 采样 / 30s 批量写，不必再重做相同改动 | 连续流量覆盖多个 flush、checkpoint、维护周期；区分正常退出与掉电丢失窗口。24h 提交不直接照搬 |
| P2 | 研究 DIRECT flowtable 和统计路径协同 | main 已有 nft flowtable，LAN TC 仍负责客户端边界计数 | 在支持 flowtable 的内核分别开/关实测；验证 offload 后统计、策略切换和终止行为，不能把整个 DIRECT 处理都视为被跳过 |

mihomo 的 TCP 复制依据：[连接处理](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/connection.go) 调用 `N.Relay`；[实际 Relay](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/net/sing.go) 使用 sing 的 `bufio.Copy`；[tracker](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/statistic/tracker.go) 提供 unwrap 和计数回调。`common/net/relay.go` 中的旧实现已被注释，不能拿它当当前路径。

补充核心源码对照后，建议先做 **UDP 缓冲复用** 与 **TC 重复解析/查表** 两个独立实验，用本次 DIRECT、UDP 小包和 SS 场景逐项回归；再测试复制缓冲和统计热路径。将全部问题归因于“协议栈”“5 秒统计”或“Rust 比 Go 慢”，目前都缺乏证据。
