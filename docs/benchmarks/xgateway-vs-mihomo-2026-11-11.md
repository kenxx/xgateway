# xgateway 与 mihomo：数据路径与性能设计对照

日期：2026-11-11。xgateway 为 main `21794ff`；mihomo 为 Meta 分支 `0455d0d28c4526937380505153e65a843d8612e8`。其 go.mod 锁定 sing v0.5.9（`d9dc96d1ce3ac4f2c2fe0596bdec36137f9a18b9`）、sing-shadowsocks2 v0.2.8（`706d31e8c9a7f1d9ab94c58b326abde7026fd9cc`）。

本文补充 [OpenWrt / OpenClash 分析](openwrt-openclash-analysis-2026-11-11.md)，重点比较代理核心本身。**本轮完成的是源码对照；前次基线没有运行 mihomo，不能把 Linux NAT 对照成绩当成 mihomo 成绩，也不能给出两者的实测性能倍数。**

## OpenClash 到底用什么“内核”

OpenClash 是 OpenWrt 上的配置、服务和防火墙管理层；Meta 核心即通常所说的 mihomo。这里“核心/内核”指代理程序，不等于 Linux 内核。它启动核心后，shell / LuCI 不参与每次 SS 加解密。

核查的 OpenClash 提交为 `e553e82e01c697aefbe1555261a503f425e00ccd`。其 init 脚本有 Meta、Smart、Oix 选择，Meta 路径为 `clash_meta`，再通过 `$CLASH -d ... -f ...` 启动。Smart / Oix 等派生版本与上游 mihomo 不能自动视作同一构建。用户截图不足以识别具体版本和模式。

[OpenClash 核心选择与启动源码](https://github.com/vernesong/OpenClash/blob/e553e82e01c697aefbe1555261a503f425e00ccd/luci-app-openclash/root/etc/init.d/openclash#L555)。

## 先对齐两条链路

```mermaid
flowchart TD
  A[OpenClash + mihomo] --> B[nftables / iptables 按模式接入]
  B --> C[内核直接放行的流量]
  B --> D[REDIRECT / TPROXY / TUN]
  D --> E[mihomo 元数据 / 可选嗅探 / 规则]
  E --> F[复用的出站 adapter / cipher method]
  F --> G[统计 tracker + sing 复制层]
  G --> H[Linux socket / SS 节点]
  X[xgateway] --> Y[TC eBPF 解析 / FLOW 与 guardian / 分流]
  Y --> Z[内核 DIRECT / NAT / flowtable]
  Y --> U[透明 socket 分配给代理组]
  U --> V[节点选择 / 内核 cookie 与归属注册]
  V --> W[shadowsocks-rust + CountingStream + Tokio 复制]
  W --> H
```

TPROXY / REDIRECT 下，两者都利用 Linux TCP socket，并不是 xgateway 自己写了一个完整 TCP 协议栈、而 mihomo 使用了一个神奇的替代协议栈。mihomo 的 TUN 接入则需另看 system / gVisor / mixed 等配置，不能与 TPROXY 混为一谈。

xgateway 的 DIRECT 可以在内核转发，mihomo 在用户态规则里选中 DIRECT 的连接仍要经过核心的出站 socket 和 relay。OpenClash 防火墙提前排除的流量才是另一条内核直通路径。因此“都叫 DIRECT”并不保证处理成本相同。

## 核查到的差异

| 部分 | mihomo 当前实现 | xgateway 当前实现 | 判断 |
|---|---|---|---|
| UDP 接收缓冲 | TPROXY listener 从 pool 取缓冲，包处理或丢弃后 Drop 归还；普通构建 UDPBufferSize=16KiB | 每次 recvmsg 尝试前 `vec![0; 65_535]`；truncate 后保留原容量 | 明确可改进的分配与内存生命周期差异；不能直接把最大可接收 UDP 长度缩成 16KiB |
| UDP 队列 | 每 sender 128，满队列非阻塞丢包，Drop 归还 buffer | 每关联 mpsc 128，try_send 失败丢包，Vec 随之释放 | 队列大小相同；“mihomo 因为队列更大所以更快”不成立 |
| TCP 复制 | tracker 可 unwrap 并保留计数回调；sing bufio.Copy 选择支持的缓冲、read-wait 或直接复制路径 | CountingStream 包装通用 copy_bidirectional；Tokio 默认每方向 8KiB | mihomo 的 I/O 接口与加密 buffer 协同更完整；不是改成 32KiB 就等价，也不是所有 SS 都能 splice |
| 热路径统计 | 普通 tracker 路径为连接计数 + manager 临时总量 + manager 累计总量，约 3 次原子加 | 正常托管 SS 路径约 7 次显式字节原子加 + 1 次 last_ms 原子更新，并涉及时间读取和 Weak 升级 | xgateway 在每块数据上做更多归属工作；收益要结合块大小和并发 profile 验证 |
| 节点静态配置 | NewShadowSocks 创建 adapter 与 Method，后续连接复用该 Method | 每个新 TCP / UDP 会话重新 server(node)：解析 cipher、地址、构造 ServerConfig 与解码基础密钥 | 可缓存静态节点准备结果，主要改善短连接和会话创建；不是每个 UDP 包都重新解析节点 |
| 大域名规则集 | provider domain strategy 使用紧凑 DomainSet，位图与连续数组表示 | suffix trie 节点包含 HashMap<String,...>，另有 exact、AC 自动机、RegexSet 与规则归属 | 有规则内存优化方向；两者规则模型不同，不能直接拿布尔集合替换有序决策 |
| 按包分流和计数 | 透明模式入口主要由内核防火墙规则接入；核心按连接/UDP 关联选出站 | 自有 TC FLOW、FlowLock、guardian、客户端 L3 计数；计数路径又解析、查 LAN 前缀、做本机目的地址 FIB 检查 | xgateway 的内核路径有额外职责；是否占主要成本需要 BPF/CPU profile，不能只看 daemon CPU |
| 历史与恢复 | 默认 tracker 管活跃连接；manager Leave 移除连接；选择器/fake-IP 等缓存另有持久化 | 保留已关闭会话短期视图、配置代际与规则/节点归属，并持久化客户端/节点历史，另有内核终止保护 | 额外功能有成本，应减少重复工作，不能删掉语义后声称等价提速 |

## 1. UDP 缓冲：目前最具体的一项差距

xgateway [recv_original](../../xgateway/src/proxy/transparent.rs) 第 125 行开始，每次调用先分配并初始化 65535 字节，再尝试非阻塞 recvmsg。EAGAIN 和错误也发生在分配之后。成功后第 181 行的 truncate 只减长度，不缩 Vec capacity；64B payload 进入队列时，依然可能持有约 64KiB 分配。

由此可以得到两个**结构上的上限估算**：

- 每秒约 2 万次成功接收，就有约 1.22GiB/s 的申请初始化字节规模，另可能有未就绪尝试；不是已经实测了这么多 DRAM 写流量，allocator、惰性清零和编译优化会影响真实成本。
- 单关联队列若装满 128 个这样的 Vec，仅 payload backing allocation 就约 8MiB，还未计算接收缓冲和其他状态。这不代表队列平时一定装满，也不是已经定位了生产 1.55GiB 内存的来源。

mihomo 的 [TPROXY UDP listener](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/listener/tproxy/udp.go#L67) 调 pool.Get，后续 [packet.Drop](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/listener/tproxy/packet.go#L55) 调 pool.Put；[普通构建缓冲大小](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/pool/buffer_standard.go) 是 16KiB，[allocator](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/pool/alloc.go) 有按大小分档的 sync.Pool。

应借鉴 buffer ownership / return 生命周期、复用接收暂存区与受控的容量分档。保留合法大 UDP 的接收能力和截断检测；不能仅改成小 buffer，让原来可收的报文被截断。池也需容量上限，不能无限保留高峰分配。

两者队列对照：[mihomo senderCapacity=128 与关联建立](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/tunnel.go)、[Send/Drop](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/connection.go#L130)；xgateway [dispatch_udp_managed](../../xgateway/src/proxy/mod.rs)。并非取消背压就能解决性能。

## 2. TCP：差距在复制接口的协同，尚不能判定加密算法快慢

mihomo [N.Relay](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/net/sing.go#L67) 调 sing bufio.Copy。锁定版本的 [Copy](https://github.com/MetaCubeX/sing/blob/d9dc96d1ce3ac4f2c2fe0596bdec36137f9a18b9/common/bufio/copy.go) 会：

1. 展开统计 wrapper，但保留实际搬运数据后的计数回调。
2. 处理已缓存数据和可替换的 reader/writer。
3. 两端确为 syscall.Conn 时尝试平台支持的直接路径；否则走扩展 I/O。
4. 根据加密/传输层的 front/rear headroom、MTU 与 read-wait 能力选择 buffer 交接或池化复制。

[copy_direct](https://github.com/MetaCubeX/sing/blob/d9dc96d1ce3ac4f2c2fe0596bdec36137f9a18b9/common/bufio/copy_direct.go) 和 [SS2022 clientConn 的 ReadBuffer/WriteBuffer](https://github.com/MetaCubeX/sing-shadowsocks2/blob/706d31e8c9a7f1d9ab94c58b326abde7026fd9cc/shadowaead_2022/method.go#L334) 可以对应起来。**加密边界仍需加解密；不能把 unwrap 当成绕过 SS cipher 的许可，也不能声称 mihomo 所有 SS 流都零拷贝。**

xgateway [tcp_session](../../xgateway/src/proxy/mod.rs) 使用通用 AsyncRead/AsyncWrite 的双向复制；这种实现简洁且并非天然慢，但当前没有上述完整的缓冲交接接口。先比较 8/32/64KiB 的 CPU/Gbps、吞吐、P95 和并发内存，再考虑需要多大范围的 transport API 改造。更大 buffer 会增加每连接固定内存，不应直接全局放大。

另外，两者都有出站 DIRECT 能力，xgateway 代理组选择 DIRECT 时也会进用户态 relay，不能把所有 xgateway DIRECT 都等同于内核绕行。

## 3. 实时统计：两边都有原子计数，我们更新的层次更多

mihomo [tracker](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/statistic/tracker.go) 的普通 pushToManager 路径，一次数据更新约为本连接一次加、manager 两次加。manager 每秒只是将临时累计交换到速率视图，不需逐秒把所有连接写入历史库。

xgateway [CountingStream](../../xgateway/src/proxy/traffic.rs) 先更新一层 group/node Traffic，再调用 [SessionHandle::record](../../xgateway/src/proxy/sessions/owner.rs)，后者更新客户端/节点流量、会话、配置/规则归属、group、node、全局累计与活动时间。常见托管 SS 路径合计约 7 个字节 fetch_add 加 1 个 fetch_max；这里尚未计入 Arc/Weak 的引用计数内部原子操作。

这不是说 8 次原子操作已经被证明占了大部分 CPU，而是说明减少 SQL 后，数据搬运热路径仍有另一笔统计成本。可以研究合并重复累计、局部批量累计与活动时间更新节流，但需确保正常关闭、取消、错误和短会话都准确结算，并说明实时可见性窗口。单纯把 5 秒采集改成 30 秒，不会减少这些每块数据上的更新。

## 4. 静态节点准备：适合改善短连接

mihomo [NewShadowSocks](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outbound/shadowsocks.go#L300) 创建并保存 Method，后续 DialContext / ListenPacketContext 复用它。

xgateway [server(node)](../../xgateway/src/proxy/client.rs) 会在新连接/关联创建时重新解析 method/address、复制 password 并构造 ServerConfig；vendor 的 [ServerConfig::new / password_to_keys](../../vendor/shadowsocks/src/config.rs) 还会解码基础密钥。这是可以前置到节点配置代际的工作，但未证明它主导长连接吞吐。

缓存静态配置不等于复用连接盐、nonce、加密流或 UDP 重放状态；这些仍须按协议独立管理。更新节点地址/密钥时，旧连接应保留旧定义，新连接使用新定义。

## 5. 规则内存：mihomo 更紧凑，但不能忽略有序匹配语义

mihomo [domain provider strategy](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/rules/provider/domain_strategy.go) 将数据构建为 [DomainSet](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/component/trie/domain_set.go)：labels、bitmap、rank/select 等连续数组。xgateway [DomainMatcher](../../xgateway/src/rules/domain.rs) 的 suffix 节点拥有 HashMap 与 String，IP matcher 则有逐位 Box 节点；在大规则集上值得测分配数量、常驻与重载峰值。

不过 mihomo [match](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/tunnel/tunnel.go#L655) 仍按规则顺序匹配，provider 内部才使用集合。xgateway 已把多种域名规则编译索引，保留 earliest rule_id 决策。不能说 mihomo 所有规则都是一次 O(1) 查询，也不能用无归属的布尔集合替代 xgateway 的有序策略。紧凑 trie / string interning 必须保留优先级、通配符和规则归属。

目前没有等价大订阅的两进程 RSS 对照，不能将截图内存差额归因于这些结构。xgateway 原生基线中 BPF map memlock 约 42.39MiB，也不能单独解释生产 VM 1.55GiB。

## 调整后的优化顺序

| 顺序 | 独立实验 | 应观察的指标 |
|---|---|---|
| 1 | UDP 接收缓冲与包生命周期复用 | 分配次数/字节、UDP 64/1200B 的 CPU/PPS/丢包、满队列与取消后内存回收、大报文完整性 |
| 2 | TC 解析复用、减少重复查表，保留 guardian 与计数边界 | DIRECT 吞吐、固定速率整机成本、BPF 热点、策略切换/关闭连接/分片/GSO 正确性 |
| 3 | TCP 复制缓冲与统计热路径拆开测试 | 三 cipher 双方向吞吐、CPU/Gbps、短连接 P95、并发内存，区分 buffer 与统计各自收益 |
| 4 | 节点静态配置预编译与缓存 | 连接创建 CPU、CPS、首包时延、配置切换与旧连接保留 |
| 5 | 紧凑规则结构和历史快照占用 | 相同 1万/10万级规则的启动耗时、RSS、重载峰值和规则决定一致性 |

不要把这些改动一次混到一起，否则无法判断谁有效。当前最有把握的是“存在可以减少的分配与重复工作”，还不是“每项一定提速多少”。

## 还缺哪一步才能回答“比 mihomo 慢多少”

需要在现有 netns / veth 基准里加入 mihomo，使用相同 SS2022 cipher、同一 SS 服务端、同 CPU 配额/affinity、相同 socket/NIC offload 状态、包长、连接数与限速。至少分别比较：

- TPROXY 的代理路径：关闭会改变工作负载的嗅探、探测、UI 轮询与额外日志；xgateway 的持久化统计成本单独列出，不能冒充完全等价功能。
- 内核直接转发与“已经进入用户态后选 DIRECT”分别测。
- 大规则/DNS 行为另设等价负载，不能一个用 fake-IP 与紧凑 provider，另一个加载完全不同的明文规则后直接比较 RSS。
- SS 小包还需服务端扩容/队列观测对照，避免沿用前次 ChaCha20 场景的服务端约束。

已有 [main 基线](main-baseline-2026-11-11.md) 是加入这些对照的基础，Linux NAT 行只能回答“自有路径相对裸转发的成本”，不能回答“相对 mihomo 的差距”。
