# xgateway：基于 eBPF 的 VLAN 代理网关

> 历史归档：记录当时的设计或验证结果，不作为当前实现与部署契约。现行说明见[代码结构与职责](../architecture.md)、[管理 API](../api-v0.2.md)和[部署说明](../deployment.md)。

> 设计稿 v0.3

**v0.3 变更**

- 新增**连接固定**（`FLOW` map）：判定结果在连接首包时确定并固定，规则、代理组、节点变更只影响新连接，已有连接不断线
- 规则热更新改为差量更新 + `DNS_IP` 原地重判，不再清空 `DNS_IP` 与 DNS 缓存
- `lb` 的 `strategy` 改为必填，两种策略都支持
- 管理 API 不兼容 Clash RESTful API，接口留待后续设计
- YAML 解析 crate 定为 `serde-saphyr`

**v0.2 变更**

- 项目名定为 `xgateway`
- v0.1 只做 IPv4，移除所有 v6 map 与 v6 代理路径
- 新增代理组：`select`、`auto`、`fallback`、`lb`
- 新增规则集兼容：geoip、geosite、domain rule set
- 规则改为**有序首次匹配**语义，并给出编译到 LPM 的方法
- 持久化定为 SQLite（DHCP 租约 + select 组选择）

## 1. 目标与范围

为单个 SSID 对应的 VLAN 提供完整的三层网关能力，并在内核内完成分流决策：

- **DHCP**：为该 VLAN 下发地址、网关、DNS（指向本网关）
- **DNS**：按域名规则选择上游，解析结果实时写入 eBPF map
- **分流**：按域名、geosite、IP/CIDR、geoip 决定直连、阻断或某个代理组
- **代理组**：`select` / `auto` / `fallback` / `lb`
- **代理协议**：Shadowsocks 2022（`2022-blake3-*`），TCP + UDP
- **可观测性**：每条规则、每个代理组、每个节点的命中数与字节数，导出 Prometheus 指标

**设计原则**

1. 直连流量不进入用户态，由内核转发
2. 分流决策放在 eBPF，一步到位
3. DNS 报文只在用户态解析
4. 规则语义与 Clash 系一致：有序、首次匹配
5. 故障域限定在单个 SSID

**非目标（v0.1）**

- IPv6（AAAA 查询返回空应答）
- 多 VLAN
- 自研 SS2022 协议实现、自研 NAT

## 2. 部署拓扑

```
 客户端
   │  (SSID)
   ▼
 AP ── H3C WX2520X-LI
          │  VLAN <V>
          ▼
       交换机
          │  VLAN <V>
          ▼
   ┌──── xgateway ────┐
   │ ens19 (LAN)      │
   │ ens18 (WAN)      │
   └────────┬─────────┘
            ▼
       上游 / 互联网 ──▶ SS2022 节点
```

**AC 侧检查项**

- 确认 SSID 转发模式（集中 / 本地），据此确认 VLAN `<V>` 的放行路径
- 该 SSID **不绑定 portal 认证**
- 该 SSID 的 DHCP 不由 AC 提供（关闭 AC 上对应 VLAN 的 DHCP server / relay）

## 3. 系统

Debian 13（内核 6.12）或更新。

| 特性 | 最低内核 | 用途 |
|---|---|---|
| `bpf_sk_assign` | 5.7 | tc ingress 将包交给本地 socket |
| tcx 挂载 | 6.6 | 程序挂载 |

**系统层面除安装外不做任何手工网络配置**。下列状态全部由 xgatewayd 在启动时建立（见 9.4 节启动顺序），保证 mark 值、路由表号、接口名与 eBPF 程序来自同一份配置。

| 状态 | 方式 | 幂等策略 |
|---|---|---|
| sysctl | 写 `/proc/sys` 后回读校验 | 每次启动覆盖写 |
| 策略路由 | `rtnetlink` crate | 先查询，已存在则跳过 |
| nftables | 独占 `inet xgateway` 表 | 整表删除后重建，单事务提交 |
| tc 程序 | aya tcx 挂载 | 不 pin，随进程生命周期 |

xgatewayd 以 root 运行（写 sysctl 需要），通过 systemd 沙箱收紧：

```ini
[Service]
ExecStart=/usr/local/bin/xgatewayd -c /etc/xgateway/config.yaml
Restart=always
RestartSec=1
ProtectSystem=strict
ReadWritePaths=/var/lib/xgateway
ProtectHome=yes
PrivateTmp=yes
```

### 3.1 sysctl

```
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.<lan>.rp_filter = 0
```

### 3.2 本地路由（必需）

`bpf_sk_assign` 只把 socket 关联到 skb，包仍需被路由为本地投递才能进入该 socket（内核提交 `cf7fbe660f2d`）。网关同时转发直连流量，不能在 main 表加 local default，因此用 mark + 独立路由表：

- tc 程序在 sk_assign 时设置 `__sk_buff->mark = 0x1`
- xgatewayd 建立以下状态（等价命令，仅供排查对照）：

```bash
ip rule add fwmark 0x1 lookup 100 priority 100
ip route add local 0.0.0.0/0 dev lo table 100
```

mark 值与表号在配置中可调，默认 `0x1` / `100`。退出时清理；异常退出残留的规则无害（无标记流量不受影响），下次启动幂等跳过。

### 3.3 直连出口（nftables）

```
table inet xgateway {
    flowtable ft {
        hook ingress priority 0
        devices = { ens18, ens19 }
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        ct state established,related flow add @ft
    }
    chain postrouting {
        type nat hook postrouting priority 100;
        oifname "ens18" masquerade
    }
}
```

## 4. 整体架构

```
                ┌──────────────────── 用户态 xgatewayd ────────────────────┐
  规则文件 ────▶│ rules: 解析 geoip/geosite/rule-set ──▶ 有序规则表         │
                │         ├─ IP 规则 ──编译──▶ CIDR LPM map                 │
                │         └─ 域名规则 ──▶ 域名匹配器（DNS 使用）            │
                │                                                          │
  DHCP ───────▶│ dhcp (dhcproto) ── 租约 ──▶ SQLite                        │
                │                                                          │
  DNS ────────▶│ dns: 匹配有序规则 ──▶ 选上游 ──▶ 解析                     │
                │      └─ 用解析结果再走一遍 IP 规则 ──▶ 写 DNS_IP map ──▶ 回包 │
                │                                                          │
  代理流量 ───▶│ proxy: 每个代理组一个监听端口                             │
                │   group(select/auto/fallback/lb) ──▶ SS / DIRECT / REJECT │
                │   health checker ──▶ 节点延迟/可用性                      │
                │                                                          │
                │ api: 后续设计                  metrics: /metrics           │
                └──────────────────────────┬───────────────────────────────┘
                                           │ aya
                ┌──────────────────────────▼───────────────────────────────┐
  ens19 ──────▶│ tc ingress: 53 劫持 / 查 DNS_IP / 查 CIDR / 默认           │
  ingress       │   → DIRECT: 放行   BLOCK: 丢弃                            │
                │   → GROUP g: sk_assign(组 g 的监听 socket) + mark          │
                └──────────────────────────────────────────────────────────┘
```

**为什么每个代理组一个监听端口**：tc 层已经知道目标属于哪个组，而 sk_assign 之后用户态只能拿到原目的地址。让 eBPF 直接把流量交给对应组的监听 socket，用户态无需重新匹配规则，组的归属在内核一次决定。

## 5. 规则模型

### 5.1 语义

与 Clash 系一致：规则列表**有序**，从上到下**首次匹配**生效，最后一条为 `MATCH`（默认）。

规则类型：

| 类型 | 示例 | 匹配位置 |
|---|---|---|
| `DOMAIN` | `DOMAIN,api.example.com,DIRECT` | 用户态 DNS |
| `DOMAIN-SUFFIX` | `DOMAIN-SUFFIX,google.com,proxy` | 用户态 DNS |
| `DOMAIN-KEYWORD` | `DOMAIN-KEYWORD,github,proxy` | 用户态 DNS |
| `DOMAIN-REGEX` | 来自 geosite regexp 条目 | 用户态 DNS |
| `GEOSITE` | `GEOSITE,cn,DIRECT` | 用户态 DNS |
| `RULE-SET` | `RULE-SET,my-proxy,proxy` | 视规则集类型 |
| `IP-CIDR` | `IP-CIDR,10.0.0.0/8,DIRECT` | eBPF LPM + 用户态 |
| `GEOIP` | `GEOIP,CN,DIRECT` | eBPF LPM + 用户态 |
| `MATCH` | `MATCH,proxy` | 默认 |

目标（target）：`DIRECT`、`REJECT`、或代理组名。

### 5.2 两条路径如何保持有序语义

**路径 A：经过 DNS 的流量（绝大多数）**

DNS 转发器拿到域名后，按完整有序规则表逐条判定：

1. 遇到域名类规则 → 用域名匹配
2. 遇到 IP 类规则 → 用解析出的 IP 匹配（用户态也持有一份 IP 规则）
3. 第一条命中的规则决定目标

最终结果写入 `DNS_IP` map，eBPF 直接采用。因此路径 A 的语义与 Clash 完全一致，包括"域名未命中任何域名规则、但解析结果命中 `GEOIP,CN`"这种常见写法。

同一次解析返回多个 A 记录时，每个 IP 单独按上述流程判定（IP 类规则可能对不同 IP 给出不同结果）。

**路径 B：没有 DNS 的流量（客户端直连 IP、DNS 缓存过期前规则变更等）**

eBPF 查 `DNS_IP` 未命中，只能用 IP 类规则。规则表中只保留 IP 类规则（保持原相对顺序），编译到 LPM。

### 5.3 有序 IP 规则编译到 LPM

LPM 天然是"最长前缀优先"，与"首次匹配"不同。由于 CIDR 之间只有**包含**或**不相交**两种关系，可以这样编译：

按规则顺序依次处理每个前缀 `p`：

- 若 `p` 被**更早插入**的某个前缀完全覆盖 → **丢弃** `p`（更早的规则已经对整个范围做了决定）
- 否则 → 插入 `p`（若它覆盖了更早插入的更小前缀，那些更小前缀在 LPM 中仍然更长，查询时依然胜出，符合首次匹配）

这样编译出的 LPM 对任意地址的查询结果，与对原有序列表做首次匹配的结果相同。

实现：编译期维护一个用户态的前缀 trie，用于判断"是否被已插入前缀覆盖"，`O(规则数 × 32)`。

geoip 展开后前缀数量较大（`CN` 约数千到一万条量级），编译在规则加载时离线完成，不影响数据面。

### 5.4 域名匹配器

一次查询要找出"命中的最小规则序号"：

| 匹配类型 | 数据结构 | crate |
|---|---|---|
| 完整域名 | `HashMap<String, u32>` | std |
| 后缀 | 反转标签 trie，节点存最小规则序号 | 自写 |
| 关键字 | Aho-Corasick | `aho-corasick` |
| 正则 | `RegexSet` | `regex` |

每个匹配器返回其命中的最小规则序号，取全局最小值；再与 IP 类规则的序号比较，得到最终结果。

## 6. 规则集兼容

| 格式 | 常见来源 | 编码 | 解析方式 |
|---|---|---|---|
| `geoip.dat` | v2fly/geoip、Loyalsoldier | protobuf `GeoIPList` | `prost` + v2ray 的 router `.proto` |
| `geosite.dat` | v2fly/domain-list-community | protobuf `GeoSiteList` | 同上 |
| `Country.mmdb` | MaxMind、MetaCubeX | MaxMind DB | `maxminddb`，按国家代码遍历网段 |
| Clash rule-provider（text / yaml） | 社区规则仓库 | 文本 | 自写，支持 `domain` / `ipcidr` / `classical` 三种 behavior |

不支持 sing-box 规则集（JSON source / `.srs`）与 mihomo `.mrs`。

**geosite 细节**

- 条目有四种类型：关键字、正则、域名（含子域）、完整匹配，分别映射到 5.4 的四种匹配器
- 支持属性过滤：`GEOSITE,geolocation-!cn` 这类分类名，以及 `@cn`、`@ads` 等属性标签
- `.proto` 定义从 v2fly 仓库取，用 `prost-build` 生成，并锁定版本

**规则集来源**

- 本地文件路径
- 远程 URL，带更新间隔；下载经由指定代理组或直连
- 下载失败保留上一个可用版本，存放在数据目录

## 7. 代理组

### 7.1 四种模式

| 模式 | 行为 | 关键参数 |
|---|---|---|
| `select` | 手动选择一个成员，选择持久化到 SQLite | `default` |
| `auto` | 定期测速，选延迟最低的可用节点；新最优节点比当前节点快超过容差才切换，避免抖动 | `url`、`interval`、`tolerance` |
| `fallback` | 按成员顺序选第一个可用节点 | `url`、`interval` |
| `lb` | 在可用节点间分配连接 | `strategy`（必填，无默认值）：`consistent-hashing` / `round-robin` |

成员可以是节点、其他组（组嵌套）或内置 `DIRECT` / `REJECT`，加载时检测环。内置名称区分大小写且保留，不能定义为普通节点或组。

- `select` 可以明确选择直连或阻断，选择持久化；默认成员仍由 `default` 指定。
- `auto` 对 `DIRECT` 进行真实直连测速；`REJECT` 不探测，在没有可用非拒绝候选时才选用。
- `fallback` 按成员顺序选择，`REJECT` 是其所在位置的终止选择。例如 `[hk1, DIRECT, REJECT]` 明确允许直连兜底，再全部失败时阻断。
- `lb` 将 `DIRECT` 作为正常出口；加入 `REJECT` 会使分配到该成员的流量被拒绝，不是仅在全部出口失败时生效。

选择结果可以是 SS2022、直连或拒绝，组嵌套保留这一结果。组内 `DIRECT` 通过用户态受管 TCP/UDP 连接出网，进程重启会中断，规则直接选择 `DIRECT` 仍由内核转发。`REJECT` 不建立上游连接。失败不会隐式转换为直连。`block-quic` 在内核按规则目标检查，组内 `DIRECT` 的 UDP/443 也受该开关影响。

### 7.2 健康检查

- 方式：SS 节点经 SS2022 TCP、`DIRECT` 经宿主直连，向 `url`（默认 `http://www.gstatic.com/generate_204`）发 HTTP GET，记录首字节延迟；`REJECT` 不发起健康探测
- 失败判定：连续 N 次失败标记为不可用；不可用节点按退避间隔重试
- 被动检查：业务连接建立失败也计入失败次数，加快 `fallback` 切换
- 多个组共享同一节点时，健康检查结果共享，不重复探测

### 7.3 `lb` 与 UDP

- `consistent-hashing` 的 key：客户端 IP + 目标（有 DNS 记录时用域名，否则用目标 IP），保证同一客户端访问同一站点落在同一节点，避免触发风控
- `round-robin`：按新连接轮转，跳过不可用节点
- 两种策略由用户在组配置中显式选择，缺少 `strategy` 时配置校验失败，不做隐式默认
- UDP 会话按 `(客户端地址, 目标地址)` 粘滞，会话存续期间不切换节点，即使使用 `round-robin`

### 7.4 管理 API

**不兼容 Clash RESTful API**，接口形态留待后续单独设计。设计时需要覆盖的能力：

- 查看各组状态、当前选择、节点延迟与可用性
- 切换 `select` 组的成员（结果写入 SQLite）
- 触发立即测速
- 触发规则集更新，查看当前规则 generation

在 API 完成之前，`select` 组的成员由配置中的 `default` 决定，修改后经热更新生效。

## 8. eBPF 数据平面

### 8.1 判定流程

```
解析 IPv4 + TCP/UDP（其余 → TC_ACT_OK）
  │
  ├─ dst == 网关自身 LAN 地址 → TC_ACT_OK
  ├─ dst_port == 53 → sk_assign(DNS socket) + mark → TC_ACT_OK
  │
  ├─ 查 FLOW[五元组]
  │    ├─ 命中 → target = 条目.target，按需刷新 last_seen → 执行
  │    └─ 未命中
  │         ├─ TCP 纯 SYN，或 UDP → 新连接判定（见下）→ 写 FLOW → 执行
  │         └─ TCP 非 SYN（条目被淘汰，或连接早于 xgatewayd 启动）
  │              ├─ 按五元组查本机已建立 socket
  │              │    ├─ 查到 → 这是代理连接：补写 FLOW(GROUP) → sk_assign + mark
  │              │    └─ 查不到 → 这是直连连接：补写 FLOW(DIRECT) → TC_ACT_OK
  │
  ├─ 新连接判定
  │    DNS_IP[dst] 命中且未过期 → 取 (target, rule_id)
  │    否则 CIDR[dst] 命中 → 取 (target, rule_id)
  │    否则 → CONFIG.default
  │    写 FLOW { target, rule_id, generation = CONFIG.generation, last_seen = now }
  │
  └─ 执行
       ├─ DIRECT → 计数 → TC_ACT_OK
       ├─ REJECT → 计数 → TC_ACT_SHOT
       └─ GROUP(g)
            ├─ UDP 且 dst_port == 443 且 block_quic → TC_ACT_SHOT
            ├─ TCP SYN → 组 g 的监听 socket
            ├─ TCP 非 SYN → 按五元组查已建立 socket；查不到 → TC_ACT_SHOT
            ├─ UDP → 组 g 的监听 socket
            └─ sk_assign + mark → 计数 → TC_ACT_OK
```

要点：

- 代理连接的每个后续包都必须 sk_assign + mark，否则会被当作转发流量发出
- 已判定为代理的 TCP 连接，若已建立 socket 不存在（代理侧已关闭），**丢弃而不是回落直连**，避免本应代理的流量从直连泄露
- "纯 SYN"指 `SYN=1 && ACK=0`

### 8.2 连接固定（规则变更不断线）

**问题**：若每个包都按当前规则重新判定，规则一变，已有连接的后续包会被改判：

- 代理 → 直连：后续包被内核转发，服务端收到不属于任何连接的包，连接中断
- 直连 → 代理：后续包被交给代理监听 socket，监听 socket 对非 SYN 包回 RST，连接中断

**做法**：判定只发生在连接首包（TCP 纯 SYN、UDP 首包），结果写入 `FLOW`，连接后续包只查 `FLOW`，不再查规则。规则、代理组成员、节点的任何变更只影响新连接。

**条目生命周期**

| 事件 | 处理 |
|---|---|
| TCP 纯 SYN / UDP 首包 | eBPF 判定并创建条目 |
| 后续包 | 刷新 `last_seen`；距上次刷新不足 1 秒则不写，减少 map 写入 |
| 客户端发出 RST | eBPF 删除条目 |
| 客户端发出 FIN | eBPF 标记 closing，由用户态在 60 秒后清理 |
| TCP 空闲超时（默认 2 小时，可配） | 用户态扫描删除 |
| UDP 空闲超时（默认 180 秒，可配） | 用户态扫描删除 |
| map 满 | LRU 淘汰；被淘汰的 TCP 连接按 8.1 的"非 SYN 未命中"路径恢复 |

tc 程序挂在 LAN ingress，只看得到客户端方向的包，因此服务端发起的关闭只能靠空闲超时回收。

**进程重启的影响**

- 代理连接：socket 属于 xgatewayd 进程，重启必然中断，这是该架构的固有限制
- 直连连接：重启后 `FLOW` 为空，后续包走"非 SYN 未命中"路径，查不到本机 socket，补写为 DIRECT，**不中断**
- 规则与配置变更一律走进程内热更新（9.4 节），不需要重启

### 8.3 Map 定义

```rust
// target 编码：0 = DIRECT, 1 = REJECT, 2.. = 代理组 (g + 2)
pub type Target = u16;

#[repr(C)]
pub struct DnsEntry {
    pub target: Target,
    pub rule_id: u16,
    pub expire_ns: u64,
}

#[repr(C)]
pub struct CidrEntry {
    pub target: Target,
    pub rule_id: u16,
}

// 连接五元组，客户端方向；padding 必须清零
#[repr(C)]
pub struct FlowKey {
    pub saddr: u32,
    pub daddr: u32,
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
pub struct FlowEntry {
    pub target: Target,
    pub rule_id: u16,
    pub generation: u32,    // 判定时的规则版本
    pub last_seen_ns: u64,  // 最高位用作 closing 标记
}

#[repr(C)]
pub struct Config {
    pub lan_addr: u32,      // 网络字节序
    pub dns_port: u16,
    pub default_target: Target,
    pub flags: u32,         // bit0: block_quic
    pub generation: u32,    // 当前规则版本，热更新时递增
}
```

| Map | 类型 | Key | Value | 容量（初值） |
|---|---|---|---|---|
| `FLOW` | `LRU_HASH` | `FlowKey` | `FlowEntry` | 262144 |
| `DNS_IP` | `LRU_HASH` | `u32` | `DnsEntry` | 65536 |
| `CIDR` | `LPM_TRIE` | `Key<u32>` | `CidrEntry` | 131072 |
| `GROUP_PORT` | `ARRAY` | `u32`（组号） | `u16`（监听端口） | 64 |
| `CONFIG` | `HASH` | `u32`（LAN ifindex） | `Config` | 65（32 LAN 加发布/回滚余量） |
| `LAN_PREFIXES` | `LPM_TRIE` | `Key<u32>` | `u32` | 64（LAN 直连网段及回滚余量） |
| `STATS` | `PERCPU_HASH` | `(rule_id, target)` | `{packets, bytes}` | 8192 |

每个 LAN 各有一组代理监听 socket，eBPF 按 ingress ifindex 取该 LAN 的 `lan_addr`，再与共享 `GROUP_PORT[g]` 构造 tuple 查找。目的为已配置 LAN 网段的普通包直接交内核路由；持续 TCP 保护和现有碎片限制仍然生效。用户配置使用带稳定名称的 `lans` 列表，旧 `lan` + `dhcp` 输入归一化为 `default`，详见完整配置示例。

## 9. 用户态组件

单进程 `xgatewayd`，tokio 运行时。

### 9.1 DHCP

- `dhcproto`，监听 `ens19`，`SO_BINDTODEVICE`
- 租约写入 SQLite，见第 10 节
- 静态绑定按 MAC 配置

### 9.2 DNS

- `hickory-proto` 编解码，转发逻辑自写
- 流程：
  1. 按有序规则表匹配域名，得到暂定结果（可能为"待 IP 判定"）
  2. 按 DNS 策略选择上游（见下）
  3. 对每个 A 记录走 5.2 路径 A 得到最终 target
  4. **先**写 `DNS_IP`，`expire_ns = now + TTL + grace`
  5. **再**回包
- DNS 上游策略独立于分流规则配置（对应 Clash 的 `nameserver-policy`）：按域名或 geosite 选上游组，未命中走默认上游
- 境外上游的查询经由指定代理组发出
- AAAA：返回 NOERROR 空应答
- 缓存命中时同样刷新 `DNS_IP` 条目
- 用户态额外维护 `IP → 域名` 的反查表（带过期），供 `lb` 一致性哈希和日志使用
- 已知公共 DoH 端点通过规则集 `REJECT`

### 9.3 代理

- `shadowsocks` crate
- 每个代理组一个 TCP 监听 + 一个 UDP 监听，均 `IP_TRANSPARENT`
- TCP：`accept()` 后 `getsockname()` 得原目的地址
- UDP：`IP_RECVORIGDSTADDR` 取原目的地址；回包 socket 按原目的地址缓存，带空闲超时
- 所需权限：`CAP_NET_ADMIN`、`CAP_BPF`

### 9.4 Map 维护

- 定时清理 `DNS_IP` 中已过期条目
- 定时扫描 `FLOW`，按 8.2 节的超时规则删除条目

**热更新（不断线）**

触发方式：配置文件变更（inotify）、`SIGHUP`、规则集远程更新完成。流程：

1. 在内存中完整解析并编译新配置与规则（域名匹配器、IP 规则、LPM 目标内容）；任一步失败则保留旧配置并记录错误，数据面不受影响
2. 为新增的代理组分配组号、打开监听 socket，写入 `GROUP_PORT`
3. `CIDR` 差量更新：先插入或覆盖新增与变化的前缀，再删除不再存在的前缀，过程中不出现"范围内无条目"的窗口
4. `DNS_IP` 原地重判：遍历用户态的反查表（IP → 最近一次解析出它的域名），用新规则重新计算 target 并覆盖写入；**不清空、不删除**
5. `CONFIG.generation` 加一
6. 用 `arc-swap` 原子切换用户态规则集与代理组表
7. 被删除的代理组进入排空状态：保留其监听 socket 与组号，直到 `FLOW` 中不再有指向它的条目（或达到最长排空时间，默认 24 小时）后才关闭；排空期间组号不复用

效果：

- 已有连接由 `FLOW` 固定，继续使用原来的 target 与上游节点
- 新连接立即使用新规则
- DNS 缓存不清空：缓存保存原始应答，target 在每次回包时按当前规则计算
- `select` / `auto` / `fallback` 切换节点同样只影响新连接，已建立的代理连接保持原上游

- 启动顺序：
  1. 写 sysctl 并校验
  2. 重建 nftables `inet xgateway` 表
  3. 建立策略路由（fwmark → 表 100，表 100 的 local default）
  4. 加载 eBPF，写 `CONFIG`、`GROUP_PORT`
  5. 编译并写入 `CIDR`
  6. 打开 SQLite，恢复 DHCP 租约与 select 选择
  7. 启动 DHCP / DNS / 代理监听
  8. 挂载 tc 程序（必须最后，否则被标记的包可能没有路由或没有 socket 接收）
- 退出顺序与之相反：先卸载 tc，再关闭监听，最后清理策略路由与 nftables 表
- 故障行为：tc link 不 pin，进程异常退出后 tc 程序自动卸载，流量回落为内核直连；但 DNS 同时不可用，因此依赖 systemd `Restart=always` 快速恢复

### 9.5 可观测性

- `/metrics`，Prometheus 格式：
  - `xgateway_rule_hits_total{rule, target}`
  - `xgateway_rule_bytes_total{rule, target}`
  - `xgateway_group_selected{group, member}`
  - `xgateway_node_latency_ms{node}`
  - `xgateway_node_up{node}`
  - `xgateway_dns_queries_total{upstream, rcode}`
  - `xgateway_dhcp_leases_active`
  - `xgateway_flows{proto, target}`
  - `xgateway_flows_stale_generation`：判定于旧规则版本、仍存活的连接数

## 10. 持久化：SQLite

使用 `rusqlite`（bundled），WAL 模式，`synchronous = NORMAL`。

**选型理由**：数据量很小、单进程独占、需要崩溃后可恢复且不能写坏。SQLite 单文件、事务保证原子写入，比定期落盘 JSON 更不容易在断电时损坏，也比引入 sled/redb 等 KV 更容易手工排查（直接 `sqlite3` 打开查看）。

```sql
CREATE TABLE dhcp_lease (
    mac         TEXT PRIMARY KEY,
    ip          TEXT NOT NULL UNIQUE,
    hostname    TEXT,
    expires_at  INTEGER NOT NULL,      -- unix 秒
    updated_at  INTEGER NOT NULL
);

CREATE TABLE group_selection (
    group_name  TEXT PRIMARY KEY,
    member      TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE schema_version (version INTEGER NOT NULL);
```

- DHCP ACK 时写租约；启动时加载未过期租约
- 不存 DNS 缓存、健康检查结果、`DNS_IP` 内容，这些重启后重建即可
- 数据库访问放在单独的阻塞线程（`spawn_blocking` 或专用线程 + channel），不阻塞 tokio

## 11. 工程结构

```
xgateway/
├── xgateway-common/     # 共享 map 结构体，no_std
├── xgateway-ebpf/       # tc 程序
├── xgateway/            # xgatewayd
│   ├── src/
│   │   ├── main.rs
│   │   ├── bpf.rs
│   │   ├── dhcp/
│   │   ├── dns/
│   │   ├── rules/
│   │   │   ├── model.rs        # 有序规则表
│   │   │   ├── compile.rs      # IP 规则 → LPM
│   │   │   ├── domain.rs       # 域名匹配器
│   │   │   └── formats/        # geoip / geosite / mmdb / clash
│   │   ├── group/              # select / auto / fallback / lb + 健康检查
│   │   ├── proxy/
│   │   ├── store.rs            # SQLite
│   │   ├── api.rs
│   │   └── metrics.rs
│   ├── proto/                  # v2ray router .proto
│   └── build.rs
└── config.example.yaml
```

## 12. 配置示例

```yaml
lan:
  interface: ens19
  address: 10.88.0.1/24

wan:
  interface: ens18

storage:
  path: /var/lib/xgateway/xgateway.db

routing:
  fwmark: 1
  table: 100

dhcp:
  range: [10.88.0.100, 10.88.0.250]
  lease: 12h
  static:
    - mac: "aa:bb:cc:dd:ee:ff"
      ip: 10.88.0.10

dns:
  listen-port: 53
  grace: 60s
  upstreams:
    - name: cn
      servers: [223.5.5.5, 119.29.29.29]
      via: DIRECT
    - name: global
      servers: [1.1.1.1, 8.8.8.8]
      via: proxy
  policy:
    "geosite:cn": cn
    "geosite:private": cn
  default-upstream: global

nodes:
  - name: hk1
    type: ss2022
    address: x.x.x.x:8388
    method: 2022-blake3-aes-256-gcm
    password: "<base64 key>"
  - name: jp1
    type: ss2022
    address: y.y.y.y:8388
    method: 2022-blake3-aes-256-gcm
    password: "<base64 key>"

groups:
  - name: auto
    type: auto
    members: [hk1, jp1]
    url: http://www.gstatic.com/generate_204
    interval: 300s
    tolerance: 50ms
  - name: proxy
    type: select
    members: [auto, hk1, jp1, DIRECT, REJECT]
    default: auto
  - name: lb
    type: lb
    strategy: consistent-hashing   # 必填：consistent-hashing | round-robin
    members: [hk1, jp1]
    url: http://www.gstatic.com/generate_204
    interval: 300s

flow:
  tcp-idle: 2h
  udp-idle: 180s
  group-drain-max: 24h

proxy:
  port-base: 7890        # 组号 g 的监听端口 = port-base + g
  block-quic: true

rule-providers:
  geoip:
    type: geoip-dat
    url: https://.../geoip.dat
    interval: 24h
    via: proxy
  geosite:
    type: geosite-dat
    url: https://.../geosite.dat
    interval: 24h
    via: proxy
  my-direct:
    type: clash
    behavior: domain
    path: rules/my-direct.txt

rules:
  - GEOSITE,private,DIRECT
  - RULE-SET,my-direct,DIRECT
  - GEOSITE,category-ads-all,REJECT
  - GEOSITE,cn,DIRECT
  - GEOIP,private,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,proxy
```

**YAML 注意事项**

- 解析 crate：`serde-saphyr`（理由见第 14 节）
- 开启 `strict_booleans`，避免 YAML 1.1 风格的 `on` / `no` 被当成布尔值
- MAC 地址统一加引号，避免任何解析器对冒号分隔数字串的特殊处理
- 时长字段（`12h`、`60s`、`50ms`）以字符串解析，再用 `humantime` 转换
- `fwmark` 示例写成十进制；十六进制写法（`0x1`）是否被解析为整数，需在接入 `serde-saphyr` 时验证

## 13. 风险与待验证项

| 项 | 说明 | 验证方式 |
|---|---|---|
| sk_assign 与已建立 TCP 连接 | 后续包须查到已建立 socket | 抓包确认长连接全程走代理 |
| DNS 写 map 时序 | 先写 map 后回包 | 冷缓存首包命中率统计 |
| UDP 回包源地址 | transparent socket 以非本地地址回包 | 语音 / 游戏类 UDP 实测 |
| CDN IP 共享 | 同一 IP 被不同 target 的域名解析到 | 记录冲突，后写覆盖并计数告警 |
| LPM 编译正确性 | 有序语义与 LPM 结果一致 | 随机规则 + 随机地址的差分测试（对比朴素首次匹配） |
| geosite 属性语义 | `@cn` 等属性与上游行为一致 | 对照 v2fly 源码与上游测试用例 |
| `auto` 切换抖动 | 延迟接近的节点间频繁切换 | 容差 + 最短驻留时间 |
| rp_filter | sk_assign 非本机目的包被丢 | 确认 sysctl 生效 |
| `FLOW` 容量与淘汰 | 淘汰后的恢复路径（查本机 socket）是否可靠 | 人为缩小 map 容量压测，确认长连接不断 |
| 热更新不断线 | 规则翻转（代理 ↔ 直连）时已有连接保持 | 持续传输中翻转规则，观察连接与 `xgateway_flows_stale_generation` |
| `serde-saphyr` 的 serde 属性 | `rename_all = "kebab-case"` 等属性的行为 | 接入时为配置结构写解析测试 |

## 14. 已决定事项与待定问题

**已决定**

| 问题 | 决定 |
|---|---|
| 管理 API | 不兼容 Clash RESTful API，后续单独设计（7.4 节） |
| 规则更新是否清空 `DNS_IP` | 不清空。引入 `FLOW` 连接固定 + `DNS_IP` 原地重判，规则变更只影响新连接（8.2、9.4 节） |
| `lb` 策略 | 两种都支持，`strategy` 必填，由用户选择 |
| YAML 解析 crate | `serde-saphyr` |

**YAML crate 选型依据**（2026-10-13 查证）

- `serde_yaml`：原作者已停止维护
- `serde_yml`：RustSec 公告 RUSTSEC-2025-0068 将其列为不健全（unsound）且无人维护，仓库已归档
- `serde_norway` / `serde_yaml_ng`：`serde_yaml` 的维护 fork，crates.io 上最后一次发布分别在 2024-12 和 2024-05；后者依赖已无人维护的 `unsafe-libyaml`
- `serde-saphyr`：纯 Rust 实现，crate 自身禁止 `unsafe`，最近发布 1.3.0（2026-09）；支持反序列化到 serde 结构体、带行列号的错误信息、可配置的解析预算（防恶意输入）

**待定**

1. 管理 API 设计
