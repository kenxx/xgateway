# xgateway

为一个或多个 LAN 提供 DHCP、DNS 和透明代理的 Linux IPv4 网关。每个 LAN 可独立启停 DHCP，共享出口和代理规则。分流由 tc/eBPF 完成，支持内核直连及 Shadowsocks 2022 代理。

提供 IPv4 多 LAN 网关、Web 管理后台、HTTP/Unix socket API、`xgatewayctl` 和可选 Prometheus 出口。管理接口路径为 `/api/v1`，实现契约见[管理 API](docs/api-v0.2.md)与[OpenAPI 3.1](docs/openapi.json)，代码职责见[架构说明](docs/architecture.md)。

## 核心能力

- **有序规则**：从上到下首次匹配。域名规则与 IP 规则按原始序号比较；LPM 编译保留首次匹配语义。
- **规则集**：GeoIP/GeoSite protobuf `.dat`、Country MMDB、Clash text/YAML 的 `domain`、`ipcidr`、`classical`。GeoSite 属性按固定版本上游的键存在性语义取交集。远程文件可直连或经指定组下载，先验证再替换缓存；失败使用上一有效版本。不支持 sing-box `.srs` 或 mihomo `.mrs`。
- **代理组**：嵌套 `select`、`auto`、`fallback`、`lb`，成员可为节点、子组或内置 `DIRECT` / `REJECT`，加载时检测环。`lb.strategy` 必填，可选 `consistent-hashing` 或 `round-robin`。API select 选择持久保存，优先于配置 default；切换只影响新连接。
- **DHCP**：动态池、静态绑定、Offer 保留、续租、Release、Decline、Inform 与 SQLite 恢复。ACK 先落盘；撤销使用稳定 lease ID 和持久地址 guard，与分配/续租/ACK 串行，避免旧租约仍有效时重新分配地址。
- **DNS**：UDP/TCP 客户端监听，支持 UDP、TCP、DoH、DoT 上游及独立代理策略、AAAA 空应答、TTL 缓存、多个 A 记录分别判定。上游协议可独立于客户端协议选择，TCP/TLS/HTTPS 连接可复用。写入 `DNS_IP` 后才回包，透明 UDP 回复保持原 DNS 服务器源地址。主动规则预览使用独立解析与调度状态。
- **SS2022**：三个 `2022-blake3-*` cipher，实际加密 TCP/UDP、透明监听、原目的地址恢复、UDP 会话粘滞、重放窗口和回包 socket 缓存。TCP 支持服务器先发数据及半关闭。
- **连接固定与终止**：FLOW 保存首包目标及规则 generation/index；代理 session 有独立实例 ID。终止按 incarnation 条件清理，TCP 先安装保护再关闭，UDP 仅取消指定 association。
- **统一热更新**：API、配置文件监控、SIGHUP 与 provider 定时更新共用候选/提交管线。冻结输入、检查版本并合并最新有效 override；先写持久意图，再发布并确认。结构变化报告 `restart_required`。
- **持久控制与观测**：daemon 使用 SQLite WAL/FULL，保存租约、选择、operation、幂等、审计、outbox 和规则历史。规则统计按 generation 归属；列表冻结分页，SSE 按连续发布水位补发。
- **Web 管理后台**：pnpm、Vite、TypeScript、React、Tailwind CSS，直接接入管理 API。支持概览、策略组切换、节点探测、代理会话终止、DNS、DHCP、规则预览、规则集更新、配置候选提交、宿主修复和操作审计；由服务器验证管理员/只读权限。

- **流量统计**：按 LAN/IP 记录客户端双向 IPv4 总量，按实际代理节点记录有效载荷；SQLite 保留 48 小时分钟明细、31 天小时汇总及永久累计，后台提供趋势、排行与筛选，Prometheus 导出持久 Counter。预留客户端 ID 和未来用户归属。口径、API、恢复边界与 Grafana 查询见[流量统计说明](docs/traffic-accounting.md)。

## 环境

- Debian 13 / Linux 6.12 或更新版本，IPv4、单个 VLAN。
- Rust stable（本次验证环境为 1.99.0）、nightly 的 `rust-src`、`bpf-linker`。
- `nftables`；编译 bundled SQLite 需要 C 编译器。
- 网关运行需要 root、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_BPF` 及绑定低端口的权限。
- `/sys/fs/bpf` 挂载 bpffs，供最小 TCP 保护 hook 与 map 持久 pin。

`xgatewayd` 管理 LAN 地址、sysctl、策略路由、独占的 `inet xgateway` nftables 表及 TCX link。WAN 应已由宿主机提供正常上游连接和默认路由。无线控制器/交换机需要将该 SSID 的 VLAN 送到 LAN 接口，开启本机 DHCP 的 VLAN 应避免其他 DHCP server/relay 发放冲突配置。

## 构建

```bash
rustup component add rustfmt clippy
rustup toolchain install nightly-2026-10-13 --profile minimal --component rust-src
# 安装 bpf-linker 官方预编译程序，并确保它在 PATH 中。
./scripts/build-ebpf.sh
cargo build --release -p xgateway --bins
```

`bpf-linker` 安装说明：[官方仓库](https://github.com/aya-rs/bpf-linker#installation)。直接 `cargo install` 需要匹配的 LLVM 开发环境；本次验证环境使用官方 0.11.1 预编译程序。

产物为 `target/release/xgatewayd`、`target/release/xgatewayctl` 和 `target/bpfel-unknown-none/release/xgateway-ebpf`。

构建后台（Node 24+、pnpm 11.25.0）：

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

产物为 `web/dist/`。构建 Deb/tar 前必须生成此目录；Actions 自动构建并包含全部页面资源。开发模式和前端模块说明见 [前端开发说明](https://github.com/kenxx/xgateway/blob/main/web/README.md)。

## Binary Release

在开发分支通过 Changesets 提交变更说明，代码 PR 合并到 `main` 后，Actions 自动维护指向 `main` 的版本 PR；版本 PR 合并到 `main` 后，编译 Linux amd64/arm64，并发布 `.deb` 与 tar 包到 [GitHub Releases](https://github.com/kenxx/xgateway/releases)。包包含 daemon、CLI、同版本 eBPF、Web 后台、配置工具、systemd 单元与 SHA256 校验文件。当前版本见 `CHANGELOG.md`。

```bash
npm ci --ignore-scripts
npm run changeset
```

GNU 发布包需要 glibc 2.39+、Linux 6.12+，支持 Debian 13。一次性 Actions 设置、版本更新与重试流程见 [发布说明](docs/releases.md)。

## Debian 部署

下载对应架构的 `.deb` 和 `.deb.sha256`，校验后用 apt 安装。包会安装依赖、部署 systemd 服务和 helper、管理私有目录权限，并在启动时自动准备 bpffs。

```bash
sha256sum --check xgateway_0.0.1_amd64.deb.sha256
sudo apt install ./xgateway_0.0.1_amd64.deb
sudo xgateway-setup --lan-interface ens19 --wan-interface ens18 \
  --lan-address 10.88.0.1/24
sudo xgatewayctl GET /system
```

将示例 LAN、WAN 和网关地址换成实际网络参数；arm64 使用对应文件。`xgateway-setup` 自动生成 DHCP 范围和 DIRECT 配置、启用 root-only 管理 API，校验配置并启动服务。已有配置默认保留，升级保留配置和 SQLite。具体前提、选项、升级与恢复见 [部署说明](docs/deployment.md)。

### 开启 Web 管理后台

已有配置执行以下命令，保留节点、规则和其他网关设置：

```bash
sudo xgateway-setup --enable-web --web-listen 127.0.0.1:9091
sudo cat /etc/xgateway/tokens/web-admin
```

打开 `http://127.0.0.1:9091/` 并输入 token。远程使用 SSH 隧道或 HTTPS 同源反向代理。首次 setup 也可增加 `--web-listen`；默认安装不开 TCP。只读凭据、LAN 访问和部署细节见 [后台部署说明](docs/web-deployment.md)。

## 配置和运行

[config.example.yaml](config.example.yaml) 是可解析的完整示例，包含可选 API 的注释配置。里面的 SS 地址和全零密钥只展示格式，部署前必须替换，并调整接口和网段。

```bash
# 仅校验本地 YAML 的语法、字段类型和静态配置约束。
target/release/xgatewayd --check -c config.example.yaml

# 在目标网关上运行；事先挂载 bpffs。
sudo mount -t bpf bpf /sys/fs/bpf  # 已挂载时无需重复执行
sudo target/release/xgatewayd -c /etc/xgateway/config.yaml \
  --bpf-object target/bpfel-unknown-none/release/xgateway-ebpf
```

`--check` 只读取指定的 YAML 文件，检查语法、字段类型和静态配置约束，不发起网络连接，不读取 provider、缓存或 token 文件，也不创建或更新 SQLite、staging 或宿主网络。provider 内容、完整规则编译和 token 文件校验在启动或重新加载时执行。本地 provider 路径相对于配置文件目录。时长使用 `12h`、`180s`、`50ms` 等字符串；MAC 地址加引号；布尔值使用 `true` / `false`。

[systemd 服务单元](docs/deployment.md) 与 `xgateway-bpffs.service` 配套使用，由后者复用或自动挂载 bpffs。Deb 包会完整安装这两个单元和前置检查工具；tar 的手工安装步骤见包内 `INSTALL.md`。daemon 单元保持 `ProtectSystem=strict`，只允许写配置目录、state/runtime 目录与 bpffs。

`/etc/xgateway` 应由 root 管理。daemon 在配置旁写入私有 `.config.yaml.xgateway-state.json`（root、0600），保存配置与数据库路径，供配置损坏时查找未完成提交并恢复；不会把节点密钥或 token 写进 locator。配置文件监控和 `systemctl reload xgateway` 都会准备并提交新候选。

正常退出卸载普通 classifier，关闭服务并清理所属路由/nftables；最小 TCP 保护 hook 和保护 map 保持 pin。同一内核启动周期内，旧代理 TCP 包在停止、崩溃、重启的间隙继续受保护，不回落 DIRECT。恢复判定继续允许未标记 DIRECT TCP。整机重启不保留这些 TCP session。

### 多 LAN

同一实例可配置 1..32 个 LAN。PVE 为虚拟机提供多张分别接入对应 VLAN 的网卡后，使用 `lans` 列表替换原来的顶层 `lan` 和 `dhcp`：

```yaml
lans:
  - name: default
    interface: ens19
    address: 10.88.0.1/24
    dhcp:
      range: [10.88.0.100, 10.88.0.250]
      lease: 12h
  - name: office
    interface: ens20
    address: 10.89.0.1/24
    dhcp:
      range: [10.89.0.100, 10.89.0.250]
      lease: 12h
```

各 LAN 网段互不重叠，接口互不重复且与 WAN 不同。LAN 之间直接路由互通；统一使用现有 WAN、DNS 上游/缓存、规则、代理组和节点。每个 LAN 的客户端分别获得本网段网关和 DNS 地址，租约、固定绑定和撤销保护按稳定的 `name` 区分。同一 MAC 可以在不同 LAN 分别获得租约。

旧的 `lan` + 顶层 `dhcp` 写法仍有效，自动视为 `name: default`；新旧格式不能混用。旧数据库租约迁移到 `default`，因此改用列表时原 LAN 应保留该名称。更换 LAN 名称相当于新的租约作用域。升级数据库前保留停机备份，旧版本不能直接读取升级后的租约 schema。

增加/删除 LAN 或修改名称、网卡、网关地址需要重启，启停 DHCP 也需要重启；已启用 LAN 的 DHCP 池、租期和固定绑定仍支持热更新。`xgateway-setup` 首次初始化继续生成兼容的单 LAN 配置，多 LAN 可按[完整配置示例](config.example.yaml)修改。

在对应 LAN 写 `dhcp: null` 或省略该段即可只提供 IPv4 网关、DNS 和分流。旧单 LAN 写法也可将顶层 `dhcp` 设为 `null`。关闭后本机不在该接口监听 DHCP、不续租、不应用该段里的固定分配及 `egress`；不会清空 SQLite，也不会立即撤回客户端已有租约。迁移时先安排静态 IP（掩码、网关、DNS）或由其他 DHCP 服务下发；若仍希望 xgateway 分流，默认网关应指向 xgateway 的 LAN 地址。

管理租约可通过 `GET /api/v1/dhcp/leases?lan=office` 筛选，响应行及地址池含 `lan_id`。多 LAN 撤销操作必须携带 `?lan=office`，后台会自动使用当前行的 LAN。

### 为 DHCP 固定 IP 指定代理出口

在现有 LAN 的 `dhcp.static` 条目中添加 `egress`，其中 `node` 是已有的 SS2022 节点名，`dns` 是该节点可以访问的 IPv4 DNS 服务器。

```yaml
static:
  - mac: "aa:bb:cc:dd:ee:ff"
    ip: 10.88.0.10
    egress:
      node: hk1
      dns: 1.1.1.1
```

网关把这个源 IP 的转发 IPv4 TCP/UDP 交给指定节点，包括 QUIC 和发往外部 DNS 的请求。设备向本网关的 53 端口查询时，原始查询通过同一节点发给 `egress.dns`。这条路径绕过目标规则、代理组选择和全局 QUIC 阻断。节点故障会使绑定设备的代理流量失败。网关转发防火墙会丢弃绑定 IPv4 地址的直转流量，以及绑定 MAC 的 IPv6 转发。

DHCP、ARP、网关本地管理和同一广播域内直接交换的流量保留原行为。该功能按 LAN 和源 IPv4 识别转发流量，因此设备需要使用绑定地址。新增、修改或移除 `egress` 后须重启服务。使用绑定会占用一个代理监听槽位，与代理组共用 64 个槽位。

### 代理组选择直连或阻断

`DIRECT` 和 `REJECT` 可以加入所有类型的代理组，名称区分大小写且保留，不能另行定义成普通节点或组。例如在现有节点配置后加入：

```yaml
groups:
  - name: proxy
    type: select
    members: [hk1, jp1, DIRECT, REJECT]
    default: hk1
rules:
  - MATCH,proxy
```

后台或管理 API 可把 `proxy` 切换为 `DIRECT`（宿主直连）或 `REJECT`（阻断，不连接上游），选择会持久保存。组内直连通过用户态受管连接转发，进程重启会中断；规则直接写 `DIRECT` 则由内核转发。已有连接和 UDP 会话保持原选择。

`proxy.block-quic: true` 会阻断规则目标为代理组的 UDP/443，组内选中 `DIRECT` 也受影响；规则直接选择 `DIRECT` 不受该开关影响。

| 组类型 | 内置成员的行为 |
| --- | --- |
| `select` | 明确选择 `DIRECT` 或 `REJECT`，不会因健康变化自动改选 |
| `auto` | 对 `DIRECT` 按真实直连路径测速；`REJECT` 不探测，只在无可用非拒绝候选时选用 |
| `fallback` | 按配置顺序选择，遇到 `REJECT` 即终止；`[hk1, DIRECT, REJECT]` 明确允许直连兜底 |
| `lb` | `DIRECT` 正常参与分配；加入 `REJECT` 会让分配到它的流量被拒绝 |

组嵌套也保留这些行为。只有明确配置并选中 `DIRECT` 才会直连，代理连接失败不会隐式降级为直连。

### DNS 上游协议

`dns.upstreams[].servers` 支持以下地址。显式指定协议后，客户端发来 UDP 查询也可以通过 TCP、DoH 或 DoT 请求上游；客户端连接方式不决定上游协议。

| 地址示例 | 上游协议 | 默认端口 | 经代理时使用 |
| --- | --- | --- | --- |
| `udp://223.5.5.5:53` | DNS over UDP | 53 | SS UDP |
| `tcp://1.1.1.1:53` | DNS over TCP | 53 | SS TCP |
| `tls://dns.google:853` | DNS over TLS（DoT） | 853 | SS TCP |
| `https://cloudflare-dns.com/dns-query` | DNS over HTTPS（DoH） | 443 | SS TCP |

保留裸 IP 写法，例如 `1.1.1.1`：UDP 客户端使用 UDP 上游，TCP 客户端使用 TCP 上游，与旧配置行为一致。要在 SS UDP 不稳定时强制使用 TCP，可配置：

```yaml
dns:
  listen-port: 53
  grace: 60s
  upstreams:
    - name: cn
      servers: [udp://223.5.5.5:53, udp://119.29.29.29:53]
      via: DIRECT
    - name: global
      servers: [tcp://1.1.1.1:53, tcp://8.8.8.8:53]
      via: proxy
  default-upstream: global
```

`via` 为 `DIRECT` 或配置中精确匹配的代理组名，适用于全部上游协议。组最终选中 SS 节点时，请求及其 TLS/HTTPS 连接经过 SS；选中 `DIRECT` 时直接出网；选中 `REJECT` 时终止本次查询，不再尝试其他服务器。`via` 不能直接写 `REJECT` 或单个节点名。代理失败不会隐式转为直连。服务器按配置顺序尝试，超时或失败后尝试下一台。UDP 收到截断响应（TC=1）时重试同一服务器的 TCP；UDP 超时本身不会隐式切换为 TCP。

DoH、DoT 使用随程序内置的 Mozilla 根证书集合校验证书；当前不支持自定义 CA。域名上游可以配置每个 upstream 独立的 `bootstrap` 地址映射，连接这些 IP，同时保留原始域名用于 TLS SNI、证书校验和 HTTP Host：

```yaml
- name: encrypted
  servers:
    - https://cloudflare-dns.com/dns-query
    - tls://dns.google:853
  bootstrap:
    cloudflare-dns.com: [1.1.1.1, 1.0.0.1]
    dns.google: [8.8.8.8, 8.8.4.4]
  via: DIRECT
```

`via: DIRECT`，或 `via` 组的任意嵌套成员含 `DIRECT` 时，所有域名上游都必须提供 `bootstrap`；校验覆盖所有可选成员，不只看当前选择。任何 `via` 下的 UDP 域名上游也必须提供映射，避免循环解析并确保 UDP 响应来源可验证。只有整个组不含 `DIRECT` 时，经代理的 TCP、DoH、DoT 域名上游才可省略 bootstrap，由 SS 服务端解析。提供映射后仍按同一组的实际选择连接这些 IP，不会另外向本地 DNS 发起引导查询。bootstrap 值是地址清单，不是另一组 DNS 服务器 URL。

### DNS policy 引用规则集

`dns.policy` 可以通过 `rule-set:provider-name` 或 `RULE-SET:provider-name` 引用 `rule-providers` 中已配置的集合。以下片段加入现有配置后，将该集合命中的域名交给名为 `cn` 的 DNS 上游；未命中时继续匹配其他 policy，最终使用 `default-upstream`：

```yaml
rule-providers:
  local-direct:
    type: clash
    behavior: domain
    path: rules/direct.txt
dns:
  policy:
    "rule-set:local-direct": cn
```

在配置文件旁创建 `rules/direct.txt`，内容为：

```yaml
payload:
  - '+.example.cn'
  - 'exact.example.com'
```

`+.example.cn` 匹配根域和全部子域；`exact.example.com` 只匹配该域名。provider 名称保留大小写，必须精确匹配；空名称或不存在的名称会导致配置校验失败。混合集合只使用域名、后缀、关键词和正则规则，忽略 IP 规则；只有 IP 的集合可引用，但不会命中 DNS policy。

规则集在加载配置时编译并复用，不会为每次查询读取或下载文件。是否用于 DNS 完全由 `dns.policy` 配置决定；仅在路由 `rules` 中引用 `RULE-SET` 不会改变 DNS 上游。所有 policy 仍按 selector 的字典顺序首匹配，不按 YAML 书写顺序或最长后缀选择。

配置热更新会保留现有 DNS 响应缓存；需要让已缓存的域名立即使用新上游时，应清除 DNS 缓存。

## 管理 API 与 CLI

没有 `api` 配置时管理 API 关闭。加入 `api: {}` 即启用默认 `/run/xgateway/api.sock`，权限 0600；检查 `SO_PEERCRED`，只有 root 获得 admin 身份。TCP 默认关闭，可显式配置 IPv4 `listen`。

TCP 使用 Bearer token；token 文件须为 root 所有、不可供组或其他用户访问（推荐 0600），内容为至少 32 字节随机熵的 ASCII token。`admin` 可写和主动诊断，`read` 可 GET/SSE 和受保护 metrics；`resolve=true` 需要 admin。监听地址在 LAN 或为 wildcard 时须 `allow-lan: true`，认证仍然必需。管理网地址无需开放 LAN；nft input 保护同时阻止 LAN 经路由到达管理地址，不影响转发到远端相同端口的流量。

默认 Unix socket 用法：

```bash
sudo target/release/xgatewayctl GET /system
sudo target/release/xgatewayctl GET /groups
sudo target/release/xgatewayctl --wait 30 --idempotency-key validate-1 \
  POST /config/validate
```

TCP 和 OpenAPI：

```bash
sudo target/release/xgatewayctl --url http://127.0.0.1:9091 \
  --token-file /etc/xgateway/tokens/admin GET /system

target/release/xgatewayctl openapi > docs/openapi.json
```

Linux 运行 daemon 和 `xgatewayctl` 需安装 `ca-certificates`。管理 CLI 的 HTTPS 请求通过系统信任库验证服务器证书，内部 CA 需加入系统信任库。DNS 的 DoH/DoT 使用内置根证书，见上文。

写配置后调用 validate，检查 `result` 中的差异和 `restart_required`，再将候选 ID 与基准 generation 传给 `/config/reload`。select PUT/DELETE 同样带页面读到的配置 generation 和 selection revision。完整请求示例见 [API 文档](docs/api-v0.2.md)。

写请求统一返回持久 operation。`wait` 为 0–30 秒；未完成返回 202，终态返回 200，**HTTP 200 仍可能是 `status: failed`**。失败可以同时包含已确认的部分 `result`。客户端断开不取消操作；响应丢失用相同 Idempotency-Key 重试。CLI 对失败 HTTP 或 failed operation 返回非零退出码。

Prometheus 使用独立 `--metrics-listen 127.0.0.1:9090`，仅开放 `/metrics`。启用 API 时默认 `metrics-auth: true`，抓取需 Bearer token；未配置 API 时保留原独立 metrics 的无 token 行为。API/metrics 的 IPv4 LAN 边界分别检查，关闭 metrics 认证不会取消网络边界。TCP 不内置 TLS，跨网使用受信任的 TLS 反向代理。

## 测试

```bash
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/build-ebpf.sh

# 检查实际 ELF/map ABI，无需内核权限。
XGATEWAY_EBPF_OBJECT="$PWD/target/bpfel-unknown-none/release/xgateway-ebpf" \
  cargo test -p xgateway --lib bpf_object_schema -- --ignored

# 隔离 Linux 6.12 虚拟机中的真实内核、数据包、daemon 和管理 API 测试。
python3 scripts/kernel-vm.py --daemon target/release/xgatewayd
```

测试覆盖规则差分、二进制规则集、SQLite 并发/恢复、DHCP/DNS socket、三个 SS2022 cipher、TCP 半关闭/取消、候选与选择并发、operation 幂等、HTTP/UDS 认证、分页、SSE 和 CLI。隔离内核测试进一步检查实际 verifier、透明数据包路径、保护 hook、LAN 防火墙与管理操作。默认测试不修改宿主机网络；受限执行环境仍需允许 localhost 网络。

虚拟机脚本按 SHA256 校验并缓存固定版本 Debian 包，使用软件模拟，无需宿主机 root 或 KVM。首次运行需要下载依赖并构建测试程序。特权网络测试只在显式隔离环境中执行。

## 当前边界

- 数据面和 API/metrics 监听仅支持 IPv4，可服务多个互不重叠的 LAN；不兼容 Clash API，也不提供配置上传/编辑接口。Web 配置页用于审阅并提交服务器文件变更。
- 非本机 IPv4 分片当前丢弃，防止无法解析端口的分片绕过分流；需要关注路径 MTU。
- 规则、节点、组、DNS、各 LAN 的 DHCP 与 API token 可热更新。LAN 增删/名称/接口/地址、WAN 接口、routing mark/table、数据库路径、DNS/proxy/API 监听、UDS 路径、API 启停、allow-lan、metrics-auth 和 ui-directory 变化需要停机重配。
- 同名 LAN 被删除后重建，若 ifindex 改变，宿主 reconcile 返回 `restart_required`，需要重启 daemon 重新绑定 socket。清理不会修改同名新接口的地址或 sysctl。
- 同一个 IP 被不同域名解析时使用最近一次域名并累计冲突；共享 CDN 地址可能导致后解析域名的策略影响新连接。
- 代理连接不能跨 daemon 重启继续传输；持续 TCP 保护保证旧包安全，客户端需要重连。UDP 终止允许下一数据报建立新 association，不是永久封禁。
- TCP 保护容量为 65,536；容量不足时管理终止失败，超过 `group-drain-max` 的强制排空延后，保留旧 listener/组号。完整扫描或保护尚未确认时同样延后，不提前释放有引用的资源。
- FLOW 数量是可淘汰缓存的观测，不是全网活动连接数；未能证明的规则/节点归属和不完整计数显示 null。历史元数据有引用保留期及预算，达到配额会拒绝新提交。
- 数据面统计覆盖进入分流计数路径的 LAN 包，字节为 IPv4 total length；DHCP、本机管理、53 劫持和保护 hook 提前丢弃的包不计入。FLOW 插入计数可因 LRU 重建重复增加。
- DNS 单次业务查询总预算固定 10 秒，bootstrap、后续上游、TCP 回退和池重连共用；诊断为 5 秒。HTTP、证书和 DNS 内容错误不会误计为 SS 节点故障。
- 统计保留活动/历史会话引用的计数，以及最多 4096 条无引用明细（写入批次间最多额外 256 条）。压缩后节点/规则累计值显示 null 并提供 sample 与完整性标记，全局累计及活动数保持准确。Prometheus 名称累计独立保留最多 8192 个 group/node 名称，已收录名称不因明细压缩丢失；超出名称归属计入 overflow，并标记不完整。overflow 字节按归属计数，group 和 node 同时溢出时会重复计入，不能当作实际业务字节。
- Prometheus 用 `xgateway_map_sample_complete{map="flows"|"stats"}` 标明采样完整性；不完整 FLOW 只输出 `xgateway_flow_sample_*`，不输出貌似完整的 `xgateway_flows`。

## 目录

```text
xgateway-common/        # no_std ABI、包解析及共享判定逻辑
xgateway-ebpf/          # classifier 与持续 TCP 保护程序
xgateway/src/           # xgatewayd、配置、规则、DNS、DHCP、组、代理、存储
xgateway/src/api/       # 管理 API、认证、operation、归档、快照、SSE、OpenAPI
xgateway/src/runtime/   # 启动/恢复、发布/回滚、资源管理与API适配
xgateway/src/bpf/       # 内核map、attachment、采样与持续TCP保护
xgateway/src/config/    # 配置schema、验证与脱敏
xgateway/src/bin/       # xgatewayctl HTTP/UDS 客户端
xgateway/proto/         # 固定版本官方 GeoIP/GeoSite protobuf schema
xgateway/tests/         # 特权包路径及管理 API 集成测试
web/                   # pnpm/Vite/React/TypeScript/Tailwind 管理后台
scripts/                # eBPF/包构建、版本管理与隔离内核测试
docs/architecture.md   # 当前架构与模块边界
docs/archive/           # 历史设计、审查与验证记录（不随包分发）
docs/api-v0.2.md        # 已实现管理 API 契约
docs/openapi.json      # 导出的 OpenAPI 3.1 定义
deploy/                 # systemd、首次配置工具与Deb生命周期脚本
```

模块职责和修改边界见 [代码结构](docs/architecture.md)。

许可证尚未确定。
