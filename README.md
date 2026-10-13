# xgateway

为单个 SSID/VLAN 提供 DHCP、DNS 和透明代理的 Linux IPv4 网关。直连流量由内核转发，分流由 tc/eBPF 完成，代理使用 Shadowsocks 2022。

核心实现按 [设计稿 v0.3](docs/design-v0.3.md) 编写。项目处于早期实现与验证阶段；当前没有前端或管理 API。`GET /metrics` 是设计规定的可选 Prometheus 出口。

管理接口提案见 [API 设计 v0.2](docs/api-v0.2.md)，覆盖不可变配置候选、操作与审计、持久 select 选择、安全代理终止、统计归属、分页和 SSE 恢复。文档列明所需核心扩展，尚未实现这些接口；[原稿 v0.1](docs/api-v0.1.md) 保留供对照。

## 核心能力

- **有序规则**：从上到下首次匹配。域名规则与 IP 规则按原始序号比较；LPM 编译保留首次匹配语义。
- **规则集**：GeoIP/GeoSite protobuf `.dat`、Country MMDB、Clash text/YAML 的 `domain`、`ipcidr`、`classical`。GeoSite 属性按固定版本上游的键存在性语义取交集。远程文件可直连或经指定组下载，先验证再替换缓存；失败使用上一有效版本。不支持 sing-box `.srs` 或 mihomo `.mrs`。
- **代理组**：嵌套 `select`、`auto`、`fallback`、`lb`，加载时检测环。`lb.strategy` 必填，可选 `consistent-hashing` 或 `round-robin`。测速结果在组间共享，包含容差、驻留时间、失败阈值及退避。
- **DHCP**：动态池、静态绑定、Offer 保留、续租、Release、Decline、Inform 与 SQLite 恢复。ACK 先落盘，更新保留仍占用的地址，避免新静态绑定抢占已有租约。
- **DNS**：UDP/TCP 转发、独立上游策略、AAAA 空应答、TTL 缓存、多个 A 记录分别判定。写入 `DNS_IP` 后才回包，透明 UDP 回复保持原 DNS 服务器源地址。
- **SS2022**：三个 `2022-blake3-*` cipher，实际加密 TCP/UDP、透明监听、原目的地址恢复、UDP 会话粘滞、重放窗口和回包 socket 缓存。TCP 支持服务器先发数据及半关闭。
- **连接固定**：`FLOW` 保存首包的 target、rule_id 和 generation。后续包保持原目标；代理 socket 消失时丢弃，不回落直连。LRU 淘汰后的 TCP 连接通过已建立 socket 的组标记恢复。
- **热更新**：配置文件变更、`SIGHUP` 和远程规则更新。先解析、编译并准备监听，再更新 map 和用户态快照。DNS 缓存保留，地址映射原地重判；删除的组保留组号并排空，默认最长 24 小时。
- **持久化与统计**：SQLite WAL/NORMAL 保存租约和 select 选择；导出规则、代理组、节点、DNS、租约、FLOW 与旧 generation 连接指标。

## 环境

- Debian 13 / Linux 6.12 或更新版本，IPv4、单个 VLAN。
- Rust stable（本次验证为 1.99.0）、nightly 的 `rust-src`、`bpf-linker`。
- `nftables`；编译 bundled SQLite 需要 C 编译器。
- 网关运行需要 root、`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_BPF` 及绑定低端口的权限。

`xgatewayd` 管理 LAN 地址、sysctl、策略路由、独占的 `inet xgateway` nftables 表及 TCX link。WAN 应已由宿主机提供正常上游连接和默认路由。无线控制器/交换机需要将该 SSID 的 VLAN 送到 LAN 接口，并停用该 VLAN 上其他 DHCP server/relay。

## 构建

```bash
rustup component add rustfmt clippy
rustup toolchain install nightly-2026-10-13 --profile minimal --component rust-src
# 安装 bpf-linker 官方预编译程序，并确保它在 PATH 中。
./scripts/build-ebpf.sh
cargo build --release -p xgateway
```

`bpf-linker` 安装说明：[官方仓库](https://github.com/aya-rs/bpf-linker#installation)。直接 `cargo install` 需要匹配的 LLVM 开发环境；本次验证使用官方 0.11.1 预编译程序。

产物为 `target/release/xgatewayd` 和 `target/bpfel-unknown-none/release/xgateway-ebpf`。

## 配置和运行

[config.example.yaml](config.example.yaml) 是可解析的完整配置示例。里面的 SS 地址和全零密钥只展示格式，部署前必须替换，并调整接口和网段。

```bash
# 校验配置、规则和 provider，不修改宿主机网络。
target/release/xgatewayd --check -c config.example.yaml

# 在目标网关上运行。
sudo target/release/xgatewayd -c /etc/xgateway/config.yaml \
  --bpf-object target/bpfel-unknown-none/release/xgateway-ebpf
```

`--check` 会读取本地 provider，或下载并缓存远程 provider；下载使用配置的 `via`。本地 provider 路径相对于配置文件目录。时长使用 `12h`、`180s`、`50ms` 等字符串；MAC 地址加引号；布尔值使用 `true` / `false`。

需要 Prometheus 时增加 `--metrics-listen 127.0.0.1:9090`，抓取 `/metrics`。默认不开放 HTTP 监听。select 选择通过配置的 `default` 修改并热更新，目前没有管理接口。

[deploy/xgateway.service](deploy/xgateway.service) 提供 systemd 单元；安装产物到单元对应路径后使用。退出先卸载 tc，再关闭服务和清理路由/nftables。link 不 pin，异常退出后不会留下 tc 程序。

```bash
sudo systemctl reload xgateway
```

## 测试

```bash
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/build-ebpf.sh

# 检查实际 ELF/map ABI，无需内核权限。
XGATEWAY_EBPF_OBJECT="$PWD/target/bpfel-unknown-none/release/xgateway-ebpf" \
  cargo test -p xgateway --lib bpf_object_schema -- --ignored

# 隔离 Linux 6.12 虚拟机中的真实内核测试。
python3 scripts/kernel-vm.py --daemon target/release/xgatewayd
```

测试包含随机 LPM/有序规则差分、二进制规则集 fixture、真实 SQLite 事务、DHCP/DNS socket、三个 SS2022 cipher 的 TCP/UDP、本地 HTTP(S)、缓存与热更新、UDP 粘滞、TCP 半关闭和取消。默认测试不修改宿主机网络；受限执行环境仍需允许 localhost 网络。

虚拟机脚本按 SHA256 校验并缓存固定版本 Debian 包，使用软件模拟，无需宿主机 root 或 KVM。首次运行需要下载依赖并构建测试程序。特权网络测试只在显式隔离环境中执行。

## 当前边界

- IPv6、多 VLAN、前端和管理 API 不在这次实现范围。
- 非本机 IPv4 分片当前丢弃，防止无法解析端口的分片绕过分流；需要关注路径 MTU。
- 规则、节点、组、DNS 策略和 DHCP 等可在进程内更新；接口、LAN 地址、路由 mark/table、数据库路径及监听端口变更目前会被拒绝并保留旧配置。这些结构变更需要停机重配。
- 同一个 IP 被不同域名解析时使用最近一次域名并累计冲突；共享 CDN 地址仍有设计稿所述限制。
- 进程重启会中断用户态代理连接；连接固定保证的是进程内规则/节点更新。

## 目录

```text
xgateway-common/        # no_std ABI、包解析及共享判定逻辑
xgateway-ebpf/          # 实际 tc classifier
xgateway/src/           # xgatewayd、配置、规则、DNS、DHCP、组、代理、存储
xgateway/proto/         # 固定版本官方 GeoIP/GeoSite protobuf schema
xgateway/tests/         # 特权包路径集成测试
scripts/                # eBPF 构建与隔离内核测试
docs/design-v0.3.md     # 核心设计稿
docs/api-v0.2.md        # 管理 API 提案（尚未实现）
deploy/                 # systemd 单元
```

许可证尚未确定。
