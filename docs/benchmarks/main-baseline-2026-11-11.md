# main 原生内核基线：2026-11-11

生产代码：main `21794ff`（已合并统计优化 PR #23）。本次只新增 benchmark 工具与文档，没有修改生产转发/统计代码。

**这是本机“无 flowtable 慢路径”基线，用于以后在相同环境比较改动。不是用户 PVE 上生产配置的成绩，也不是 xgateway 与 OpenWrt 的同负载对决。**

## 测了什么

- 完整 release `xgatewayd` + 同提交 eBPF ELF，真实内核 TC、透明代理、NAT、路由、SQLite；没有用 mock 或 QEMU 模拟网络吞吐。
- 对照：纯 Linux 路由 + NAT；然后是 xgateway DIRECT、SS2022 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305。
- 每种模式：35 秒空闲；TCP 单流上/下行、TCP 8 流上行、20Mbps 限速下行、UDP payload 1200 字节 100Mbps、UDP payload 64 字节 10Mbps；业务每项 5 秒、三次重复；最后 35 秒观察落盘。TCP 短测包含起步阶段，没有使用 iperf `--omit`；模式按 Linux、DIRECT、AES128、AES256、ChaCha20 顺序执行，未随机交错，不能视为长期最大吞吐或严格交错 A/B。
- 补充：每种模式连续 60 秒、20Mbps 下载，跨过至少两个常规 flush 时刻；该稳态样本各一次，用于检查低负载的 CPU 与写盘，不声称具有三次重复的置信区间。
- 补充：64 字节 TCP echo，分别测新连接首包和长连接往返，500 次/轮、三轮；这是含 Python 测试端开销的端到端时延与顺序请求率，不是高并发最大 CPS。
- CPU 时间、RSS/PSS（每 200ms 采样的观测峰值）、进程写入字节/调用数、测试容器 CPU/内存、BPF map 内存、iperf3 接收端吞吐、TCP 重传、UDP 丢包与抖动。

## 环境与比较边界

| 项目 | 设置 |
|---|---|
| 拓扑 | `client(c) — veth — gateway(g) — veth — upstream(u)`，完全隔离，无外部网络依赖 |
| 地址 | LAN `10.88.0.0/24`，WAN `10.99.0.0/24`；上游同时运行业务端点和 SS 服务端 |
| CPU | AMD EPYC 9V74；宿主可见 5 个 CPU，父 cgroup 配额 4 核；gateway 固定 CPU 0,1，client 固定 2，SS/iperf server 固定 3 |
| 内存 | 父 cgroup 上限 16GiB；没有为 daemon 单独设置 2GiB 上限，不能当作 2GiB PVE VM 内存压力试验 |
| 内核与容器 | Linux 6.18.57；原生 runc、Debian trixie 测试镜像；完整版本与镜像 ID 在 environment / host JSON 中 |
| 构建 | 常规 `cargo build --release --locked`，保留仓库 release/LTO 配置；匹配 eBPF 通过仓库脚本构建 |
| SS 服务端 | 官方 shadowsocks-rust `ssserver 1.25.0`，musl x86_64，单线程，CPU 3；三种 2022 cipher 分开测 |
| 规则与数据 | 单 LAN、单客户端、单条 MATCH、新数据库；SS 模式一个 select 组与一个节点；未模拟大订阅、DNS 查询负载、UI 轮询、已有 31 天历史及生产后台其他进程 |
| 包处理 | 两侧 veth 的 GRO/GSO/TSO 均关闭并保存状态；为了固定报文粒度，**这些成绩不代表默认 offload 开启时的吞吐上限** |
| flowtable | 宿主内核不支持 nft flowtable；显式使用 benchmark-only nft adapter 移除 flowtable 声明/插入规则，保留其余规则与原始 daemon/BPF 二进制 |
| 存储 | SQLite 在 `/workspace` 的磁盘 overlay 上，非 `/tmp` tmpfs；进程 `write_bytes` 是内核归因写入量，不是独占物理盘吞吐测量 |

`--without-flowtable` 不是生产配置特性。adapter 仅在测试容器 PATH 内生效，保存的 `nft.txt` 展示真实规则。main 自带的主机状态检查仍期待 flowtable，因此会记录一次 host drift 事件；这也会带来少量额外写入。未伪造检查结果。

CPU 的 `100%` 表示一个逻辑核，gateway 进程最多使用约 `200%`。不能直接把这里的数字与 PVE “2 CPUs” 的百分比混用。

- **gateway 进程 CPU**：包含 daemon 的线程时间，不能覆盖在流量生成端线程或 softirq 上执行的全部转发/eBPF 成本。
- **whole test CPU**：隔离测试容器的 cgroup CPU，包含 gateway、client、SS/iperf server、采样器和内核工作；用于相同测试拓扑的整体成本比较，不能全部算到 gateway 名下。
- **旧版辅助 CPU 0/1 字段**：前两阶段原始记录还保留 `gateway_cpu_cores_busy_percent`，它来自宿主 `/proc/stat`，非 idle 计算包含 steal，且无法隔离其他任务。已从摘要移除，不能据此归因网关成本；后续 runner 不再采集它。主表只用进程和隔离 cgroup 的 CPU 记账。
- **BPF bytes_memlock**：内核报告的 map 分配/锁定内存口径，不是 daemon RSS，也不是实际活跃条目乘以大小。
- **内存和写盘**：没有重复相加 RSS、BPF 内存、cgroup 内存。不同场景持续时间短于 flush 时，某项可能显示 0 写入；必须同时看完整模式窗口和最后 settle。

未测硬件瓦数、生产 VM 的总系统内存、物理 NIC 极限、跨公网 SS 延迟与长期泄漏。不能据这次短时新库测试断言截图中 1.55GiB 或持续约 2MB/s 写入已经消失。

## 结果

吞吐矩阵共 90 个业务样本（5 模式 × 6 场景 × 3 次），加 10 个 idle/settle 样本；另有 5 个 60 秒稳态样本、15 轮 echo 测试，以及 3 个 ChaCha20 小包 5Mbps 诊断样本。所有业务样本完成，echo 逐次校验 64 字节响应。

### 业务吞吐（三次中位数）

| 模式 | TCP 上行单流 Gbps | TCP 下行单流 Gbps | TCP 上行 8 流 Gbps | UDP 1200B Mbps / 丢包% | UDP 64B Mbps / 丢包% |
|---|---:|---:|---:|---:|---:|
| Linux NAT | 7.789 | 6.912 | 8.993 | 99.99 / 0.000 | 10.00 / 0.000 |
| xgateway DIRECT | 1.974 | 3.536 | 2.822 | 99.99 / 0.000 | 10.00 / 0.000 |
| SS2022 AES-128 | 1.060 | 2.258 | 2.307 | 99.15 / 0.000 | 9.91 / 0.017 |
| SS2022 AES-256 | 1.319 | 2.220 | 2.253 | 99.14 / 0.000 | 9.92 / 0.002 |
| SS2022 ChaCha20 | 1.171 | 1.830 | 2.204 | 99.82 / 0.161 | 8.11 / 15.963 |

UDP 目标速率分别为 100Mbps、10Mbps，测的是该包速率下的 CPU 和交付质量，**不是 UDP 最大吞吐**。范围、重传和抖动见完整 CSV。TCP 饱和结果受测试端单核与固定 offload 设置影响。

### ChaCha20 小包的限制

10Mbps、64B payload（约 19531 包/秒）时，三次丢包为 12.32%–17.22%，接收吞吐中位数 8.11Mbps；服务端 CPU 约 84%–86% 单核，gateway 约 23%。降低为 5Mbps 后，三次中位接收速率 4.96Mbps、丢包 0.000%，服务端 CPU 42.66%。这说明结果对包速率和服务端负载敏感，尚未定位丢包点，不能将原始丢包全部归因于 gateway，也不能把这个受限场景宣称为 SS 最大性能。

[降包速率诊断 CSV](main-2026-11-11/chacha-small-5m/summary.csv) 保留独立结果。进一步定位需要调整服务端 CPU/实例并观察 UDP socket / 队列丢包；本轮没有修改生产代码来掩盖丢包。

### 硬件资源

| 模式 | idle daemon CPU % | 20Mbps daemon CPU % | 20Mbps 整套测试 CPU % | 矩阵 daemon RSS 观测峰值 MiB | 初始 BPF map memlock MiB | 60s daemon 写入 KiB/s |
|---|---:|---:|---:|---:|---:|---:|
| Linux NAT | — | — | 1.12 | — | — | — |
| xgateway DIRECT | 0.31 | 0.30 | 2.11 | 18.12 | 42.39 | 6.26 |
| SS2022 AES-128 | 0.29 | 1.20 | 3.19 | 27.64 | 42.39 | 6.58 |
| SS2022 AES-256 | 0.29 | 1.18 | 3.11 | 21.27 | 42.39 | 6.79 |
| SS2022 ChaCha20 | 0.29 | 1.30 | 3.38 | 21.93 | 42.39 | 6.72 |

CPU 100%=一个逻辑核。RSS 不包含 BPF map，也不等于 PVE VM 总内存；BPF memlock 不等于活跃数据量。20Mbps 资源取独立的连续 60 秒样本；idle 是 35 秒单样本。写入是 daemon 的内核归因写入量，含其正常维护与一次主机状态差异记录，不是物理 SSD 带宽。

完成每模式 1500 次新连接请求后，daemon RSS 分别为 DIRECT 18.44MiB、AES128 21.78MiB、AES256 21.59MiB、ChaCha20 21.28MiB。这是短连接轮次结束后的读数，不是该轮的连续采样峰值。

### 时延与顺序短请求

| 模式 | 新连接+首包 P50 / P95 / P99 ms | 顺序新连接请求/秒 | 长连接 RTT P50 / P95 / P99 ms |
|---|---:|---:|---:|
| Linux NAT | 0.134 / 0.319 / 0.416 | 6032 | 0.034 / 0.074 / 0.124 |
| xgateway DIRECT | 0.118 / 0.311 / 0.475 | 6637 | 0.031 / 0.066 / 0.133 |
| SS2022 AES-128 | 0.444 / 0.620 / 0.764 | 2195 | 0.080 / 0.126 / 0.166 |
| SS2022 AES-256 | 0.475 / 0.717 / 1.816 | 1903 | 0.074 / 0.122 / 0.244 |
| SS2022 ChaCha20 | 0.429 / 0.593 / 1.323 | 2187 | 0.078 / 0.111 / 0.163 |

表中分位数是三个单轮分位数的中位数，不是合并全部样本后重算的分位数。包含客户端与服务端 Python、网络往返和代理成本；新连接指标包括 connect、64B 往返及 close，长连接已预热。顺序请求率不能当作高并发 CPS 上限。

### 可复核记录

- [吞吐与资源完整 CSV](main-2026-11-11/throughput/summary.csv)、[摘要 JSON](main-2026-11-11/throughput/summary.json)、[原始 100 条记录 gzip](main-2026-11-11/throughput/trials.jsonl.gz)。
- [60 秒稳态 CSV](main-2026-11-11/steady-latency/summary.csv)、[稳态原始记录 gzip](main-2026-11-11/steady-latency/trials.jsonl.gz)，各模式目录保留逐轮 latency.json；sqlite-check.json 记录退出后的数据库完整性与已落盘 L3 / 节点总量。
- 两阶段目录均保留 host/environment、每个模式的 config/nft/BPF maps/resource-window；[来源清单](main-2026-11-11/upstream-sources.json)。
- [文件 SHA256 清单](main-2026-11-11/sha256.json)，daemon / BPF / ssserver 的 hash 另在 environment.json。

本次记录的是最小配置的 daemon 资源；截图则是生产 VM 口径。环境、配置、历史数据和统计口径均不同，不能据此判定生产问题已解决。DIRECT 相比 Linux 对照存在明显每包处理成本，而 daemon CPU 又很低，下一轮应优先验证内核 TC / eBPF 路径，不能只盯每五秒采集。SS 单流与多流的结果应分别看，复制和加密的瓶颈也不能由总吞吐一个数推定。


## 复现

要求可运行 privileged Docker、支持 veth / netns / TCX / BPF 的原生内核。镜像没有外部网络访问，构建和工具下载阶段需要网络。

```sh
export PATH=/tmp/xgateway-cargo/bin:$PATH
export CARGO_HOME=/tmp/xgateway-cargo
export RUSTUP_HOME=/tmp/xgateway-rustup
cargo build -p xgateway --bin xgatewayd --release --locked
./scripts/build-ebpf.sh
```

工具链安装遵循仓库构建说明；上面的 `/tmp` 位置是本次环境，不是通用必需路径。

```sh
mkdir -p target/gateway-baseline-tools
curl -fL --retry 2 -o target/gateway-baseline-tools/shadowsocks.tar.xz \
  https://github.com/shadowsocks/shadowsocks-rust/releases/download/v1.25.0/shadowsocks-v1.25.0.x86_64-unknown-linux-musl.tar.xz
printf '%s  %s\n' \
  8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92 \
  target/gateway-baseline-tools/shadowsocks.tar.xz | sha256sum -c -
tar -xJf target/gateway-baseline-tools/shadowsocks.tar.xz -C target/gateway-baseline-tools ssserver

env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH \
  docker --host=unix:///var/run/docker.sock build \
  -f scripts/benchmarks/gateway.Dockerfile -t xgateway-baseline:20261111 .

python3 scripts/benchmark-gateway.py --output target/gateway-baseline-repeat -- \
  --seconds 5 --repeats 3 --idle 35 --settle 35 --without-flowtable
python3 scripts/benchmarks/summarize-gateway.py target/gateway-baseline-repeat

python3 scripts/benchmark-gateway.py --output target/gateway-latency-repeat -- \
  --seconds 60 --repeats 0 --idle 1 --settle 1 --without-flowtable --steady --latency

python3 scripts/benchmark-gateway.py --output target/gateway-chacha-small-repeat -- \
  --seconds 5 --repeats 3 --idle 1 --settle 1 --without-flowtable \
  --modes chacha20 --cases udp-up-64 --udp-small-rate 5M
```

支持 flowtable 的宿主应去掉 `--without-flowtable`，并将该成绩建为另一组基线；勿与这里直接计算优化百分比。复制到其他机器前需确认 CPU 0–3 可用或调整脚本 affinity。不要在业务路由器宿主直接运行 runner；外层 Docker driver 保证试验发生在隔离容器中。

同版本复测要固定镜像 ID、工具和构建参数；镜像构建使用发行版软件仓库，未来重建可能得到不同软件版本，因此每次都保存 iperf / kernel / image / 二进制 hash。典型饱和单流测试可能受 client 或 server 单核限制，判断优化需要结合它们的 CPU 和三次结果范围。

## 下一轮优化应如何使用基准

先保留 main 不动，把候选改动放到分支，使用同镜像、同工作负载复测，比较每项的吞吐、CPU/Gbps、RSS、写盘及尾延迟。先看连续 60 秒固定 20Mbps 下的成本，再看饱和吞吐，避免“更快所以 CPU 更高”被误读为退化。

下一项建议及源码依据见 [OpenWrt / OpenClash 分析](openwrt-openclash-analysis-2026-11-11.md)。已有统计存储微基准见 [前次报告](statistics-optimized-2026-11-10.md)，它与本报告的完整转发基线各有用途，不能互相替代。
