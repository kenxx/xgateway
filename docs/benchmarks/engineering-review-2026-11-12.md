# 工程审查改动：同机基线与候选对照

已完成同机复测：292 条专项试验、188 个真实网关业务窗口、72000 次 echo 请求，以及 56 次原生网关数据库完整性检查。完整原始数据、复现输入及哈希清单已归档，链接见文末。

大组选择、单 provider 更新、SSE 空闲轮询和 DNS 满容量处理有明确收益；DNS 热点延迟及内存、AES128 小包上行队列、AES256 持久连接尾延迟存在退步。统计 CPU/写入没有一致改善，加密 TCP 吞吐在三轮短窗口与四轮长窗口中都出现较大波动，因此不能把这次改动概括为全面性能提升。

## 版本与环境

- 基线：`0d70bbc261675462d0a78ac223d8592467d92320`。
- 该基线已合并此前 TCP/UDP 优化。本轮只衡量工程审查改动的增量；[最初基线](main-baseline-2026-11-11.md)和[上一轮短连接/UDP 数据](short-udp-followup-2026-11-12.md)保留作历史参照，不将累计优化或换机器的差异计入本轮收益。
- 候选：`883db67b3e7a4812c36e150c3f644101b4224a47`，只提交于独立 benchmark clone；原工作区的工程审查改动保持未提交。候选 tree 为 `94cbdceeb63f2a86945512b61ff92a93638705e9`，工作区 patch SHA256 为 `415720ec2aa705346d9cbac76e6c2ac1e4341c46b45a5e731ef82039f64564cd`。完整来源及新增文件哈希见 `source-snapshot.json`。
- 本机为 Intel Xeon Platinum 8573C、Linux 6.18.57；cgroup CPU 配额为 4 核，允许 CPU 0–4，内存上限 16GiB。历史报告使用 AMD EPYC 9V74，历史数值仅作背景，百分比全部使用本机重跑的两版本。
- 网关使用正常 release 构建，Rust/Cargo 1.99.1、LTO 开启、1 个 codegen unit，无 `benchmark-tcp` 特性。规则、DNS、SSE 和统计专项统一使用 release 优化、关闭 LTO、16 个 codegen units；两类结果分别解释。
- 两版本 `xgateway-ebpf`/`xgateway-common` 源码相同，使用核验过的同一 eBPF ELF；由 `nightly-2026-10-13` 构建，来源与哈希记录在 `bpf-build.json`。
- 网关矩阵使用同一个 `xgateway-review-bench:20261112` 镜像和修复 SS2022 UDP 缓存的 SS 1.25.0 服务端。peer 上游固定为 `ab388c7466d21f979430e33cc9ef10e22fb05955`，补丁、构建命令、镜像 ID、工具版本和二进制哈希随证据保留。

正式网关构建准备中曾发现跨 worktree 的 Cargo freshness 误判：候选复用了错误产物。哈希核验在压测前发现问题，该候选作废并强制 clean 后重建。规则、DNS、SSE 专项按源码提交 SHA 隔离 target；本轮统计专项逐版注入相同测试模块，核对了两版实际 rustc 编译日志和不同二进制哈希，其共享 target 的构建历史如实保留。

本报告的测量对象始终是上述冻结快照。提交 PR 时又整合了主线 `98a92e5` 的配置内存共享与审查修复，并进行合并回归；本报告没有对这一整合版本重新测量完整性能矩阵，不能将旧快照数字直接视为整合版本成绩。

## 比较方法

全部构建结束后才开始测量，各项压测串行运行；两版本交替先后顺序，保留每轮原始数据、失败和退化，不筛选最好样本。专项固定 CPU 0；网关 CPU 0,1，客户端 CPU 2，SS/业务服务端 CPU 3。

| 项目 | 测量矩阵 | 校验与主要口径 |
| --- | --- | --- |
| 真实网关 | 3 轮 × 两版本 × DIRECT/AES128/AES256/ChaCha20；每模式 6 场景，各 5s | TCP 单流上下行、8 流上行、20Mbps 下行；UDP 1200B@100Mbps、64B@10Mbps；接收吞吐、丢包、网关进程 CPU/Gbit、RSS、写入 |
| Echo | 72 组，每组各 500 次 fresh/persistent echo | 校验响应；记录成功、失败、跳过、CPS、P50/P95/P99，不把部分成功请求的延迟当成全成功成绩 |
| 稳态 | 两版本各 DIRECT/AES128，分别连续 60s、20Mbps 下行 | 共 4 个窗口；覆盖统计落盘周期，记录进程 CPU、RSS 和写入；每格一次，不计算统计显著性 |
| UDP 小包诊断 | 2 轮、64B 上下行；独立启用 diagnostics | 两版本相同诊断开销；保留应用丢包、内核/netns 和 socket 观测，不混入无诊断主矩阵 |
| TCP 长窗口确认 | AES128/ChaCha20 单流下行，15s × 4 对，AB/BA 顺序均衡 | 拓扑、产物和配置与主矩阵相同；不启用 latency/diagnostics；用于核对 5s 窗口中的大幅波动；四对结果与范围均保留 |
| 统计 | 5 轮；1/32/256 客户端；write/mixed/query | 两版本均使用 buffered API；write/mixed 回放 720 个五秒采样，query 测 200 组 report/metrics；校验查询值及重开数据库后的四类持久计数 |
| DNS | 5 轮；hot_4096/new_4096/churn_65536/expired_4096 | 真实 `DnsState::query` 和 loopback UDP 上游；核对回答、TTL、上游请求、cache hit、映射写入及最终数量 |
| 规则与组 | plain 5 轮，metered 单独 1 轮 | GeoSite 1万/10万项的解析、完整准备和单 provider 更新；100/1000 节点的 select、round-robin、consistent-hashing；匹配结果及选择校验和必须一致 |
| SSE | 3 轮；1/4/32 订阅者，各 5s | 真实 router、事件流及 SQLite；持续消费响应体；计时后验证各订阅者的事件与 checkpoint |

真实网关运行在临时 privileged Docker 容器内，`--network none`，由 netns/veth/TCX/eBPF 和 NAT 组成业务路径。内核不支持 nft flowtable 和 nft FIB expression，两版本统一使用 `--without-flowtable` 及测试工具中的 loopback metrics FIB 适配；BPF FIB helper 保留。GRO/GSO/TSO 与 CPU affinity 由逐轮环境记录核对。该条件不代表生产 flowtable 开启后的成绩。

DNS 的 4096 是缓存占用，容量始终保持生产值 65536；满容量场景再写入 4096 个新名称/地址。过期场景先令 TTL=1 的旧记录实际到期，再测 TTL=3600 的刷新，等待和最终扫描不计时。规则/provider 使用确定性内存下载源，更新期间保留旧 Inputs/Rules；plain 测时间，metered 只用于申请次数/字节，不能拿插桩时间替代 plain 结果。SSE 注册、ready、250ms 预热及最终投递检查不计时；基线的已知 business cursor 格式问题如实记录，候选必须通过校验。

时间、CPU、RSS、分配与 I/O 分开报告。汇总保留每轮值和范围，配对变化按同轮候选/基线计算；P95/P99 是单轮分位数的汇总，不合并重算。网关进程 CPU 与整套容器 CPU 分列，DIRECT 不能只凭很低的 daemon CPU 推断内核成本；固定负载 UDP 必须同时看交付速率和丢包。`/proc/self/io.write_bytes` 是内核记账写入，不是物理 SSD 流量。

## 范围

- 网关矩阵使用单客户端和最小规则配置，验证真实转发路径；不覆盖大订阅、多 LAN 生产负载、物理网卡、长时 RSS 增长或整机功耗。
- DNS 专项使用内存 map sink，包含同进程 UDP responder 的 CPU，不包含真实 BPF DNS map、LAN listener、加密上游或并发网络负载。
- 规则专项不包含远程下载、BPF 发布及数据库提交；申请字节不含分配器开销，RSS 还包含 fixture、线程和分配器保留页。
- 统计使用合成累计 source，不衡量真实 ProxyMeter 退休/容量恢复；SSE 使用进程内 router，不含 TCP socket 或网络。两者的正确性回归不能替代内核端到端性能数据。

## 结果

表内绝对值为各版本的轮次中位数，箭头为基线 → 候选；变化百分比统一为同轮配对变化的中位数，即 `median((candidate_i / baseline_i - 1) × 100%)`，不是两个中位数相除。两种统计量可能方向不同，需结合每轮波动解释。以下耗时、CPU 和内存指标均以更低为好；各专项收益不能推导整机吞吐百分比。

### 真实网关

主矩阵包含 148 个业务样本、204 个资源窗口和 28 次数据库校验；72 组 echo 共 72000 次请求全部成功，无失败或跳过。小包诊断另有 24 个业务样本、48 个资源窗口和 12 次数据库校验。两套试验的镜像、内核、peer、harness、CPU/内存限制、affinity、offload 和业务参数一致性校验均通过。

**5s 单流 TCP 下行。** 下表为接收吞吐，单位 Gbps，方括号为三轮最小值至最大值；吞吐越高越好。配对变化从每轮原始值计算。

| 模式 | 基线中位数 [范围] | 候选中位数 [范围] | 配对变化中位数 | 第 1 / 2 / 3 轮变化 |
| --- | --- | --- | --- | --- |
| DIRECT | 2.371 [2.151–2.429] | 2.385 [2.375–2.463] | +1.41% | +0.59% / +10.41% / +1.41% |
| AES128 | 3.502 [1.720–3.678] | 3.601 [2.147–3.642] | +4.01% | −41.62% / +109.42% / +4.01% |
| AES256 | 3.219 [3.171–3.274] | 3.367 [2.067–3.709] | +2.83% | +15.20% / +2.83% / −34.83% |
| ChaCha20 | 2.374 [2.132–2.386] | 2.717 [0.710–2.860] | +20.47% | +27.45% / −70.23% / +20.47% |

加密模式的短窗口波动明显，不能只凭中位数上升宣称稳定吞吐收益。AES128 与 ChaCha20 因此追加相同配置的长窗口确认；原始三轮结果全部保留。

**Echo。** AES256 persistent 的 CPS 为 6496 → 6098，P99 为 0.517 → 0.603ms；两版本各 4500 次请求全部成功，三轮各自的中位数均表现为候选 CPS 更低、P99 更高。这里的绝对值是每版本 9 次试验的中位数，P99 没有合并重算。

**60s 稳态。** 两版本各模式仅一次观测，候选先于基线；接收速率均约 20Mbps。CPU 为网关进程占一个核的百分比，RSS 为窗口内峰值。

| 模式（每版本 n=1） | CPU（% 单核） | RSS（MiB） | 记账写入（KiB/s） |
| --- | --- | --- | --- |
| DIRECT | 1.082 → 0.715 | 19.199 → 19.203 | 6.527 → 6.519 |
| AES128 | 1.648 → 1.698 | 20.598 → 21.047 | 6.593 → 6.259 |

这些单次窗口不足以证明持续 CPU 改善或内存增长趋势；DIRECT 的进程 CPU 也不包含内核转发成本；RSS 不包含 socket/eBPF 的内核内存。

**普通 UDP 64B 上行。** 下表为无 diagnostics 的三轮主矩阵，加密模式负载均为 10Mbps。CPU/Gbit 用网关进程 CPU 秒除以实际收到的 Gbit；不能只看 CPU 百分比而忽略交付量。

| 模式 | 接收（Mbps） | 丢包（%） | CPU（秒/Gbit） | CPU/Gbit 配对变化 |
| --- | --- | --- | --- | --- |
| AES128 | 9.785 → 9.019 | 1.264 → 9.035 | 26.74 → 27.04 | +3.20% |
| AES256 | 9.725 → 9.755 | 1.871 → 1.606 | 28.74 → 26.83 | −5.76% |
| ChaCha20 | 9.902 → 9.625 | 0.037 → 2.943 | 31.60 → 34.24 | +9.51% |

AES128 的 CPU/Gbit 在三轮中两轮更高，ChaCha20 三轮均更高，后者三轮交付速率也都降低。此处保留这些不利结果。

**UDP 64B 双向诊断。** 以下是另行启用 diagnostics 的两轮试验，每格中位数为两次观测的算术中点，与上表分别解释，不合并样本。

| 模式 / 方向 | 接收（Mbps） | 丢包（%） | CPU（秒/Gbit） | CPU/Gbit 配对变化 |
| --- | --- | --- | --- | --- |
| AES128 上行 | 9.896 → 9.750 | 0.221 → 1.652 | 26.76 → 29.94 | +11.48% |
| AES128 下行 | 10.008 → 9.681 | 0.739 → 0.639 | 28.97 → 28.39 | −1.63% |
| AES256 上行 | 9.886 → 9.913 | 0.297 → 0.070 | 27.28 → 26.42 | −3.16% |
| AES256 下行 | 9.751 → 9.998 | 3.127 → 0.917 | 36.61 → 27.90 | −18.10% |
| ChaCha20 上行 | 9.716 → 9.885 | 1.961 → 0.273 | 41.29 → 27.16 | −33.58% |
| ChaCha20 下行 | 8.712 → 9.924 | 13.621 → 1.580 | 64.64 → 34.47 | −45.95% |

AES128 上行的候选 CPU/Gbit 和丢包在两轮都更高。第一轮应用 `queue_full` 丢包为基线 159、候选 1046，网关 netns 的 `RcvbufErrors` 为 250 → 1776；第二轮网关仍为 0 → 171。因此丢包不能全部归因于测试客户端或上游。AES128/AES256 下行的 CPU/Gbit 两轮方向相反；ChaCha20 双向两轮都改善，却与普通上行的方向相反，现有数据不能支持稳定、通用的 UDP 改善结论。所有诊断样本的无效加密响应、意外响应、重放/会话拒绝与 BPF busy 计数增量均为零，这不等于没有丢包。

证据：[主矩阵摘要](engineering-review-2026-11-12/gateway-general/comparison-summary.json)、[小包诊断摘要](engineering-review-2026-11-12/gateway-small-udp/comparison-summary.json)、[独立复核及逐轮诊断](engineering-review-2026-11-12/native-independent-audit.json)。

**15s TCP 长窗口确认。** AES128/ChaCha20 各 4 对单流下行，保持相同配置，关闭 latency/diagnostics，按 AB/BA 交替。16 个业务窗口、48 个资源窗口及 16 次数据库完整性检查完成，环境与输入一致性校验通过。

| 模式 | 基线 Gbps 中位数 [范围] | 候选 Gbps 中位数 [范围] | 吞吐配对变化中位数 | 网关 CPU 秒/Gbit | CPU/Gbit 配对变化 |
| --- | --- | --- | --- | --- | --- |
| AES128 | 2.563 [1.416–3.484] | 3.308 [2.092–3.388] | +29.34% | 0.339 → 0.266 | -20.83% |
| ChaCha20 | 2.545 [2.100–2.746] | 2.319 [1.797–2.741] | -11.29% | 0.357 → 0.408 | +22.56% |

AES128 四次吞吐配对变化为 −39.95%、+36.64%、+139.18%、+22.04%；ChaCha20 为 −29.96%、+30.51%、−28.40%、+5.81%。两者仍有方向反转和明显运行间波动，延长窗口没有证明稳定的跨密码吞吐收益。ChaCha20 的 CPU/Gbit 在 4 对中 3 对升高，这一不利信号同样保留。不能确定波动的单一原因；测试端和 peer 的单核容量也限制了整条管道，结果不代表网关的独立容量极限。

证据：[长窗口摘要](engineering-review-2026-11-12/gateway-tcp-confirmation/comparison-summary.json)、[报告采用的配对数值](engineering-review-2026-11-12/report-metrics.json)。

### 统计：没有一致的 CPU 或写入收益

90 次试验，5 轮 × 两版本 × 3 种客户端数量 × 3 种负载。下表为进程 CPU 时间，单位 ms，括号为配对变化。

| 客户端数 | write | mixed | query |
| --- | --- | --- | --- |
| 1 | 83.02 → 83.62（+0.73%） | 288.74 → 296.28（−0.20%） | 112.04 → 114.35（+2.89%） |
| 32 | 1114.21 → 1126.13（+0.26%） | 2876.84 → 2850.63（+1.06%） | 1240.65 → 1218.88（−2.19%） |
| 256 | 19408.92 → 19679.72（+0.37%） | 26113.26 → 25872.97（−3.70%） | 11365.46 → 11240.03（+1.41%） |

CPU 配对变化介于 −3.70% 和 +2.89%，没有一致收益。256 客户端纯 query 的查询 P95 为 64.043 → 67.954ms，配对 +6.49%，5 轮中 4 轮更慢；1 客户端纯 query 为 0.701 → 0.767ms，配对 +15.09%，5 轮中 3 轮更慢。两版本 write/mixed 均提交 120 次；记账写入中位数基本相同，256 客户端 mixed 的候选还多 16KiB，因此不能宣称减少了落盘开销。查询值及重开数据库后的持久计数校验通过。

证据：[摘要](engineering-review-2026-11-12/statistics/summary.json)、[90 条原始记录](engineering-review-2026-11-12/statistics/raw.jsonl)。

### DNS：满缓存淘汰显著改善，热点延迟与内存有代价

40 次试验，每场景每版本 5 轮。RSS 是试验结束时进程占用，包含缓存以外的 fixture、responder 和分配器保留页。

| 场景 | 查询 P95（µs） | P95 配对变化 | RSS（MiB） |
| --- | --- | --- | --- |
| 热点命中，4096 项 | 2.587 → 3.154 | +23.04% | 22.27 → 23.72 |
| 新增，4096 项 | 60.371 → 57.685 | −10.22% | 20.79 → 23.36 |
| 满 65536 项后继续新增 | 8438.439 → 57.959 | −99.32% | 110.07 → 131.06 |
| 4096 项到期后刷新 | 59.331 → 66.451 | +6.61% | 13.54 → 15.14 |

满容量场景 5 轮均改善，但热点命中 P95 也在 5 轮中全部变慢；新增与到期刷新存在正负波动，不能概括为普遍加速。所有场景的 RSS 中位数都增加，满容量场景增加约 21MiB。回答、TTL、上游请求、命中计数、映射写入及最终缓存数量校验通过。

证据：[摘要](engineering-review-2026-11-12/dns/summary.json)、[40 条原始记录](engineering-review-2026-11-12/dns/raw.jsonl)。

### 规则与组：大组选择与单 provider 更新改善，准备阶段内存仍有退步

144 次试验，12 个场景各有两版本 plain 5 轮、metered 1 轮；同一试验可产生多个阶段记录。下表只列 plain 耗时。

| 场景 | 耗时（ms） | 配对变化 |
| --- | --- | --- |
| 1000 节点 select，2 万次选择 | 790.20 → 7.54 | −99.12% |
| 1000 节点 round-robin，2 万次选择 | 767.40 → 11.80 | −98.46% |
| 1000 节点 consistent-hashing，2 万次选择 | 840.61 → 15.05 | −98.17% |
| 更新小 provider，保留另一 10 万项 provider | 179.55 → 3.11 | −98.17% |
| 10 万项 provider 的完整 prepare 阶段 | 168.57 → 95.77 | −57.19% |

单 provider 更新的 metered 申请次数从 533464 降至 161，申请字节从 42020582 降至 10400，体现了避免复制未变的大 provider。10 万项 GeoSite 解析后保留的堆分配从 43.19 降至 28.97MiB；但完整 prepare 阶段的 plain RSS 从 61.41 增至 66.85MiB，峰值 RSS 从 61.41 增至 71.34MiB。堆保留量减少不等于整个准备进程占用减少。

同一 10 万项 prepare 场景中，后续 compile 的耗时中位数为 83.34 → 104.94ms，配对变化中位数却为 −8.68%；各轮配对变化范围为 −59.66% 至 +108.14%。该阶段波动较大，不能据此下稳定改善或退步的结论。所有场景的规则匹配与组选择语义校验一致。分配插桩每格只有一轮，只作为申请量证据。

证据：[摘要](engineering-review-2026-11-12/rules/summary.json)、[144 条原始记录](engineering-review-2026-11-12/rules/trials.jsonl)。

### SSE：订阅者增多时 CPU 收益扩大，游标校验修复

18 次试验，每版本每订阅规模 3 轮，表内 CPU 为 5s 计时窗口内的进程 CPU 时间。

| 订阅者数 | CPU（ms / 5s） | 配对变化 |
| --- | --- | --- |
| 1 | 17.005 → 13.940 | −18.02% |
| 4 | 24.557 → 14.622 | −40.46% |
| 32 | 136.216 → 18.440 | −80.11% |

全部 9 对试验的候选 CPU 都降低。最终事件投递与 checkpoint 检查保留了基线的 business cursor 格式错误，候选全部通过；这同时验证了游标修复，但不代表已测量 TCP 连接或重连性能。

证据：[摘要](engineering-review-2026-11-12/sse/summary.json)、[18 条原始记录](engineering-review-2026-11-12/sse/raw.jsonl)。

## 复现

从仓库根目录运行。下列 `target/engineering-review-repeat` 必须尚不存在；先完成所有构建，再串行执行测量。`/workspace/xgateway-bench-frozen` 需包含上列两提交；候选 snapshot 及其 patch 不能用后续工作区文件代替。冻结的 daemon、eBPF、peer 路径按实际归档构建记录准备。

```sh
baseline_ref=0d70bbc261675462d0a78ac223d8592467d92320
candidate_ref=883db67b3e7a4812c36e150c3f644101b4224a47
frozen_repo=/workspace/xgateway-bench-frozen
repeat_dir=target/engineering-review-repeat

# 专项准备：编译与测量分阶段。
python3 scripts/benchmark-statistics.py --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" --baseline-mode buffered \
  --clients 1 32 256 --repeats 5 --cpu 0 --build-only \
  --output "$repeat_dir/statistics-build"
python3 scripts/benchmarks/engineering-dns.py --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" \
  --repeats 5 --cpu 0 --build-only --output "$repeat_dir/dns"
python3 scripts/benchmarks/engineering-rules.py prepare --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" \
  --rounds 5 --allocation-rounds 1 --cpu 0 --output "$repeat_dir/rules"
python3 scripts/benchmarks/engineering-rules.py build --output "$repeat_dir/rules"
python3 scripts/benchmark-engineering-sse.py --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" \
  --subscribers 1 4 32 --seconds 5 --repeats 3 --cpu 0 --build-only \
  --output "$repeat_dir/sse-build"

# 以下阶段不并行编译或运行其他压测。
python3 scripts/benchmark-statistics.py --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" --baseline-mode buffered \
  --clients 1 32 256 --repeats 5 --cpu 0 \
  --reuse-builds "$repeat_dir/statistics-build" --output "$repeat_dir/statistics"
python3 scripts/benchmarks/engineering-dns.py --run-existing "$repeat_dir/dns"
python3 scripts/benchmarks/engineering-rules.py run --output "$repeat_dir/rules"
python3 scripts/benchmark-engineering-sse.py --source-repo "$frozen_repo" \
  --baseline "$baseline_ref" --candidate "$candidate_ref" \
  --subscribers 1 4 32 --seconds 5 --repeats 3 --cpu 0 \
  --reuse-builds "$repeat_dir/sse-build" --output "$repeat_dir/sse"
```

网关主矩阵使用相同冻结产物和 peer：

```sh
python3 scripts/benchmark-gateway-comparison.py \
  --output "$repeat_dir/gateway" \
  --baseline-binaries target/engineering-review-bench/baseline \
  --candidate-binaries target/engineering-review-bench/candidate \
  --baseline-ref "$baseline_ref" --candidate-ref "$candidate_ref" \
  --image xgateway-review-bench:20261112 \
  --ss-server target/engineering-review-bench/ss-fixed/ssserver \
  --ss-single-threaded-implicit --without-flowtable \
  --gateway-cpus 0,1 --client-cpus 2 --server-cpus 3 \
  --rounds 3 --seconds 5 --steady-seconds 60 \
  --latency-count 500 --latency-repeats 3
```

小包补充使用同一条命令，输出换为 `$repeat_dir/udp64`，矩阵参数换为 `--rounds 2 --seconds 5 --steady-seconds 0 --modes aes128 aes256 chacha20 --cases udp-up-64 udp-down-64 --no-latency --diagnostics`；不能复用已存在的输出目录。

长窗口确认单独运行：

```sh
python3 scripts/benchmark-gateway-comparison.py \
  --output "$repeat_dir/gateway-tcp-confirmation" \
  --baseline-binaries target/engineering-review-bench/baseline \
  --candidate-binaries target/engineering-review-bench/candidate \
  --baseline-ref "$baseline_ref" --candidate-ref "$candidate_ref" \
  --image xgateway-review-bench:20261112 \
  --ss-server target/engineering-review-bench/ss-fixed/ssserver \
  --ss-single-threaded-implicit --without-flowtable \
  --gateway-cpus 0,1 --client-cpus 2 --server-cpus 3 \
  --rounds 4 --seconds 15 --steady-seconds 0 --no-latency \
  --modes aes128 chacha20 --cases tcp-down-1
```

其他命令、fixture 和指标定义见 [benchmark 工具说明](../../scripts/benchmarks/README.md)。

## 证据归档

工作目录为 `target/engineering-review-bench/`，规则专项目录为 `target/engineering-rules-20261112/`；完整证据已归档至 `docs/benchmarks/engineering-review-2026-11-12/`。归档包含 1212 个原始文本文件，保留冻结源码 patch/新增文件、构建日志、作废缓存产物记录、所有试验数据及验证结果，不包含可执行产物。原 SQLite 数据库保留在工作目录，归档保留完整性检查与持久化计数；临时 control-staging 目录显式排除并记入清单。

- [完整原始文本归档](engineering-review-2026-11-12/raw-results.tar.gz)与[内部文件哈希](engineering-review-2026-11-12/raw-results-manifest.json)。
- [归档状态与排除范围](engineering-review-2026-11-12/archive-metadata.json)、[外层文件清单](engineering-review-2026-11-12/files-manifest.json)、[SHA256SUMS](engineering-review-2026-11-12/SHA256SUMS)。
- [冻结来源](engineering-review-2026-11-12/source-snapshot.json)、[发布产物哈希](engineering-review-2026-11-12/native-binaries.json)、[构建与环境](engineering-review-2026-11-12/build-environment.json)。
- [原生独立复核](engineering-review-2026-11-12/native-independent-audit.json)、[长窗口独立复核](engineering-review-2026-11-12/tcp-confirmation-independent-audit.json)、[统计复核](engineering-review-2026-11-12/statistics-independent-audit.json)、[SSE 复核](engineering-review-2026-11-12/sse-independent-audit.json)。
