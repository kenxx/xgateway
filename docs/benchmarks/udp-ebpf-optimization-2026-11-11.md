# UDP 缓冲与 TC 计数优化：与 main 的对照

分支：`perf/udp-ebpf-hotpath`。基准生产代码：main `21794ff`；候选生产代码：`65ca5fb`（包含 `0ed7998` 的 UDP 改动）。基准工具与报告单独提交。

## 改动

1. 透明 UDP 每个监听器只分配一次完整 65535B 接收暂存区；仅把有效 payload 放入分档缓冲。64B 数据使用 256B 档，1200B 使用 2048B 档，较大报文有 16KiB/65535B 档。队列容量保持 128。
2. payload 所有权随队列传递，发送结束、队列满、错误和取消都会归还或释放缓冲。全进程池最多保留 2MiB payload capacity、每档最多 128 个；不含少量池元数据，也不限制正在使用的合法数据。每个 UDP 关联原有的响应接收缓冲仍保留，并未宣称所有 UDP 固定内存都已消除。
3. TC 计数复用 TCP/UDP 分类已验证的地址、端口、MAC、L3 偏移和头长度。分片与 ICMP 等仍用原计数解析；已有客户端 counter 的 map 查询由两次减为一次。
4. 报文分类结构与计数元数据分开，解析 scratch 放在独立 BPF 调用帧中，遵守 verifier 的调用栈限制。未修改 BPF map ABI。

本机地址 FIB 检查、LAN 边界、guardian/FlowLock、计数语义、采集/落盘周期、SS 算法和 TCP 复制参数均保留。缓存路由结果涉及动态地址与路由变化，本轮没有以删除检查的方式换取性能。

## 验证与限制

- `cargo test --workspace --all-targets`：598 项通过，12 项默认忽略；新增覆盖缓冲边界、满队列/取消、大 UDP、截断、EAGAIN，以及分类元数据和独立计数解析器的等价性（TCP/UDP、VLAN/QinQ、IP/TCP options、GSO 头字节）。
- `cargo clippy --workspace --all-targets -- -D warnings`、格式检查和 release/BPF 构建。
- 真实内核单 LAN 与多 LAN 包测试：代理、原目的地址、双向直连、规则/DNS 代际、TTL、LRU 恢复、持续终止保护、QUIC、DHCP 和 BPF 计数。
- 测试宿主缺少 nft flowtable 与 nft FIB expression；通过显式测试环境变量仅跳过对应 nft 断言，正常 VM/CI 默认仍执行。BPF 的 FIB helper 与本机地址检查保留并实际运行。未将未支持的 nft 功能报成已通过。

## 比较方法

沿用 [main 原生内核基线](main-baseline-2026-11-11.md) 的镜像、CPU、网段、官方 SS 服务端、GRO/GSO/TSO 关闭与无 flowtable 条件，使用常规 release/LTO 构建。

- 冻结两版本 daemon/BPF 文件，main 文件 SHA256 与上一份已归档基线匹配；每次运行记录二进制 hash 和来源提交，和工具工作区提交分开。
- 三轮顺序为 main→candidate、candidate→main、main→candidate。每版本四模式：DIRECT、AES128、AES256、ChaCha20。
- 每模式六场景，每项 5s：TCP 单流上/下行、8 流上行、20Mbps 下行、UDP 1200B@100Mbps、64B@10Mbps；共 144 个业务样本。每模式还跑 3 轮 500 次新连接/长连接 echo，逐次验证响应。
- 另对 DIRECT、AES128 每版本各跑一次连续 60s、20Mbps 下载，检查 CPU、RSS 和写入。这些稳态样本各一次，不视作统计置信区间。
- DIRECT 的 daemon CPU 不包含全部内核转发成本，主要结合整套测试 cgroup CPU/Gbps 判断；整套 CPU 同时包含客户端、SS/业务服务端和采样器，不能全部归为 gateway。
- UDP 目标是固定发送负载，必须同时看接收速率与丢包；更低 CPU 若伴随更多丢包，不能当作性能改善。ChaCha20 小包仍可能受单核 SS 服务端约束。
- 新库、单客户端、最小 MATCH 规则；不代表生产 VM、大订阅、长时运行或 flowtable 开启后的成绩。

## 实测结果

交替矩阵与稳态样本全部完成：204 个资源窗口、148 个业务样本、72 轮 echo、28 个数据库完整性/落盘总量检查；镜像、内核、peer、CPU/内存约束、affinity、offload 和主矩阵 harness 校验一致。以下是三轮中位数，百分比按候选/基准的中位数计算；不是统计显著性结论。

### DIRECT TCP

| 场景 | main Gbps | 候选 Gbps | 吞吐变化 | 整套测试 CPU/Gbps 变化 |
|---|---:|---:|---:|---:|
| tcp-up-1 | 1.973 | 2.111 | +6.98% | -9.87% |
| tcp-down-1 | 3.590 | 3.738 | +4.12% | -4.19% |
| tcp-up-8 | 2.644 | 2.844 | +7.56% | -7.05% |

CPU/Gbps 来自整个隔离测试 cgroup，包含生成端、服务端与内核工作；负数表示该口径的单位业务量 CPU 较低，不能当成全部属于 gateway 的 CPU。DIRECT daemon 本身仅约 0.2%–0.4%，不用于判断内核路径提速。

### SS UDP（固定发送负载）

| cipher / payload | main 接收 Mbps | 候选接收 Mbps | daemon CPU main→候选 | CPU 变化 | 丢包% main→候选 |
|---|---:|---:|---:|---:|---:|
| aes128 / 1200B | 99.17 | 99.20 | 17.37% → 14.88% | -14.35% | 0.000 → 0.000 |
| aes128 / 64B | 9.89 | 9.91 | 22.12% → 17.55% | -20.67% | 0.273 → 0.000 |
| aes256 / 1200B | 99.14 | 99.13 | 17.35% → 14.50% | -16.43% | 0.029 → 0.000 |
| aes256 / 64B | 9.90 | 9.92 | 22.33% → 18.13% | -18.82% | 0.190 → 0.000 |
| chacha20 / 1200B | 99.15 | 98.90 | 19.27% → 17.75% | -7.89% | 0.000 → 0.300 |
| chacha20 / 64B | 9.19 | 8.33 | 26.11% → 18.62% | -28.70% | 6.947 → 15.931 |

CPU 100%=一个逻辑核；两种 payload 目标分别为 100Mbps、10Mbps。AES 两种 cipher 的 CPU 降幅约 14%–21%，交付速率基本相同。**ChaCha20 高包速率结果不计为成功提速**：候选 64B 接收速率更低、丢包更多；服务端接近单核受限，但本轮尚未精确定位丢包点。下面另用 5Mbps 复核，不能用它覆盖原始负面结果。

### SS TCP：结果有正有负

| cipher | 单流上行 main→候选 Gbps | 单流下行 main→候选 Gbps | 8 流上行 main→候选 Gbps |
|---|---:|---:|---:|
| aes128 | 1.401 → 1.214 | 2.168 → 2.116 | 2.362 → 2.351 |
| aes256 | 1.142 → 1.527 | 2.397 → 2.182 | 2.251 → 2.303 |
| chacha20 | 1.417 → 1.276 | 1.877 → 1.807 | 2.232 → 2.313 |

5 秒短测中 AES128 上行中位数下降 13.36%，AES256 下行下降 8.96%；AES256 上行则提高。吞吐与 CPU/Gbps 的方向也不总一致。**不能声称 SS TCP 普遍提速或已经排除性能退化。** 为判断单流调度/短测波动，额外做固定单核与 15 秒复核，单独记录如下，不混入原矩阵。

### 60 秒、20Mbps TCP 下行

| 模式 | daemon CPU main→候选 | RSS 观测峰值 MiB main→候选 | daemon 写入 KiB/s main→候选 |
|---|---:|---:|---:|
| direct | 0.283% → 0.283% | 19.23 → 19.27 | 6.60 → 6.67 |
| aes128 | 1.129% → 1.145% | 20.12 → 20.14 | 6.64 → 6.51 |

低速 TCP 的 CPU、RSS 与写入基本持平，未证明有可观收益。本轮没有修改持久化策略，几百分点的写入差异也可能来自 flush/分钟边界；不能将其解读成新的写盘优化，更不能据此判定生产 VM 高内存和持续写入已经解决。

### Echo 尾延迟

| 模式 | 新连接首包 P95 ms main→候选 | 长连接 RTT P95 ms main→候选 |
|---|---:|---:|
| direct | 0.237 → 0.230 | 0.047 → 0.064 |
| aes128 | 0.562 → 0.542 | 0.117 → 0.104 |
| aes256 | 0.589 → 0.550 | 0.116 → 0.112 |
| chacha20 | 0.548 → 0.550 | 0.109 → 0.113 |

每格为九个单轮分位数的中位数，包含 Python 测试端和连接建立/关闭开销；并非合并样本重算，也不是高并发最大 CPS。

### Payload 分配微基准（预热后）

| payload / 队列批量 | 每轮包数 | main 分配调用 | 池化分配调用 | main 申请 MiB | 池化申请 MiB |
|---|---:|---:|---:|---:|---:|
| 64B / 1 | 10000 | 10000 | 0 | 624.99 | 0.00 |
| 64B / 128 | 12800 | 12800 | 0 | 799.99 | 0.00 |
| 1200B / 1 | 10000 | 10000 | 0 | 624.99 | 0.00 |
| 1200B / 128 | 12800 | 12800 | 0 | 799.99 | 0.00 |

该阶段预热后复用了全部小包槽位，观测到零次新增 payload heap 分配。**不是整个 daemon 零分配，也不是 RSS 降为零**；池保留了容量，SS/会话/数据库仍会分配，探针未包含 recvmsg。满队列 128 个 64B payload 的 backing capacity 由约 8MiB 变为 32KiB，是容量上限对照，不等同于已实测的 VM 内存降幅。

### 固定单核的补充复核

辅助条件：gateway 固定 CPU0（主矩阵为 CPU0/1），AES128 上行和 AES256 下行延长到 15 秒；ChaCha20 64B 发送降低到 5Mbps。各版本三次，交替顺序。它同时改变了调度与时长/负载条件，**只能作复核，不能用来替换或解释掉主矩阵的下降。**

| 场景 | 接收 Mbps main→候选 | daemon CPU main→候选 | 丢包% main→候选 |
|---|---:|---:|---:|
| aes128 | 1290.47 → 1439.40 | 65.09% → 65.24% | 0.000 → 0.000 |
| aes256 | 2513.40 → 2455.74 | 98.50% → 97.31% | 0.000 → 0.000 |
| chacha20 | 4.96 → 4.96 | 17.36% → 15.08% | 0.000 → 0.000 |

ChaCha20 5Mbps 的 main 三次丢包均为 0；候选丢包范围为 0.000%–0.481%，包含一个非零样本，不能按中位数 0% 宣称所有复测均无丢包。

该复核仍不足以精确归因 SS 峰值差异：需要进一步区分 CPU 调度、TCP 重传/窗口、用户态与 BPF 各自贡献。所有正负样本均保留，未按结果筛选。

### 可复核数据

- [主矩阵与稳态摘要 CSV](udp-ebpf-2026-11-11/comparison-summary.csv)、[JSON（含三轮配对值、范围及版本 SHA）](udp-ebpf-2026-11-11/comparison-summary.json)。
- [全部原始窗口](udp-ebpf-2026-11-11/trials.jsonl.gz)、[每轮环境、配置、nft 与 map 观察](udp-ebpf-2026-11-11/runs.json.gz)、[echo 原始轮次](udp-ebpf-2026-11-11/echo-trials.json.gz)。
- [补充复核原始数据](udp-ebpf-2026-11-11/focused-trials.jsonl.gz)、[补充环境](udp-ebpf-2026-11-11/focused-runs.json.gz)、[分配探针](udp-ebpf-2026-11-11/allocation.jsonl)。
- [SQLite 检查](udp-ebpf-2026-11-11/sqlite-checks.json)、[单 LAN](udp-ebpf-2026-11-11/kernel_packet_path.log)、[多 LAN](udp-ebpf-2026-11-11/kernel_multi_lan_packet_path.log)、[常规测试](udp-ebpf-2026-11-11/unit-tests.log)、[格式/Clippy](udp-ebpf-2026-11-11/final-checks.log)、[SHA256](udp-ebpf-2026-11-11/sha256.json)。

结论：这两轮已减少 UDP payload 分配，并在本机矩阵中降低 AES UDP 的 CPU、改善 DIRECT 吞吐。低速 TCP 的 CPU/RSS/写盘基本持平；SS 饱和吞吐有混合结果，ChaCha20 高包速率还存在丢包，不能据此宣称所有业务性能均提升或生产占用异常已解决。


## 复现

先按基线文档构建镜像并准备官方 ssserver，在每个版本构建后把 daemon/BPF 放入独立的冻结目录，随后：

```sh
python3 scripts/benchmark-gateway-comparison.py \
  --output target/udp-ebpf-repeat \
  --baseline-binaries target/udp-ebpf-comparison/baseline \
  --candidate-binaries target/udp-ebpf-comparison/candidate \
  --baseline-ref 21794ff --candidate-ref 65ca5fb \
  --without-flowtable
```

仅分配阶段的微基准使用生产 PacketBuffer 实现，对比旧 Vec 接收区创建方式；不包含 recvmsg、SS、BPF 或网络时延。预热后分别观测 64/1200B 单包和 128 包突发的 allocator 调用与申请字节，不能把它的比例当成网络吞吐比例：

```sh
rustc --edition=2024 -O scripts/benchmarks/udp-allocation.rs -o target/udp-allocation
./target/udp-allocation
```


补充复核的每个版本/场景/轮次使用独立容器，各三次并交替顺序。例如 AES128 单核上行单轮：

```sh
python3 scripts/benchmark-gateway.py --output target/focused-example \
  --source-commit 65ca5fb -- \
  --daemon /repo/target/udp-ebpf-comparison/candidate/xgatewayd \
  --bpf-object /repo/target/udp-ebpf-comparison/candidate/xgateway-ebpf \
  --without-flowtable --gateway-cpus 0 --modes aes128 --cases tcp-up-1 \
  --seconds 15 --repeats 1 --idle 1 --settle 1
```

AES256 使用 `--modes aes256 --cases tcp-down-1`；ChaCha20 使用
`--modes chacha20 --cases udp-up-64 --udp-small-rate 5M --seconds 5`。
main 使用基准目录和 `--source-commit 21794ff`。各轮必须选新输出目录。


后续源码核查发现了上游 ChaCha20 UDP 解密 cipher 缓存键的问题；证据、影响边界与第三/第四轮范围见 [后续计划](rounds-three-four-plan-2026-11-11.md)。该发现不改变本报告的原始成绩，也尚未证明是所有丢包的根因。
