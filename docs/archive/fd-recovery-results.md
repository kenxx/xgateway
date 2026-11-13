# FD 过载恢复验证（2026-10-20）

> 历史归档：记录当时的设计或验证结果，不作为当前实现与部署契约。现行说明见[代码结构与职责](../architecture.md)、[管理 API](../api-v0.2.md)和[部署说明](../deployment.md)。

## 环境与范围

- 产品工作分支：`fix/fd-resource-budget`，基于 `0580ebf409efa87af76f83fd71dc47ef530b0eeb`。
- Linux `6.12.107+deb13-amd64`；隔离 QEMU TCG VM，4 vCPU、4 GiB 内存。两次 VM 实验依次运行。
- daemon 正常软限额 1024、硬限额 131072；客户端和受控接收端保留较高限额。
- 128 个源 IPv4；真实 eBPF/透明代理链路。分别测试组内 DIRECT 和真实 SS2022 TCP。
- DNS 是约每 200 毫秒经 xgateway 到受控 DIRECT UDP 上游的唯一名称查询；管理 API 使用 xgatewayctl 的 Unix socket。本实验没有覆盖高 DNS 并发、TCP DNS/DoH/DoT、HTTP 管理监听器、SS UDP 容量、DNS-over-SS 容量或公网链路。
- 每个 case 单轮约 26 秒。这是短时过载与恢复回归，不能据此推算产品最大连接数、目标硬件吞吐上限或保证 100 人的实际使用体验。

本轮构建产物 `xgatewayd` SHA256（manifest 记录的打包输入）：

```text
9eb228eec0c53f66fb2ef5fea93b1ce86d5221bbde884de111d0f0e02c79a5b8
```

VM 打包过程会 strip 二进制；VM 实际运行文件的 SHA256 为 `0984ba94694b3fac391dd49a73bae40e8e7b50abe796b1c41be0510b36196c86`，独立复核已重新执行 strip 并确认一致。

## 方法

每个 case 先建立并验证 300 条 TCP 连接，再追加 400 条。持续对每条旧连接发送并校验双向 4 KiB 数据；保持压力 5 秒后，关闭 200 条旧连接及所有成功的追加连接，等待 3 秒，再要求 200 条新连接成功，并探活剩余 100 条旧连接及 200 条新连接。

强制故障 case 在旧连接建立后，把运行中的 daemon 软限额降到 64，持续 3 秒后恢复 1024。该阶段已打开的 FD 数超过新限额，因此主动预算无法阻止内核返回 EMFILE。

同时采样 UDS API、DNS、`/proc` FD/PID/starttime、节点健康、FD 预算计数及完整 daemon 日志。验收脚本从原始计数重新核对结果，不仅依赖发压器的成功标志。

## 实测结果

| 场景 | 路径 | 初建成功 | 追加成功 | 压力期旧连接读写成功 | 补建成功 | 最终存活 | DNS 成功 | API 成功 | accept EMFILE 增量 |
|---|---|---|---|---|---|---|---|---|---|---|
| 正常预算，soft=1024 | group-direct | 300/300 | 60/400 | 7800/7800 | 200/200 | 300/300 | 122/122 | 49/49 | 0 |
| 正常预算，soft=1024 | ss | 300/300 | 60/400 | 7200/7200 | 200/200 | 300/300 | 125/125 | 48/48 | 0 |
| 强制耗尽，1024→64→1024 | group-direct | 300/300 | 60/400 | 7800/7800 | 200/200 | 300/300 | 110/125 | 46/46 | 12 |
| 强制耗尽，1024→64→1024 | ss | 300/300 | 60/400 | 6900/6900 | 200/200 | 300/300 | 108/123 | 46/46 | 12 |

四个 case 均通过独立验收：

- 追加的 400 条中，60 条完成应用握手，340 条应用握手超时。部分排队请求在释放额度后才被接纳再关闭，不能把“追加成功 60”解释为内核总共只接受了 60 次连接。
- 正常预算触发等待计数增长，EMFILE/ENFILE 均未增长，DNS/API 全部成功；两个 case 无 WARN/ERROR。
- 强制耗尽时两个 case 的全局 accept EMFILE/退避重试各增长 12，日志明确记录了 `class=Proxy` 的 EMFILE；全局计数包含所有接入类别，不能把 12 次全部归因于 Proxy。旧连接读写无失败，服务未退出；恢复后补建成功。
- 强制窗口内两个 case 各有 15 次 DNS 失败，全部与故障注入窗口重叠；窗口外及恢复后的 DNS 均成功。API 请求全部成功，但最大耗时分别增至 1.66 秒、1.67 秒。这不代表强制耗尽期间 DNS/API 完全不受影响。
- 各 case 内 daemon 的 PID/starttime 不变，无节点被本地资源压力标记 down，无 panic、OOM 或未解释的异常日志。
- 四个 case 的实际 FD 采样均从 49 回到 49；观测到的最大值为 769–770，属于采样峰值。`used_proxy` 均回到基线 2（监听 socket）。本轮未观察到泄漏，不代表已完成长时间老化。

启动预算均为：容量 887、安全余量 128、DNS 预留 110、管理预留 55。这里使用的 1024 是故意降低的实验限额；随包 systemd unit 已改为 `LimitNOFILE=131072`。

## 其他验证

- `cargo test --workspace --all-targets --offline --locked`：527 通过、12 个条件测试跳过。
- 独立执行 `bpf::tests::bpf_object_schema --ignored --exact`：1 通过。
- `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --offline --locked -- -D warnings`：通过。
- 前端合同检查、TypeScript、Vite 构建及 14 项测试：通过。
- 部署 Python 测试 9 项、脚本测试 11 项：通过。
- release 二进制构建成功。本轮没有执行全部 privileged kernel integration 测试；上述 VM 实验另行验证了实际 daemon 与转发路径。

## 复查证据

本次工作区保留独立发压工具、固定验收脚本、运行清单、原始日志及源码快照：

- `/workspace/xgateway-fd-recovery/README.md`：实验工具和运行方法。
- `/workspace/xgateway-fd-recovery/results/normal/verification.json`、`raw/`：正常限流。
- `/workspace/xgateway-fd-recovery/results/forced/verification.json`、`raw/`：强制 EMFILE。
- 两个结果目录的 `independent-audit.json`：直接从原始日志复核的独立审计。
- `/workspace/xgateway-fd-recovery/source/`：构建时修改源码与哈希清单。
- `/workspace/xgateway-fd-recovery/rust-tests.log`、`clippy.log`、`release-build.log`：构建与回归日志。

这些工作区实验产物不随仓库安装。验收脚本运行前固定的 SHA256 为 `a3b21c969901bc8c3ee3734e534dad843a21e46af4ea3352ede8f95ec7517f89`；两个 VM 的 manifest 记录了脚本及打包输入二进制的哈希。

实现及部署行为见 [FD 资源预算](../fd-resource-budget.md)。
