# 文件描述符预算与过载恢复

代理 TCP 通常同时持有客户端和上游两个 socket。连接数预算还要考虑 UDP、DNS、管理接口、监听 socket，以及热重载期间共存的新旧实例。

## 部署限额

随包提供的 `xgateway.service` 显式设置：

```ini
[Service]
LimitNOFILE=131072
```

该值同时设置进程软、硬限额。发行版覆盖配置、容器和手动运行方式可能使用其他限额；daemon 启动时记录实际读取的软、硬限额及预算。应以运行进程的 `/proc/<pid>/limits` 和 `/api/v1/stats` 观测为准。

预算不会自动增加宿主系统的资源限额。限额低到不能建立最低运行预算时，启动会给出错误。

## 预算的作用域

- 一个进程共用一份预算，多 LAN、多个代理组、诊断操作及热重载的新旧代际不会分别获得额外额度。
- 接收代理 TCP 前预留客户端和上游所需额度；临时并行拨号所需额度也要计算。
- 额度跟随实际 socket 对象存活，缓存、共享 UDP 接收对象及 DNS 连接池仍持有 socket 时不能提前归还。
- 代理流量不能占用为 DNS 和管理接口保留的额度。控制面和 DNS 也受总预算约束。
- 总预算从实际 `RLIMIT_NOFILE` 扣除启动时已有 FD 及安全余量。BPF、SQLite、netlink、监视器、系统解析器及临时文件等未全部逐个纳入 socket 额度，安全余量与错误恢复仍然必要。

预算在进程初始化时确定：安全余量为软限额的 1/8，限制在 128–4096 个 FD；扣除初始化时已有 FD 后得到总容量。DNS 预留容量的 1/8（8–1024），管理预留容量的 1/16（4–256）。启动时至少需要剩余 64 个受管额度。修改 `LimitNOFILE` 后应重启服务；热重载配置不会重新分配预算。

本轮无需增加 YAML 配置项；计算出的容量及各类预留值通过观测接口公开。预算限流不能换算成固定用户数，也不能替代内存与 CPU 容量管理。

## 触顶后的行为

没有接入额度时，监听器暂停接受新连接，已有连接继续处理；释放额度后可恢复接入。等待受关闭信号取消，不阻塞整个事件循环。空闲监听器不提前占用连接额度。等待中的新客户端可能停在内核 backlog 或最终超时；不保证过载时所有新请求成功。

`accept` 系统调用仍可能返回 `EMFILE`（进程 FD 用完）或 `ENFILE`（系统文件表耗尽）。监听器遇到这些资源错误会触发有上限的退避重试与限频告警，避免监听器直接退出、CPU 空转或日志洪泛。真正损坏的监听器仍保留错误上报。

本机资源不足和预算拒绝不会记为远端代理节点的被动失败或主动探测失败。上游请求仍可能失败，但不会因此误判节点不可用并反复切换。

手动测速遇到本机资源不足时，返回 `reason=local_resource_exhausted`、`applied=false`，表示没有应用新的健康判断；`up` 保留此前的已知状态，从未测量则为 `null`，本次延迟也为 `null`。探测调度仍推进，避免立即重试；若探测期间配置已变化，`reason=stale_generation` 优先，旧结果不会修改当前代际。

保留额度只能降低代理过载对 DNS、管理接口的影响。如果其他进程耗尽系统文件表，或者运行期间把软限额降低到已打开 FD 数以下，新 API/DNS socket 仍可能暂时创建失败；已有 FD 不会因为额度降低而自动关闭。

DIRECT 规则下载使用与代理相同的受管 HTTP 传输。系统 CA 在启动时预热并缓存；非资源性的初始化失败只影响需要该信任配置的 HTTPS 请求，修复信任库后需重启。初始下载 URL 的 Basic Auth 保留，同源重定向保留认证，跨源重定向移除认证；重定向目标 URL 中的新凭据会被拒绝。

## API 与指标

`GET /api/v1/stats` 的 `fd_resources` 包含：

| 字段 | 含义 |
|---|---|
| `soft_limit` / `hard_limit` | 预算初始化时读取的进程限额 |
| `baseline_open_fds` / `headroom` | 初始化时已有 FD 数与未受管开销余量 |
| `capacity` | 受管额度总量 |
| `dns_reserved` / `control_reserved` | 为 DNS、管理保留的额度 |
| `used_total` / `used_proxy` / `used_dns` / `used_control` | 当前持有的预算额度 |
| `peak_used` | 预算额度占用峰值 |
| `open_fds` | 本次读取 `/proc/self/fd` 的实际 FD 数；不可读时为 `null` |
| `denied_total` / `waits_total` | 预算拒绝、等待计数 |
| `emfile_total` / `enfile_total` / `accept_retries_total` | 仅统计共享 `accept` 路径的资源错误与重试，不包含所有 socket 创建失败 |

**预算额度与实际 FD 数不是同一个指标。** 尚在接入或拨号准备中的额度可能已预留但未创建 socket；未受管的文件与内核对象也会占用 FD。

Prometheus 提供对应序列：

- `xgateway_process_open_fds`、`xgateway_process_fd_soft_limit`、`xgateway_process_fd_hard_limit`
- `xgateway_fd_budget_capacity`、`xgateway_fd_budget_headroom`
- `xgateway_fd_budget_in_use`、`xgateway_fd_budget_peak_used`
- `xgateway_fd_budget_in_use_by_class{class="proxy|dns|control"}`
- `xgateway_fd_budget_reserved{class="dns|control"}`
- `xgateway_fd_budget_denials_total`、`xgateway_fd_budget_waits_total`
- `xgateway_fd_accept_emfile_total`、`xgateway_fd_accept_enfile_total`、`xgateway_fd_accept_retries_total`：仅统计共享 `accept` 路径

`open_fds` 读取失败时不输出实际 FD 数序列，不以预算占用代替。计数及峰值随进程重启重置。

## 回归验收

低 FD 限额下需要同时检查：daemon 不退出，已建立连接持续可读写，新连接受限时管理接口可用，释放连接后能恢复接入，并且没有 FD 泄漏或本地资源错误引发的节点健康误判。

强制把软限额临时降低到已打开 FD 数以下属于单独的故障注入：该期间新 socket 失败是预期结果，恢复限额后应能恢复服务。它不能与正常预算限流的控制面可用性断言混为一谈。

本轮已完成的真实 VM 验证与限制见 [历史 FD 过载恢复验证](https://github.com/kenxx/xgateway/blob/main/docs/archive/fd-recovery-results.md)。
