# 客户端和节点流量统计

后台「流量统计」提供最近 1 小时的分钟趋势，以及 24 小时、7 天、30 天上下行趋势、客户端明细和节点排行。可按 LAN、IPv4、客户端 ID 和节点筛选，点击 IP 或节点名称查看对应趋势。范围汇总和永久累计均保留上下行。

「访问目标用量」按 **LAN + 客户端 IPv4 + 目标 IPv4 + DNS 域名推测** 列出上传、下载和总量，按总量降序排列。可筛选客户端、完整域名或目标 IPv4，点击表中的 IP 或域名继续筛选。目标明细和客户端总量使用同一 LAN 边界 IPv4 L3 口径，覆盖内核直连、软件 flowtable、策略路由和透明代理，不额外叠加到客户端总量。

域名取自**采样时仍有效的 DNS 反向关联**，保存在当时的历史记录中，不随之后的 DNS 变化重写。它只是候选域名：共享 IP、CDN、不同客户端的查询、加密 DNS、缓存过期以及一次采样期间的映射变化都可能造成误判或无法识别，不能据此断言实际访问了某个网站。不识别 URL 路径，也不解密 HTTPS。没有域名时仍保留目标 IP 的字节。按域名筛选得到的是该 DNS 候选对应的流量估计。

目标统计从升级后首次采集开始，`destinations.started_at` 标明起点，旧汇总无法补算访问目标。明细独立保存分钟和小时表，分别最多 48 小时 / 120,000 行和 31 天 / 50,000 行，采用相同的缓冲、事务、重试和容量清理机制，不保存永久目标累计。`destinations.complete` 按所选时段判断 IP 字节覆盖。采集缺口、daemon 重启、未归属增量、容量清理和最近采样之后的时间都可能使覆盖不完整。升级前的目标字节仍可查询，但缺少时段覆盖证据。历史累计未归属数独立显示，一次旧溢出不会影响之后已经验证的时段。域名依然是推测值。

内核目标计数使用独立的 16,384 条 LAN/客户端/目标 IPv4 map，保留计数直到 daemon 重启，达到容量时不淘汰已有条目，新组合的字节进入目标未归属计数。该限制不会挤占客户端总量 map。API 明确返回累计 `destinations.unattributed_upload_bytes` / `unattributed_download_bytes`。daemon 与 eBPF 对象必须同时升级，以提供新增 `DEST_TRAFFIC` 和 `DEST_LOST` map。

## 字节口径

| 数据 | 含义 |
| --- | --- |
| 客户端总量 | LAN 网卡 TC ingress/egress 的 IPv4 L3 字节，包含 IP/传输层头部、ACK、重传，覆盖内核直连、软件 flowtable、mark/策略路由和透明代理 |
| 客户端代理量 | 实际选择 SS 节点后传输的业务有效载荷，不含 SS 封装、TCP 头和重传 |
| 节点代理量 | 上述有效载荷按实际节点名称累计；组中的 DIRECT/REJECT 成员不计入 |

两种口径不能相减得到直连量，也不能相加得到总量。总量排除受管 LAN 之间、网关本地地址、DHCP 和 DNS/53 流量；统计通过 classifier 的上行及在 LAN 发出的下行，不保证远端成功接收。ICMP 和其他 IPv4 协议纳入总量；GRO/GSO 补计分段重复的头部。同 VLAN 内直接交换的流量不经过网关。当前不统计 IPv6，也无法覆盖绕过主机 TC 的硬件卸载。

## 身份和未来用户

第一版按稳定 LAN 名称 + IPv4 生成确定的 `cip_...` 客户端 ID。MAC 为最近观测的二层地址，不用于跨 IP 合并；经过下游路由器时可能是路由器 MAC。IP 被重新分配后历史仍属于同一地址身份；客户端 ID 不等于物理设备 ID。节点以名称作为持久身份，同名节点配置变更会继续累计。

采样记录、永久累计、分钟/小时表均保存独立的 `user_id` 维度，API 可筛选。未来认证服务应在采样时绑定用户，历史按照当时身份归属，不根据当前租约或用户重新归属。当前未接入认证，正常采样的用户为 null。现有客户端 Prometheus 指标不依赖可变 MAC 或用户标签，未来可根据保存的用户维度单独扩展用户指标。

## 持久化

使用现有 `storage.path` SQLite 数据库，每 5 秒采样一次，在内存中暂存原始时间和累计读数，每 30 秒用一个事务批量提交。每个样本仍按自己的采样时间更新分钟/小时桶，不把整批流量归入提交时刻。检查点、分钟/小时历史、永久累计和完整性状态一起提交；失败保留整批样本和内存计数重试，重复读取不重复累计。代理计数独立于会话列表保留期，关闭会话的最后字节提交成功后才可回收。

分钟明细最多保留 **48 小时 / 120,000 行**，小时汇总最多保留 **31 天 / 50,000 行**，永久累计不随清理归零。小时汇总在每次采样时直接更新，不依赖尚未清理的分钟数据。长范围查询读取小时汇总，保留期内的边界小时读取原始分钟；超出分钟保留期的边界扩展到完整小时，API 返回实际起止时间。容量清理优先删除最旧记录，查询涉及已清理的数据时 `status.history_complete=false`，避免把截断后的总量当成完整历史。过期历史清理每 5 分钟执行，每表每次最多清理 4096 行；行数配额仍在每次批量提交时强制检查，清理预算为 4096 与整批采样条数总和中的较大值，升级积压逐批消化。数据库容量压力仍可提前触发清理。

检查点用于避免累计计数重复入账。新 daemon epoch 会清理旧 epoch 检查点；当前 epoch 仅在完整采样确认来源已经退出时清理，暂时无法归属的来源仍保留。检查点最多 65,538 条，达到容量时拒绝本次可选采集，保留累计计数等待重试，不淘汰仍存活来源。

报表和 Prometheus 查询使用独立的只读连接，将已提交数据库快照与未提交样本的增量合并，保留约 5 秒的数据新鲜度，不为查询强制落盘。同一采样窗口只复制一次有界缓冲区，按分钟、客户端、节点和用户预聚合待提交增量，供报表和 Prometheus 共享。查询先固定 WAL 快照，再释放提交协调锁；聚合缓存同时校验 SQLite data_version 与 Store 写入修订，遇到变化或快照竞争时重新计算，避免与后台提交重复计数，也避免长报表占用 DHCP 或采样写连接；只读连接内部串行，内存数据库测试使用同一连接。历史查询仍消耗 CPU/磁盘，不能视为无限查询并发。写入通常是每 30 秒一个批量事务，不按包或连接新增流水。统计热路径复用预编译 SQL 语句，批量提交借用采样数据，避免逐次准备 SQL 和克隆整批数据。内存缓冲预算为 16 MiB、最多 64 份样本，并限制整批数据库写入预留；接近上限时提前提交，提交失败不继续无限缓存。计数以十进制字符串存储/返回，累计用 u128，避免 SQLite 有符号整数和 JavaScript Number 精度损失。

容量取决于活跃客户端、实际代理节点和用户维度，而非传输字节数。数据库默认目标为 200 MiB，达到 160 MiB 开始清理可选历史，尽量降至 128 MiB；SQLite WAL 检查点和增量回收负责释放 WAL 与空闲页。已有数据库可能需要停机整理才能实际缩小，受保护的运行状态和长期读事务也可能使文件超过目标，因此这不是阻断 DHCP 写入的硬上限。采样写入前预留空间，不足时暂停可选采集并报告过期，累计计数留待重试。审计保留、旧库回收与维护标记见[数据库容量与维护](deployment.md#数据库容量与维护)。

永久客户端身份最多接纳 16,384 个，客户端/节点/用户累计维度最多 65,536 个。已有累计不删除；配额耗尽后的新身份或新维度字节写入持久的 unattributed 计数，同时 `status.attribution_limited=true`、`status.complete=false`，不会悄悄丢弃或重置已有累计。对升级前已经超过配额的库，保留已有记录，停止接纳更多维度。

正常停机等待代理关闭后提交最后采样；强杀、断电、长期数据库写入失败不能保证恢复尚未提交的内存增量。正常未落盘窗口约 30 秒，另有最多一个采样周期的未采集流量；强杀或断电时这些尾部统计可能丢失，写入故障时可能更长。重启使用新采样 epoch，继续已有永久累计；启用前的流量无法补算。

内核最多保存 16,384 个 LAN/IP 条目，代理最多保存 16,384 个同时保留的 IP/节点组合。达到容量时不淘汰已有计数，无法归属的新流量计入 overflow，并通过 API/metrics 报告不完整。最新采样超过 15 秒，或最早未提交样本等待超过 45 秒时，`status.stale=true`，避免持续写入失败被新采样掩盖。历史中未采集时段无法与零流量区分，图表零值不能证明链路可用。

## API

`GET /api/v1/traffic`，沿用管理 API 的 read/admin 认证。

| 参数 | 含义 |
| --- | --- |
| `from`, `to` | Unix 秒，默认最近 24 小时；请求范围不超过 31 天，起点不得早于 31 天前所在小时的起始时间，否则返回 400。from 向下取整到分钟；若范围起点早于分钟保留期，则旧的边界小时扩展到整小时，返回实际 from/to |
| `interval` | 60、300、900、3600、86400 秒，默认 3600，最多 1440 个图表点；早于最近 48 小时的数据必须使用 3600 或 86400，否则返回 400 |
| `lan`, `ip`, `client_id` | 按 LAN、IPv4、稳定地址身份筛选 |
| `node` | 只选该代理节点的有效载荷记录，该筛选下 L3 总量为零 |
| `user_id` | 按采样时保存的用户归属筛选，预留未来认证 |
| `destination_ip`, `domain` | 仅筛选 `destinations` 目标明细，精确匹配目标 IPv4 / 完整域名；域名忽略 ASCII 大小写和结尾的点。不影响客户端/节点汇总和趋势 |
| `top` | 客户端、节点排行及目标明细各返回 1..1000 条，默认 100；不裁剪汇总 |

`destinations` 返回 `items`、完整匹配用量 `upload_bytes` / `download_bytes` / `total_bytes`、匹配行数 `count` 和 `truncated`；`top` 同时限制目标明细行数，不裁剪其匹配用量。每行包含 `client_id`、`lan_id`、`ip`、`destination_ip`、可空 `domain` / `domain_source` 和十进制字符串字节数。`domain_source=dns_mapping_observed_at_collection` 明确标明推测来源。目标 L3 计数无法按代理节点或用户拆分，使用 `node` / `user_id` 时返回 `destinations.available=false` 和空目标明细。

响应包括所选时间 `totals`、永久 `lifetime`、显式零值时间桶、客户端/节点上下行，以及采集状态。`minute_retention_hours=48` 和 `retention_days=31` 分别标明分钟和小时保留时间上限，实际范围还受行数与数据库容量限制。`status.minute_pruned_through` / `status.hour_pruned_through` 标明容量清理涉及的最后时间桶；所选范围不完整时 `history_complete` 和 `complete` 均为 false。排行截断时 `clients_truncated` / `nodes_truncated` 为 true，可进一步筛选；不使用游标分页。

## Prometheus / Grafana

沿用独立 `/metrics` 监听和已有认证配置。新增持久 Counter：

| 指标 | 标签 |
| --- | --- |
| `xgateway_client_l3_bytes_total` | lan_id、client_id、ip、direction |
| `xgateway_client_proxy_payload_bytes_total` | 同上 |
| `xgateway_node_proxy_payload_bytes_total` | node、direction |
| `xgateway_traffic_unattributed_bytes_total` | measure=l3 或 proxy_payload、direction |

`direction=upload|download` 均为客户端视角。客户端指标只导出最近 31 天有流量的地址，节点汇总保留全部历史节点，避免随客户端过期减少。

API `/stats`、`/groups`、`/flows`、`/rules` 和 Prometheus 共享最长 5 秒的内核流表/规则计数扫描缓存，配置 generation 改变后重新采集；会话控制命令仍直接检查当前状态。`flow_observations.counted_at` 返回真实缓存采样时间。缓存按需更新，不为没有读者的接口持续扫描。

健康 Gauge：`xgateway_traffic_collection_up`、`xgateway_traffic_attribution_complete`、`xgateway_traffic_last_success_timestamp_seconds`、`xgateway_traffic_retention_days`、`xgateway_traffic_minute_retention_hours`、`xgateway_traffic_attribution_capacity_limited`，以及带 `resolution=minute|hour` 标签的 `xgateway_traffic_capacity_pruned_through_timestamp_seconds`。另有 `xgateway_traffic_last_persisted_timestamp_seconds` 和 `xgateway_traffic_pending_samples` 分别标明最近提交的采样时间与待提交样本数量。`last_success` 表示最新采样时间，可能包含尚未落盘的数据。建议每 15 秒抓取；永久累计跨 daemon 重启继续增长，但异常退出可能丢失未提交尾部。

客户端上传速率（bit/s）：

```promql
8 * rate(xgateway_client_l3_bytes_total{direction="upload"}[5m])
```

过去 24 小时每节点上下行用量：

```promql
sum by (node, direction) (increase(xgateway_node_proxy_payload_bytes_total[24h]))
```

Prometheus 从开始抓取时建立历史；此前的历史通过管理 API 查询。

daemon 和同版本 eBPF 对象需一并升级，新版本需要 `xgateway_egress` 及客户端计数 map。启动与宿主修复会同时挂载/校验出向计量；统计不改变已有路由决策。

`GET /system/health` 的 `statistics.traffic_attachments_complete` 会校验各 LAN 的 classifier 与 egress 计量挂载；缺失时统计健康降级，`GET /system/host` 使用相同判定。后台每 15 秒刷新，查询较慢时合并后续刷新并保留已显示数据。
