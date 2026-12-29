# xgateway 管理 API 契约

> 当前管理 API 的实现契约，HTTP 路径版本为 `/api/v1`。文件名中的 v0.2 是文档修订号，与产品版本及路径版本分别管理。机器可读定义见 [OpenAPI 3.1](openapi.json)，架构见[代码结构](architecture.md)，Web 后台的连接与部署见[后台部署说明](web-deployment.md)。

## 1. 范围与使用方式

配置文件负责定义接口、规则、节点、代理组、DNS、DHCP 和 API 设置。API 负责观察状态，以及执行 select 切换、校验/提交配置、更新 provider、测速、断开代理 session、清 DNS 缓存、撤销租约和修复宿主状态。API 不提供配置上传或编辑接口，不兼容 Clash API。

一个管理客户端的正常流程：

1. 连接 SSE，取得当前事件水位并暂存随后收到的事件。
2. 读取 system、config、groups 等初始状态；完成后按事件刷新有关资源。
3. select 切换提交页面读到的配置 generation 和组选择 revision；切换只作用于新连接。
4. 管理员在磁盘修改配置，调用 validate 取得不可变候选，检查差异，再用 candidate ID 提交 reload。
5. 需要让旧代理连接重建时，先预览批量终止，再提交同一批 session ID。客户端自己重连；API 不迁移已经建立的 TCP。
6. 写操作统一取得 operation，等待或轮询其最终结果。响应丢失时用同一个 Idempotency-Key 重试。

本版优先保证以下契约：

- 配置提交使用校验过的相同输入，且不会覆盖准备期间发生的 select 操作。
- 活跃代理 session 与可淘汰的 FLOW 缓存分别管理；过期页面不能断开复用五元组的新连接。
- 规则身份包含 generation；旧连接产生的计数不会落入新规则。
- TCP 终止后旧包不能回落 DIRECT；UDP 终止只取消指定 association。
- 分页结果冻结但采集有界；SSE 回放与实时发布之间没有遗漏窗口。
- SQLite、运行时和内核之间不存在一个跨系统 ACID 事务；失败和恢复结果必须报告已确认的效果。

## 2. 传输、认证与格式

### 2.1 监听

| 方式 | 默认 | 身份 |
|---|---|---|
| HTTP/1.1 over IPv4 TCP | 不启用；显式配置时推荐 loopback 或管理网地址 | Bearer token |
| Unix socket | 启用 API 时默认 /run/xgateway/api.sock，0600，root 所有 | 检查 SO_PEERCRED；root 为 admin |
| Prometheus /metrics | 保留现有独立可选监听 | 启用 API 时由 metrics-auth 决定 |

未配置 api 时，独立 metrics 监听保留无 token 的兼容行为。启用 api 后默认 metrics-auth=true，metrics 抓取需要已配置的 Bearer token。

JSON API 前缀为 /api/v1。API 契约版本与文档修订号分别管理：v0.2 文档对应已经实现的 /api/v1，写接口统一返回 operation。

TCP 不内置 TLS，远程跨网使用受信任的 TLS 反向代理。代理传来的身份头不会赋予权限；API 始终检查 Bearer。v1 API 监听仅支持 IPv4，拒绝 IPv6 和双栈 wildcard，避免遗漏 IPv6 防火墙保护。API 启停、监听地址/端口、UDS 路径、ui-directory、allow-lan 和 metrics-auth 变化需要重启；token 内容/角色可通过候选提交更新。

以下字段已由配置 schema 支持；[config.example.yaml](../config.example.yaml) 包含注释示例。省略整个 api 段关闭管理 API；api: {} 仅启用默认 Unix socket，TCP 不开放：

~~~yaml
api:
  listen: 192.168.50.5:9091      # 示例管理网，与客户端 LAN 10.88.0.0/24 不同
  unix-socket: /run/xgateway/api.sock
  ui-directory: /usr/share/xgateway/ui  # 默认；设为 null 关闭同源管理面板
  allow-lan: false
  metrics-auth: true
  tokens:
    - name: administrator
      role: admin
      token-file: /etc/xgateway/tokens/admin
    - name: dashboard
      role: read
      token-file: /etc/xgateway/tokens/read
~~~

### 2.2 LAN 边界

1. listen 属于客户端 LAN 子网，或为 0.0.0.0，且 allow-lan=false：拒绝启动。
2. 对 TCP API 建立 nftables input hook 保护：匹配 LAN 入接口、TCP、该 API 实际监听的本机目的地址及端口。allow-lan=false 时 DROP，true 时移除这条 API 专用 DROP；已有其他防火墙仍可拒绝访问。
3. wildcard 的本机目的地址匹配使用 local 地址类型，不能只靠端口。规则不放在 forward hook，不影响客户端访问远端相同端口。
4. allow-lan=true 允许 LAN 客户端到达面板首页和认证入口，所有 TCP API 请求仍须 token。绑定管理网地址无需打开 allow-lan；仍阻止 LAN 经路由访问该本机管理地址。
5. /metrics 若使用独立 TCP 监听，其地址有独立的同等 LAN 保护检查；metrics-auth=false 不取消网络边界。
6. API 保护规则纳入 host 期望状态，先安装保护再开放监听。reconcile 不覆盖其他程序管理的表。

### 2.3 角色与敏感信息

~~~http
Authorization: Bearer <token>
~~~

| 角色 | 权限 |
|---|---|
| read | GET、SSE，以及受保护的 /metrics；不包含 resolve=true 的主动诊断 |
| admin | 全部接口，包括主动解析、测速和 validate |

GET /rules/match?resolve=true 会发起独立网络解析，要求 admin；resolve=false 的计算预览允许 read。这个例外写入 OpenAPI。

token 只从受权限保护的文件读取，至少 32 字节随机熵，常量时间比较。名字必须唯一，空 token 和重复 token 拒绝。token 文件随候选提交一起更新。TCP JSON API 没有 token 不开放匿名 GET。不启用跨域访问；管理面板使用同源 API，开发时通过 Vite 的本地代理接入。

actor 为 api:<name>、unix:0 或 system:<source>。同时记录不含秘密的 credential revision，以区别同名 token 的轮换。认证身份、权限在 operation 接受时固定；轮换不取消已接受操作。SSE 在 token 被删除、降权或 credential revision 改变时关闭。

API、审计和错误中均不返回 SS 密钥、token、含凭据的 URL query/userinfo、秘密原文或秘密的独立哈希。配置脱敏应按 schema 实施，不以搜索 password 字段代替。provider URL 返回脱敏显示地址和非秘密的 source ID。

`GET /api/v1/auth` 在认证成功后返回 `{"actor":"api:administrator","role":"admin"}`（只读角色为 `read`；root UDS 为 `unix:0` / `admin`）。不接受 query 参数，不返回 token 或 credential revision，也不访问运行时视图。登录面板使用该接口确认角色；401 表示凭据缺失或失效。与 operation 响应一样，该身份对象没有视图 `meta`。

仅 TCP 管理监听托管面板静态文件，`api.ui-directory` 默认 `/usr/share/xgateway/ui`，设为 `null` 关闭。首页 `/`、`/index.html`、`/assets/*` 和 favicon 无需 token；它们只包含编译后的界面，不含运行状态或凭据。UDS 与独立 metrics 监听不托管页面，API 和 metrics 认证规则保持独立。缺失构建或未知路径返回 404，不回退到首页；面板使用 URL hash 路由。只支持 GET / HEAD，静态文件最大 16 MiB，限定 MIME，目录内符号链接不跟随。首页和未带 hash 的资源使用 `no-store`，带 hash 的 assets 可长期缓存。响应设置 CSP、禁止嗅探和 iframe 嵌入，浏览器只连接同源服务。

### 2.4 数字、时间和请求

- 时间为 RFC 3339 UTC；持续时间为毫秒整数，字段以 _ms 结尾。
- 所有累计 u64 计数、字节、revision、事件/变更序号为十进制字符串，避免 JavaScript 精度损失。有限行数、端口、limit、规则 index 和 u32 generation 为 JSON 整数。
- IP 使用规范 IPv4，域名规范为小写 IDNA ASCII 并移除末尾点，MAC 规范为小写冒号形式；展示名大小写敏感。
- 敏感字段省略；暂不可知的观测值使用 null，并给原因。零表示已测量为零。
- JSON 写请求 Content-Type 为 application/json；未知参数、未知 body 字段、重复 JSON key 返回 400。最大 body 256 KiB，批量 ID 最多 1000。
- X-Request-ID 可带 1–128 个可见 ASCII 字符；不合法返回 400，合法值原样返回，缺省生成。它仅关联日志。
- 响应使用 Cache-Control: no-store；认证和敏感请求体不进入访问日志。
- wait 参数为整数秒，0–30，默认 0，例如 ?wait=30；不接受原稿的 30s。
- JSON 错误消息供人阅读；客户端判断 code。名字放入路径时作百分号编码，不允许路径穿越。

### 2.5 读响应元数据

除 operation 和独立 /metrics 外，JSON 读响应包含 meta：

~~~json
{
  "meta": {
    "instance_id": "inst_8be41a",
    "config_generation": 42,
    "control_revision": "107",
    "observed_at": "2026-10-13T03:40:12Z",
    "updating": false
  }
}
~~~

instance_id 每次 daemon 启动随机生成。config_generation 是已提交配置的持久单调 u32 序号，不复用；内核发布前持久预留序号，失败尝试也消耗其高水位，因此允许跳号。提交前耗尽时失败，不允许回绕。control_revision 是持久单调序号，在配置、selection、DHCP 撤销等控制状态成功提交时增加；它不是统计采样号或健康探测次数。

同一读请求持有一个配置和组选择快照。实时 BPF、计数器、socket、宿主状态是带时间的采样，不能宣称所有字段对应同一瞬间。更新发布期间可能读到过渡状态，meta.updating=true；各条记录的 generation 仍必须真实。

## 3. Operation、错误与并发

### 3.1 所有写请求使用同一响应

POST、PUT、DELETE，包括 validate 和 dry_run，都建立 operation。不用某些请求返回业务 DTO、另一些返回 operation 的混合方式。GET /operations/{id} 返回同一对象；业务结果在 result 内。

~~~json
{
  "id": "op_01JXV4",
  "type": "config.reload",
  "status": "running",
  "phase": "preparing",
  "actor": "api:administrator",
  "request_id": "req_6e13",
  "created_at": "2026-10-13T03:40:12Z",
  "started_at": "2026-10-13T03:40:12Z",
  "finished_at": null,
  "base_generation": 42,
  "target_generation": null,
  "result": null,
  "error": null
}
~~~

status：pending → running → succeeded / failed。phase 可为 queued、preparing、committing、executing、done。结果的业务含义由 type 定义；所有终态都有 finished_at。

- 接受并持久记录前，格式、认证、静态资源检查错误直接返回相应 HTTP 错误。
- 未完成返回 202，含 Location: /api/v1/operations/{id} 和 Retry-After: 1。
- 等待内到达任何终态返回 200，包括 failed；GET operation 也返回 200。客户端必须检查 status，HTTP 200 不表示动作成功。failed operation 如有已确认的部分结果，保留在 result，同时保留原 error。
- 执行中发生的冲突、校验错误或超时放在 operation.error；结构为 {code,message,details,http_status}，不再套一层 error。
- 客户端断开、wait 超时不取消操作；v1 不提供取消接口。
- SQLite 保存 operation 终态 90 天；运行中记录不按 TTL 删除。operation 查询以持久记录为准。不存在或已清理的 operation ID 统一 404；不无限保留 tombstone 来区别历史过期与从未存在。

### 3.2 幂等与恢复

写请求推荐 Idempotency-Key（1–128 个可见 ASCII 字符）。作用域为认证 principal；签名包含 method、规范路径、过滤条件和业务 body，不包含 wait、request ID。相同 key/签名返回原 operation；同 key 不同签名为 409 idempotency_conflict。lookup 在执行新动作前完成，重试不重新校验已经执行的 session/lease ID。

幂等索引与 operation 终态一起保留 90 天。保留期外不承诺重复调用去重；客户端不能把已经过期的 key 当永久去重凭据。没有 key 时仅按接口明确的语义去重。

先写持久意图，再执行副作用。SQLite 中 selection、撤销 guard、对应审计和不可发布的 outbox 必须在同一事务落盘，再发布内存状态。确认生效后用第二个事务完成 operation，并将 outbox 标记 ready。内存发布失败时保留待恢复意图，不返回一个没有实际生效证据的成功。

读接口的 control/selection revision 表示实际已发布状态，不直接取尚未发布的持久意图 revision。事件发布器只能推进到已判定就绪的连续高水位；未结束的前序 outbox 不能被后序事件越过。恢复需将每个遗留项判定为已生效、失败或中断后再推进。短发布阶段读响应标记 updating，不能提前发出“已生效”事件。

发布/确认未决的 intent 冻结相同控制域的后续写：先恢复、确认或回滚，再解除栅栏；冲突操作返回 503 not_ready，不覆盖旧 intent。reload 合并最新已生效 override，不能把未决持久值当作已生效选择。无冲突域仍可执行。

重启核对未结束的意图：能确定已完成则补记结果；可安全恢复的配置/持久选择按固定计划恢复；不能确定的终止、测速等标记 failed / interrupted，列出 confirmed_effects 和 unknown_effects。不自动再断开一个复用五元组的新 session，也不重做租约撤销。

内核 map、文件系统与 SQLite 无跨系统事务。配置提交失败必须恢复上个完整运行版本，或转 degraded 并明确报告实际 generation 和已确认效果；不能同时声称 failed 且旧配置必然完整存在。为数据库提交/运行时发布之间的崩溃保留可核对的 commit intent。

### 3.3 提交协调器

API、SIGHUP、文件监控、provider 定时更新统一使用准备/提交管线：

~~~text
读取并冻结输入 → 下载/解析/编译/预建资源 → 候选
                                  ↓
提交协调器：版本复核 → 合并最新持久 override → 写 intent → 发布 → 完成记录
~~~

耗时准备可并行，有有界队列；不持有提交锁。短状态提交串行，候选按 base_generation 做 CAS；首个实际增加 generation 的提交后，其他旧候选冲突，no-op 不使其他候选失效。后台任务冲突后重新准备并限次重试，API 返回冲突让客户端重新 validate。

宿主命令使用独立有界执行器。reconcile 的每个冲突宿主步骤与配置发布共用 resource gate：命令执行期间阻止涉及同一资源的配置发布，每段释放后再核对 generation。selection 不取这个 gate，不能让一个 5 秒 nft 命令锁住选择操作。探测结果带内部节点定义 digest；旧结果不污染已更换的节点。终止和 DNS 清理有自己的有界任务，不占下载锁。

### 3.4 错误对象

~~~json
{
  "error": {
    "code": "generation_conflict",
    "message": "configuration generation changed",
    "details": {"expected": 42, "actual": 43},
    "request_id": "req_6e13"
  }
}
~~~

| HTTP | code | 含义 |
|---|---|---|
| 400 | invalid_argument / cursor_query_mismatch | 格式、未知参数、游标与查询不符 |
| 408 | request_timeout | 请求体读取超过 10 秒，操作尚未接受 |
| 401 / 403 | unauthorized / forbidden | 认证失败 / 权限不足 |
| 404 | not_found / group_not_found / node_not_found / member_not_found | 资源不存在 |
| 409 | generation_conflict / selection_conflict / lease_conflict | 条件版本变化 |
| 409 | source_changed / idempotency_conflict / group_not_selectable | 输入改变、重试冲突、非 select |
| 409 | candidate_consumed | 候选已绑定其他 operation |
| 409 | event_history_expired / event_epoch_mismatch | SSE 历史不可用 |
| 409 | lease_static / operation_in_progress | 静态租约不可撤销 / 互斥宿主动作正在进行 |
| 410 | candidate_expired / cursor_expired / session_instance_expired | 临时资源过期 |
| 422 | config_invalid / restart_required / cannot_terminate_direct / cannot_terminate_observation | 语义不支持 |
| 429 | resource_limit | 请求、快照或操作队列配额耗尽，带 Retry-After |
| 500 | internal | 未分类内部错误，脱敏 |
| 501 | feature_unavailable | 核心尚未具备接口所要求的正确性能力 |
| 503 | not_ready / termination_guard_full / dependency_unavailable | 暂不可执行 |
| 503 | config_apply_failed | 配置候选发布失败，具体恢复情况见错误详情 |

已接受操作中同样的错误用上述 http_status 放在 operation.error。部分成功的批量动作使用 succeeded 和 result.partial=true；每项报告自己的成功/失败，不能以整体成功掩盖失败项。

## 4. 列表、快照和过滤

所有列表包含 items、next_cursor、total、snapshot 和 meta。limit 默认 100，范围 1–1000。next_cursor=null 只表示本次冻结结果已读完。

~~~json
{
  "items": [],
  "next_cursor": null,
  "total": null,
  "snapshot": {
    "id": "snap_28b4",
    "started_at": "2026-10-13T03:40:12Z",
    "completed_at": "2026-10-13T03:40:12.040Z",
    "expires_at": "2026-10-13T03:41:12.040Z",
    "complete": false,
    "consistency": "bounded_scan",
    "captured_count": 10000,
    "truncation_reason": "row_limit"
  },
  "meta": {
    "instance_id": "inst_8be41a",
    "config_generation": 42,
    "control_revision": "107",
    "observed_at": "2026-10-13T03:40:12.040Z",
    "updating": false
  }
}
~~~

三种采集来源：

| 来源 | consistency | 保证 |
|---|---|---|
| 配置 groups/nodes/rules/providers/upstreams | config_snapshot | 固定配置及选择快照，实时健康和计数为采样 |
| changes、持久 DHCP 状态 | database_snapshot | 固定读事务/高水位内的数据 |
| FLOW、DNS_IP、DNS cache、session registry | bounded_scan | 有界采集、按记录身份去重，再冻结结果；采集期间可变化 |

动态扫描最多 10,000 行、50,000 次 key/entry 访问、100 ms CPU/墙钟预算，任一达到就截断并返回原因；异步分批让出执行权。不能用 BPF GET_NEXT_KEY 的上一页末项直接充当公共 cursor，key 被删除会使内核遍历从头开始。

冻结的页不会重复或换成新内容；冻结前的扫描可能漏掉并发增删记录。complete=true 表示扫描正常走到结束，不表示原子瞬间视图或 FLOW 等于全部连接。total 仅在 complete=true 时为本次冻结记录数，其余为 null。

cursor 由服务端签名，绑定 principal、endpoint、过滤、排序、snapshot、位置与 instance。TTL 60 秒，不因翻页延长。变更过滤/排序返回 400；过期、进程重启或快照被回收返回 410。

每个 API 身份跨列表共用 4 个分页快照；单页结果不占名额。相同列表的重新加载如果需要分页，也会占用新名额。读完末页不会提前释放快照，便于重试游标。配额满时返回 HTTP 429，`Retry-After` 为距离最早到期的整秒数（向上取整）。此时间是建议值，不保证届时一定有空位。服务日志记录请求 ID、接口路径和快照占用数，可与响应关联。

初始配额：每 principal 最多 4 个快照，全局 64 MiB 快照预算；满时拒绝新快照 429，不偷偷无限扫表。审计分页可用固定高水位加 keyset，不复制 90 天的全部日志。配置列表不受动态 10,000 行上限截断；仍受全局预算约束。

默认排序：配置列表按配置顺序；rules 按 index；flows 按 created_at、id，未知创建时间置后；DNS 按规范 key；DHCP 按 IP、kind；changes 按 id 升序。字段相同以稳定 ID 打破平局。domain 后缀筛选按 DNS 标签边界，example.com 不匹配 badexample.com。

下文示例只展示该接口的业务字段；完整响应还包含本节的 snapshot/meta。单资源 GET 只补 meta。operation 示例中的 result 不是独立 HTTP 响应。

## 5. 接口目录

所有路径省略 /api/v1。写接口返回 Operation。

| 方法 | 路径 | 角色 | 用途 |
|---|---|---|---|
| GET | /auth | read | 当前凭据的 actor 与 role |
| GET | /system | read | 实例、版本、配置摘要与能力 |
| GET | /system/health | read | 组件健康 |
| GET | /system/host | read | 期望/实际宿主状态 |
| POST | /system/host/reconcile | admin | 预览/修复漂移 |
| GET | /changes | read | 持久变更日志 |
| GET | /config | read | 当前生效配置，脱敏 |
| POST | /config/validate | admin | 准备不可变候选 |
| POST | /config/reload | admin | 提交候选 |
| GET | /operations/{id} | read | 操作状态 |
| GET | /groups、/groups/{name} | read | 代理组 |
| PUT / DELETE | /groups/{name}/selection | admin | 设置/删除 select override |
| POST | /groups/{name}/healthcheck | admin | 组测速 |
| GET | /nodes、/nodes/{name} | read | 节点 |
| POST | /nodes/{name}/healthcheck | admin | 节点测速 |
| GET | /rules | read | 有序规则及分版本统计 |
| GET | /rules/match | read；resolve=true 为 admin | 无业务状态副作用的预览 |
| GET | /rule-providers | read | provider 状态 |
| POST | /rule-providers/{name}/update、/rule-providers/update | admin | 更新一个/全部远程 provider |
| GET | /flows | read | session 和数据面观察 |
| DELETE | /flows/{id} | admin | 终止指定代理 session |
| POST | /flows/terminate | admin | 预览/批量终止 |
| GET | /dns/mappings、/dns/cache、/dns/upstreams | read | DNS 观测 |
| DELETE | /dns/cache | admin | 清解析缓存 |
| GET | /dhcp/leases | read | 租约、静态保留与地址 guard |
| DELETE | /dhcp/leases/{mac} | admin | 撤销指定动态租约 |
| GET | /stats | read | 当前统计快照 |
| GET | /events | read | 持久控制事件 SSE |

## 6. 系统与宿主状态

### 6.1 GET /system

~~~json
{
  "version": "0.0.1",
  "git_commit": "059e5cf",
  "started_at": "2026-10-13T01:02:03Z",
  "uptime_ms": 9489000,
  "kernel": "6.12.107",
  "api_version": "v1",
  "config": {
    "path": "/etc/xgateway/config.yaml",
    "source_sha256": "sha256:example",
    "candidate_digest": "candhash_example",
    "loaded_at": "2026-10-13T03:40:13Z",
    "generation": 42,
    "source_changed": false,
    "dependency_changed": false
  },
  "interfaces": {
    "lans": [{"lan_id": "default", "name": "default", "interface": "ens19", "address": "10.88.0.1/24"}],
    "lan": {"name": "ens19", "address": "10.88.0.1/24"},
    "wan": {"name": "ens18"}
  },
  "capabilities": {
    "terminate_tcp": false,
    "terminate_udp": true,
    "generation_scoped_stats": true,
    "candidate_commit": true,
    "sse_replay": true
  },
  "termination_guards": {"used": 0, "capacity": 65536},
  "events": {
    "epoch": "events_a714",
    "pruned_through": "1000",
    "published_frontier": "1088"
  }
}
~~~

示例能力值用于说明协商，不代表当前代码已经支持。feature_unavailable 必须与实际能力一致。source_changed 比较根 YAML；dependency_changed 比较已加载的本地依赖。读取失败时为 null 并给 source_error。远端 URL 内容不为 GET 主动联网检查。

### 6.2 GET /system/health

返回 status=ok / degraded / failed，以及 ebpf、dns、dhcp、proxy、storage、host_state、nodes、control 等组件的 status、message、checked_at。核心数据面或持久化服务不可用为 failed，HTTP 503；节点部分失效、漂移或统计归属不足为 degraded，HTTP 200。该接口仍需要认证。

`nodes` 仅统计配置中的 SS 节点；内置直连出口单列为 `direct`，避免 DIRECT 探测失败被误认为 SS 节点失败。两者提供 `target_count`、`unavailable_count`、`warning_count` 和最多 16 个 `affected_targets`（名称、可用性、连续失败数、安全错误摘要）。`unchecked_count` 统计本进程尚无探测结果的目标。进程启动后，尚未探测的目标先保留为可用；达到连续失败阈值（默认 3）才转为不可用。只有告警、没有不可用目标时，组件仍可为 `ok`，这不表示每个目标刚刚通过了探测。

GET /system/host 的 policy_routing.internal_routes 列出每个启用内网回流 LAN 的专用表及规则/路由检查结果，参与整体 in_sync，但不改变透明代理规则的两个独立布尔值。

`host_state.policy_routing` 分别报告 `rule_present` 和 `route_present`：`false` 表示已检查但未找到匹配项，`null` 表示检查无法确认。漂移时先保存 `GET /system/host` 中的 `policy_routing.expected`、`actual` 和 `error`，同时记录 `GET /system/health`；如果先重启，原有漂移证据可能无法保留。

`storage` 提供 `database_bytes`、`wal_bytes`、`disk_bytes`、`live_bytes`、`reusable_bytes`、`target_bytes`、`pressure_bytes`、`trim_to_bytes`、`incremental_vacuum` 和 `maintenance_required`。默认容量目标为 200 MiB，160 MiB 开始压力清理、向 128 MiB 回收。这是历史数据容量策略，不能解释成共享数据库的绝对文件大小上限：待完成事务、恢复状态、DHCP 数据和暂时被读取占用的 WAL 受到保护；无法清理时限制新管理操作和可选流量采集，并显式报告压力。

`statistics.traffic_attachments_complete` 为每个 LAN 的 classifier 与 egress 计量挂载是否齐备；false 或无法确认时，统计组件及整体健康降级。`GET /system/host` 使用同一判定报告挂载漂移。

~~~json
{
  "status": "degraded",
  "components": {
    "ebpf": {"status": "ok", "checked_at": "2026-10-13T03:45:00Z"},
    "storage": {"status": "ok", "checked_at": "2026-10-13T03:45:00Z"},
    "nodes": {"status": "degraded", "message": "1 of 2 nodes unavailable"},
    "host_state": {"status": "ok"},
    "control": {"status": "ok"}
  }
}
~~~

### 6.3 GET /system/host

实时检查，总预算 5 秒。返回以下结构；未完成的项 actual/in_sync=null 并附 error，而不是默认当作无漂移。

| 字段 | 内容 |
|---|---|
| checked_at、config_generation、in_sync | 本次检查时间、期望版本、总体比较结果 |
| sysctl[] | key、expected、actual、original、in_sync、error |
| policy_routing | xgateway 拥有的 rules/routes 的期望与实际、是否存在 |
| nftables | 独占表名、expected/actual 的规范摘要、是否存在、in_sync |
| tc[] | interface、direction、attach_type、program、prog_id、link_id、attached |
| termination_enforcement | 持续保护 hook 的附着与 map pin 状态，单独于普通 classifier |
| bpf_maps[] | name、type、max_entries、entries、counted_at、count_complete |

original 为首次改动前持久记录的值。记录具有 ownership 和宿主标识；数据库从别的机器复制过来不能据此恢复 sysctl。退出恢复也不能覆盖已被其他程序明确接管的状态。

nft 摘要必须解析 JSON，剔除 handle、计数值和瞬时时间，规范化对象字段；保留规则顺序、表达式、chain priority/hook/policy。不能直接对原始命令输出做字符串 hash。

FLOW、DNS_IP 的 entries 来自最近有界扫描，带 counted_at 和 count_complete；静态 map 可用写入清单的计数。GET host 不因每次读到漂移重复写审计。后台每 60 秒检测，首次进入/退出漂移状态产生一条事件；reconcile 本身单独审计。

### 6.4 POST /system/host/reconcile

~~~json
{"dry_run": true, "expected_generation": 42}
~~~

dry_run 必填；只检查并输出计划时仍返回 operation，但不修改宿主。result：

~~~json
{
  "dry_run": true,
  "config_generation": 42,
  "in_sync": false,
  "planned": [
    {"kind": "sysctl", "key": "net.ipv4.conf.ens19.rp_filter", "before": "1", "after": "0"}
  ],
  "applied": [],
  "failed": [],
  "change_ids": []
}
~~~

dry_run=false 修复现有 generation 的期望状态，不读取磁盘新配置，不重新编译程序。tc 被卸载可重挂已加载程序。只操作明确归 xgateway 所有的资源。

每个宿主分段持有 resource gate 后重查 generation，命令执行和验证期间不允许冲突配置发布。若更新已改变期望，停止并报告 generation_conflict 与已完成项；无法保证宿主命令整体回滚。每项结果包含 before、after、verified；总体 operation 有错误时 failed，并保留 result 的已完成项。

## 7. 配置候选与提交

### 7.1 GET /config

返回当前生效的脱敏配置、config_generation、loaded_at、source_sha256、candidate_digest、source_changed、dependency_changed、persistent_overrides。磁盘文件的未提交内容不充当当前配置。

脱敏配置保留节点 cipher、地址、组结构、规则和 token 名/role；只以 has_secret=true 表示秘密存在。API override 另外列出，不混写成 YAML default。默认不返回外部文件内容。

### 7.2 POST /config/validate

body 为 {}；只读取服务端启动时确定的配置路径，客户端不能指定任意 path 或提交 YAML。准备一个候选，可下载远端依赖，但不应用、不刷新正式 provider 缓存、不改 DNS_IP、业务计数或节点健康。

候选准备完成后的 result：

~~~json
{
  "candidate_id": "cand_2e98",
  "base_generation": 42,
  "source_sha256": "sha256:example",
  "candidate_digest": "candhash_7ab4",
  "expires_at": "2026-10-13T03:50:12Z",
  "restart_required": false,
  "diagnostics": [],
  "diff": {
    "nodes": {"added": ["jp2"], "removed": [], "changed": []},
    "groups": {"added": [], "removed": [], "changed": ["proxy"]},
    "rules": {"before_count": 7, "after_count": 9},
    "providers": [{"name": "geosite", "content_changed": true}],
    "dns_ip_reclassification": true,
    "host": {"changed": false},
    "overrides": {"invalidated": []}
  }
}
~~~

候选固定根 YAML、本地 provider、token/节点秘密文件与远端 provider 的实际字节版本；解析、编译和预览基于这些相同字节。source_sha256 只覆盖根 YAML；candidate_digest 是服务端对规范依赖清单和秘密版本计算的不可公开拆解摘要，不返回每个秘密的 hash。

本地文件读入前后检查元数据和内容一致性；持续变化时报 source_changed。各文件可按顺序读，提交前再全量复核，不能宣称磁盘有跨文件原子快照。远端内容在准备时固定；提交不再下载。

未提交候选的秘密只保存在受保护内存/必要的受保护 staging 资源中，不写入审计或公开 DTO。候选默认有效 10 分钟、仅本实例有效，每 principal 最多 4 个、全局有字节预算；过期清理预建资源。提交时原子绑定一个 operation，其他 operation 提交同候选返回 409 candidate_consumed；用原 Idempotency-Key 重试取得原结果。错误配置不生成可提交 ID。

诊断包含 phase、code、message、source、line、column、path、severity；line/column 为 1-based，语义错误无法定位时 null。source 指受控显示路径，不回显密钥行。错误例：

~~~json
{
  "code": "config_invalid",
  "message": "configuration validation failed",
  "http_status": 422,
  "details": {
    "diagnostics": [
      {"phase": "semantic", "code": "group_cycle", "message": "group cycle detected",
       "source": "config.yaml", "line": null, "column": null, "path": "groups.proxy", "severity": "error"}
    ]
  }
}
~~~

接口地址、LAN 地址、routing mark/table、数据库路径、监听端口等不能热改的字段列入 restart_fields，restart_required=true。可以成功生成供审阅的候选，但 reload 返回 422 restart_required，不提交可热更新的那一半。

### 7.3 POST /config/reload

~~~http
POST /api/v1/config/reload?wait=30
Idempotency-Key: reload-cand-2e98
Content-Type: application/json

{"candidate_id":"cand_2e98","expected_generation":42}
~~~

提交顺序：

1. 查候选的 owner/实例/有效期；不允许跨 principal 提交别人的候选。
2. expected_generation 必须等于候选 base_generation，也必须等于当前 generation，否则 409。
3. 复核根文件与所有本地依赖仍等于候选；改变返回 409 source_changed，缺失/不可读给具体脱敏原因。
4. 在提交临界区外检查结构字段、能力并预留资源；将恢复所需完整输入字节（包括受保护秘密）存入 owner-only 的持久 staging，fsync 内容/目录。摘要不能代替恢复所需输入。
5. 在临界区外取得所需 resource gate，多资源采用固定顺序；禁止持提交锁等待 gate、复制 staging 或执行耗时外部命令。
6. 进入短提交临界区，重新复核 generation、候选 owner/状态/有效期和控制域栅栏，原子绑定候选到本 operation；no-op 也消费候选。读取最新已生效 override，校验成员，持久保存固定目标 generation、staging 校验信息和提交计划。
7. 按发布协议切换内核状态、监听资源和运行时；确认完成后标记结果和 outbox ready，再释放 gate。响应列明实际发布版本，清理不再引用的 staging。

DHCP 配置变更先由各 LAN actor 准备。全部准备成功且路由写入完成后才激活。如果路由写入失败但恢复成功，错误会列出恢复结果，以及候选短暂可见期间仍需核对的连接和 DNS 回包。

若发布计划包含较长宿主步骤，以配置提交 reservation 阻止另一个配置提交，持有 resource gate 执行该步骤时释放短提交锁，仍允许不冲突的 selection。最终发布前再次在短临界区重查并合并最新已生效 override；不得套用长步骤之前冻结的选择。任何失败按第 3 节留下明确的栅栏和恢复状态。

result：

~~~json
{
  "changed": true,
  "generation": {"from": 42, "to": 43},
  "control_revision": "108",
  "candidate_digest": "candhash_7ab4",
  "overrides": {"preserved": ["proxy"], "invalidated": []},
  "draining_groups": [],
  "change_ids": ["1089"]
}
~~~

内容和全部依赖都相同时 changed=false，不增加 generation。health、累计计数和 override 的变化不算文件配置 changed。提交时保留仍有效的 API override，不能把 validate 时读到的旧选择写回来。

复核发现外部文件变化就拒绝；最后一次复核之后再发生变化只触发下一次准备，当前仍发布冻结候选，不承诺磁盘具有跨文件提交事务。SIGHUP/inotify 无需管理员先 validate，但内部也先生成相同候选，再 CAS 提交。任何来源都不能走绕过协调器的第二条更新路径。

## 8. 代理组、选择与节点

### 8.1 GET /groups、GET /groups/{name}

查询参数 status=active|draining（默认 active）、type、name 精确。一个组的字段：

~~~json
{
  "name": "proxy",
  "config_generation": 42,
  "type": "select",
  "members": ["auto", "hk1", "jp1", "DIRECT", "REJECT"],
  "default": "auto",
  "selected": "hk1",
  "selected_source": "api",
  "selection_revision": "107",
  "status": "active",
  "drain_deadline": null,
  "listen_port": 20001,
  "resolution": {
    "status": "determined",
    "node": "hk1",
    "target": {"type": "node", "name": "hk1"},
    "trace": [{"group": "proxy", "type": "select", "member": "hk1"}]
  },
  "proxy_sessions_open": 128,
  "flow_observations": {"count": 141, "approximate": true}
}
~~~

同名组在不同 generation 可能有不同定义/端口；draining 记录保留其 generation，可同时出现旧/新版本。单个 /groups/{name} 缺省取当前 active；查询 generation=N 可读保留的旧版本。

auto/fallback 另含当前 member、probe URL（脱敏）、interval_ms、tolerance_ms、available_members；lb 含 strategy 和 available_members。没有单一实际节点的 lb 不能返回一个虚假的 resolved_node。

resolution 与第 9 节 node_preview 使用同一语义：select 链到固定节点可 determined；select → lb 要继续展开；round-robin 或缺 client_ip 的哈希返回 indeterminate 和候选。不推进轮询，健康状态仅为本次采样。

所有组类型都可以将内置 `DIRECT`（直连）和 `REJECT`（拒绝）作为成员，也支持通过子组间接选择；名称区分大小写，无需在 nodes 中定义。解析到内置动作时，`resolution.status=not_applicable`、`node=null`，`target` 分别为 `{"type":"direct","name":"DIRECT"}` 或 `{"type":"reject","name":"REJECT"}`。这表示已确定直连或拒绝，不是节点不可用。负载均衡的 candidates 也可能包含这两个内置成员。

DIRECT 通过实际直连 HTTP/HTTPS 探测参与健康与延迟选择；REJECT 是终止动作，不探测，不伪造可用率或零延迟。auto 将 REJECT 作为所有传输出口不可用时的最后选项；fallback 按成员顺序，前面的 REJECT 会立即终止选择；lb 把 REJECT 当作有意拒绝一部分新连接的候选。

### 8.2 PUT /groups/{name}/selection

~~~json
{"member":"jp1","expected_generation":42,"expected_selection_revision":"107"}
~~~

条件字段必填；只允许 active select。member 可是当前合法子组、节点或已列入 members 的 `DIRECT` / `REJECT`，不允许 draining 目标。版本不符为 409；成员不存在为 404；非 select 为 409 group_not_selectable。内置成员同样支持持久选择、重启恢复和恢复配置默认。

先 SQLite 持久写 override 和不可发布审计/outbox，再发布内存选择，确认后完成 operation 并释放事件。result 含 group、selected、selected_source、selection_revision、config_generation、control_revision、change_ids。member 与已有显式 override 相同时不增加 revision；即使等于配置 default，首次显式 PUT 仍建立 override，来源为 api。

优先级严格为有效 API override → 配置 default。select.default 本来就是必填合法成员，不引入隐含的“首个可用节点”回退。选中成员 down 时保留显式选择并报告不可用，不擅自切到其他成员；auto/fallback 的切换由各自规则决定。

### 8.3 DELETE /groups/{name}/selection

同一路径保留；DELETE 的条件放在 query，避免依赖 DELETE body：

~~~http
DELETE /api/v1/groups/proxy/selection?expected_generation=42&expected_selection_revision=108
~~~

删除 SQLite override，立即以当前 default 计算选择。无 override 且条件匹配时是 no-op。result 格式同 PUT。default 修改不覆盖有效 override；成员被删、组被删或从 select 改成其他类型时，成功配置提交在同一持久计划中清掉失效 override，并审计原因。

选择变化只影响新 session；旧 session 保持实际 node 和原定义。恢复 default 同样不迁移旧连接。

### 8.4 GET /nodes、GET /nodes/{name}

过滤 status=active|draining（默认 active）、up=true|false；up=null 表示未知，另用 health=unknown 查询。节点包含 name、config_generation、definition_id、type、server、port、cipher、health、used_by、proxy_sessions_open、payload_from/to_client_total。不返回密钥。

`/nodes` 只包含实际配置的 Shadowsocks 节点；DIRECT / REJECT 是内置动作，不会伪装成节点条目。

health 含 up、latency_ms、last_checked_at、consecutive_failures、next_check_at、error。definition_id 是服务端分配的不透明身份，不公开包含秘密的裸定义 hash。draining 节点由仍持有的 session 定义保留，不用同名新节点定义解释旧连接。GET 单节点也支持 generation=N。

### 8.5 POST /groups/{name}/healthcheck、POST /nodes/{name}/healthcheck

body 为 {"expected_generation":42}。组测速对展开后去重的代理节点及 DIRECT 各探测一次，REJECT 不探测；只有 REJECT 的组合法返回空 checks。探测使用配置的 URL/超时，不接受客户端任意 URL。记录开始时的 generation 和出口定义。`/nodes/{name}/healthcheck` 仍只允许真实配置节点；探测 DIRECT 应通过包含它的组进行。

result：

~~~json
{
  "config_generation": 42,
  "checks": [
    {"node": "jp1", "target": {"type":"node","name":"jp1"},
     "definition_id": "ndef_b64e", "up": true, "latency_ms": 92,
     "applied": true, "reason": null, "error": null},
    {"node": null, "target": {"type":"direct","name":"DIRECT"},
     "definition_id": "builtin:DIRECT", "up": true, "latency_ms": 18,
     "applied": true, "reason": null, "error": null}
  ]
}
~~~

网络探测失败是有效结果 up=false，operation 仍可 succeeded；调度/持久化失败才 failed。结束时配置变更或定义替换，旧结果 applied=false、reason=stale_generation，不能修改当前健康状态。自动测速同样检查定义；不将主动探测的 payload 算作客户端代理流量。

## 9. 规则、统计归属与预览

### 9.1 GET /rules

参数 generation=N 默认当前，可查询保留的旧 generation；target 精确筛选。index 从 0 开始。规则身份是 (config_generation,index)，其文字、target、provider 版本在该 generation 内不可变。

~~~json
{
  "config_generation": 42,
  "counter_epoch": "ctr_inst_8be41a",
  "dataplane_scope": "lan_ingress",
  "items": [
    {
      "index": 6,
      "text": "MATCH,proxy",
      "kind": "final",
      "target": {"type": "group", "name": "proxy"},
      "counters": {
        "dataplane_packets_total": "40182",
        "dataplane_l3_bytes_total": "5129384756",
        "flow_observations_created_total": "816",
        "proxy_sessions_created_total": "771",
        "proxy_sessions_closed_total": "643",
        "proxy_sessions_open": 128,
        "dns_decisions_total": "240",
        "proxy_payload_from_client_total": "251932881",
        "proxy_payload_to_client_total": "4019283741"
      }
    }
  ],
  "next_cursor": null,
  "total": 1
}
~~~

统计定义：

| 字段 | 统计点与含义 |
|---|---|
| dataplane_packets_total | LAN ingress 上经过分流并可归属该规则的 IP 包，包含重传 |
| dataplane_l3_bytes_total | 同批包的 IP total length，不含二层头；单向 |
| flow_observations_created_total | 新建 FLOW 观察的次数，LRU 淘汰再观察可能重复 |
| proxy_sessions_created/closed_total | registry 第一次创建/关闭 TCP session 或 UDP association 的次数 |
| proxy_sessions_open | registry 中 connecting、active、terminating 记录数 |
| proxy_payload_from_client_total | 代理从客户端实际读入的 TCP 明文/UDP payload 字节 |
| proxy_payload_to_client_total | 代理实际交付给客户端的明文/payload 字节 |
| dns_decisions_total | 客户端 DNS 查询的 A 记录判定次数，一次查询可有多个 A；缓存命中重新判定也算 |

DNS 查询次数另由 dns.queries_total 计，不与 A 记录决策数混用。域名判定发生但暂无 IP 包时，dataplane 包/字节为测得的 "0"；未实现/无法归属的指标为 null，附 unavailable_reason，不用 null 表示“还没连接”。

STATS key 必须包含 generation 和 rule_index，必要时还有 target 编码。旧 FLOW/session 一直累加到创建时的规则，reload 不清空旧 key 再把旧包写到同下标新规则。读取多 CPU 计数是采样，不保证瞬时一致。

FLOW 因淘汰恢复时，若无法恢复原 generation/rule_index，记录 attribution=unattributed，计入独立未归属计数；不得猜成当前规则。socket/session registry 应保存原归属以尽量恢复。

历史规则元数据和归属 key 至少保留到所有可引用它们的 FLOW/session 结束，之后保留 24 小时再回收。配置每分钟最多提交 6 次，历史空间有预算；预算不足时拒绝新的配置提交，不回收仍在引用的 key。计数器随 daemon 的 counter_epoch 重置，不宣称跨重启累计；保留的规则元数据不等于保留了上次进程的累计数。轻量规则/target 名字另存 SQLite，重启后仍可解释旧 generation；完整引用扫描证明无引用后才开始 24 小时回收计时，同一 boot 使用 boottime，跨 boot 保守重新计时。当前历史快照预算为 512 MiB，轻量归档预算为 64 MiB（最多 16,384 代，单代最多 8 MiB），不以淘汰仍受保护的资料腾出空间。

本 API 不使用含糊的 hits 或 bytes 字段。数据面字节和代理 payload 是不同测量，不能相加；缓存观察数不能叫完整连接数。Prometheus 使用同一口径。

### 9.2 GET /rules/match

参数：

| 参数 | 含义 |
|---|---|
| domain | 待匹配域名，可与 ip 同时给出 |
| ip | 目的 IPv4 |
| client_ip | 一致性哈希的客户端 IPv4；多 LAN 包预览也用其网段推断入口 LAN |
| protocol、dst_port | tcp/udp 与目的端口，用于数据面例外预览 |
| resolve | 默认 false；true 仅允许 domain、要求 admin，不同时给 ip |

至少给 domain 或 ip。解析超时总预算 5 秒，A 记录最多 32 项并报告 truncated。所有分支持有同一配置/选择快照，返回 config_generation、control_revision、input、match_status、matched、target、trace、node_preview。

模式严格区分：

1. domain+ip：按完整有序域名/IP 规则，即 DNS 路径 A，返回该 A 记录的规则判定。它解释域名与 IP 的策略，不保证目前 DNS_IP 已发布此项。
2. 仅 domain、resolve=false：不把缺失的 IP 条件当不匹配。若较早 IP 规则可能影响结果，返回 match_status=incomplete、missing_inputs=["ip"]、blocking_rules。一个更早且确定命中的域名规则可返回 determined；未解析时不能把后面的 MATCH 称作最终赢家。
3. 仅 domain、resolve=true：使用独立临时 DNS 解析器和捕获的 DNS 策略，对每个 A 单独执行模式 1。真实发包，但不写正式缓存、DNS_IP、FLOW、健康、业务计数或 RR 位置。
4. 仅 ip：返回当前 DNS_IP（含 TTL/归属）、CIDR 与默认项，并按核心路径 B 展示新流的查找结果。过期映射不可参与有效判定。

ip 模式若给 protocol/dst_port，按当前核心顺序预览：入口 LAN 网关的 TCP/UDP 53 交 DNS listener（包括实际监听端口非 53）；其余目的为已配置 LAN 网段的包直连，网关非 DNS 为 `pass_gateway_lan`，普通 LAN 目的为 `pass_lan_route`；外部 TCP/UDP 53 劫持，再进行普通目标判定。多 LAN 的网关 53 需要 `client_ip` 判断入口 LAN；缺少或无法归属时返回 `incomplete`、`target: null`、`post_decision_action: undetermined`，并提示缺少客户端上下文，不猜测 DNS 归属。其他 LAN 内设备的 53 流量保持直连。仅代理目标的 UDP/443 受 QUIC 禁用策略影响，DIRECT UDP/443 仍直连。effective_source 可为 packet_exception，并给 post_decision_action。未给完整包字段时 scope=rule_lookup，不声称已经模拟分片、DHCP bootstrap 等全部包处理；该接口永远不模拟一个既有 FLOW 的固定目标。

node_preview 与规则 matched 分开：

~~~json
{
  "input": {"domain": "example.org", "ip": "203.0.113.10", "client_ip": null},
  "config_generation": 42,
  "control_revision": "107",
  "scope": "ordered_rule_decision",
  "match_status": "determined",
  "matched": {"index": 6, "text": "MATCH,proxy"},
  "target": {"type": "group", "name": "proxy"},
  "trace": [
    {"group": "proxy", "type": "select", "member": "balanced"},
    {"group": "balanced", "type": "lb", "strategy": "round-robin"}
  ],
  "node_preview": {
    "status": "indeterminate",
    "node": null,
    "target": null,
    "candidates": ["hk1", "jp1"],
    "missing_inputs": [],
    "reason": "round_robin_depends_on_future_sessions"
  }
}
~~~

固定节点、select/auto/fallback 在捕获的状态下可得到单节点时为 determined；只承诺本次快照，不承诺未来连接。consistent-hashing 有 client_ip 才可按核心算法确定；缺失返回 indeterminate。round-robin 只给可用候选，不推进游标。空可用集合为 unavailable。DIRECT/REJECT 的 node_preview 为 not_applicable，`node=null`，`target` 明确给出 direct/reject 的类型和名称；经策略组解析到内置动作也使用相同表示。indeterminate/unavailable 的 target 为 null，不能声称已经选定出口。

临时解析本身经过需要选节点的 RR 组时，诊断只能用独立的临时选择状态，返回实际用于该诊断的节点，并明确不代表未来客户端选择。它不得借用会推进正式 RR 的 connect 方法。

DNS 诊断的 `transport_attempts[].error_code` 可能为 `node_selection_failed`、`transport_failed`、`diagnostic_cancelled` 或 `target_rejected`。最后一种表示 DNS 出口策略组解析到了 REJECT，本次查询被主动拒绝，并非网络不可达；不向其他地址直接泄漏该查询。DIRECT 不计入 used_nodes，也不返回虚构的 SS 节点名。

## 10. Rule provider

### 10.1 GET /rule-providers

每项包含 name、type、behavior（适用时）、source.kind=file|url、脱敏 path/url、via、loaded_sha256、loaded_at、last_attempt_at、next_update_at、interval_ms、entries、size_bytes、status、last_error。

status 为 ok、stale（尝试失败，仍使用上次有效内容）、failed（没有有效内容）。loaded 与 last_attempt 分开，失败不能把下载时间写成已应用时间。公开内容的 loaded_sha256 可以返回；source 凭据不能返回。本地文件是否改变通过 dependency_changed 报告，不由 GET 自动应用。

### 10.2 POST /rule-providers/{name}/update

body 为 {"expected_generation":42}；只适用于当前远程 provider，本地 provider 返回 422 invalid_argument，要求修改文件后 validate/reload。

从当前生效配置准备候选，不顺便读取并应用磁盘的未提交 YAML。下载和验证放在准备阶段；保留旧的正式缓存，成功提交后原子发布新缓存版本和 generation。失败不覆盖有效缓存。

result 含 changed、generation.from/to、providers[]、change_ids。每个 provider 项含 name、status=unchanged|updated|failed、before/after 的内容 hash、error。内容不变不增加 generation；选项/override 不被覆盖。

### 10.3 POST /rule-providers/update

同一 body 更新当前全部远程 provider，准备结束只提交一次。采用全有或全无的有效内容更新：任何下载/解析失败则 operation.failed，所有 loaded 版本保持旧值，各项 status 区分 prepared、failed、not_applied。不能让“更新全部”悄悄只应用成功的一部分。

准备完成后 generation 冲突则失败，候选不直接应用到新规则。后台可在最新快照重新准备；API 不自动重放改变基准的操作。失败尝试时间/错误可更新运维状态和审计，但不计为配置发布。

## 11. 连接观察与代理终止

### 11.1 两种身份

| kind | 来源 | ID | 可终止 |
|---|---|---|---|
| proxy_session | 权威 session registry | 本实例内不复用的 opaque session ID | 按协议和 capability |
| flow_observation | BPF FLOW 缓存，主要展示 DIRECT/REJECT 或尚未关联的项 | observation ID，不当作 session ID | false |

registry 的 session 不随 FLOW LRU 淘汰消失。ID 绑定 instance 和 incarnation，不能由五元组拼接。数据面 FLOW 和异步任务必须携带不可复用 cookie，清理、取消、回调都核对 incarnation。

仅用户态“先读 map、后删 key”不能提供原子比较：新 SYN 可能在两步之间写入。核心必须实现与新流创建共享的原子所有权/条件替换协议。

### 11.2 GET /flows

过滤：kind、protocol=tcp|udp、client_ip、destination_ip、target、node、config_generation、stale=true|false（相对本次当前 generation）、state。target 为创建时目标组；node 为实际叶节点，不把嵌套组名冒充节点。

~~~json
{
  "items": [
    {
      "id": "sess_inst8be41a_312",
      "kind": "proxy_session",
      "protocol": "tcp",
      "client": {"ip": "10.88.0.123", "port": 51522},
      "destination": {"ip": "203.0.113.10", "port": 443},
      "state": "active",
      "created_at": "2026-10-13T03:30:00Z",
      "last_activity_at": "2026-10-13T03:45:00Z",
      "config_generation": 41,
      "rule": {"index": 6, "text": "MATCH,proxy"},
      "target": {"type": "group", "name": "proxy"},
      "node": "hk1",
      "node_definition_id": "ndef_7a12",
      "domain": "example.org",
      "domain_source": "dns_ip_at_creation",
      "attribution": "known",
      "payload_from_client_total": "18127",
      "payload_to_client_total": "893002",
      "stale_generation": true,
      "flow_cache_present": false,
      "can_terminate": false,
      "termination_unavailable_reason": "continuous_tcp_guard_not_enabled"
    }
  ],
  "next_cursor": null,
  "total": 1
}
~~~

domain 是创建时关联，未知为 null；不随最新共享 CDN 映射倒改历史。generation、rule、node 等固定到原定义。恢复无法证明的规则归属为 null + unattributed，不能返回当前规则。

状态为 connecting → active → terminating → closed，也可连接失败直接 closed。GET 缺省返回未 closed 的 session；state=closed 可查最近 60 秒的关闭记录，不承诺从 registry 查询长历史。

observation 的 state=observed，不宣称 TCP ESTABLISHED。携带 first_observed_at、last_observed_at、cache_expires_at、attribution、can_terminate=false；时间和缓存数量只能反映观察。两种记录按 cookie 关联并去重；已关联 session 不再重复展示成 observation。

### 11.3 DELETE /flows/{id}

无需 body，ID 本身唯一定位 session。DIRECT/REJECT 返回 422 cannot_terminate_direct；其他 observation 返回 422 cannot_terminate_observation。前一次进程的 session ID 返回 410 session_instance_expired；本实例未知 ID 为 404。recent closed 记录返回 already_closed=true。

result 含 id、protocol、state=closed、already_closed、guard_installed（TCP）、change_ids。operation.succeeded 表示服务端取消和保护已完成，不保证客户端立即收到 RST，也不保证远端已经忘记该 TCP。

TCP 的必要顺序：

1. 先核对 session incarnation，并预留非 LRU 终止 guard 的容量；失败 503，尚不关闭资源。
2. 原子将旧 session/guard 置 TERMINATING。保护优先于普通 FLOW/socket 恢复；此阶段该五元组全部被拦，含 SYN。
3. 停止接收新数据，取消自身任务，清空自身队列，关闭自身上游与客户端 socket，向客户端尝试 RST。
4. 带 cookie 条件清理旧 FLOW、session 关联和回调；迟到清理不能删除已复用的新项。
5. 确认旧 owner 已关闭，将 guard 置 CLOSED。旧非 SYN 继续 DROP；只有 SYN=1、ACK=0、FIN=0、RST=0 的新建连接尝试可在活跃核心中原子替换旧保护并按当前配置判定；合法 ECN SYN 标志可保留。

guard 独立于 FLOW LRU、配置 generation 与计数重置，不设到期后自动放行的 TTL，不按容量淘汰。容量为 65,536；满时拒绝新 TCP 终止，报告占用供管理者规划容量。删除组超过 group-drain-max 的强制排空也必须先取得保护；容量不足、扫描不完整或 owner 关闭未确认时延后排空，保留 listener/组号。

**连续保护是发布门槛。** 同一内核启动周期内，成功终止的 guard 在 daemon 崩溃、重启、正常停服务和程序升级的间隙继续生效。实现使用独立 pin 的非 LRU map 与最小保护 hook，先复用保护再恢复普通 classifier；只 pin map、重启时重建或只依赖会过期的 conntrack mark 均不足。保护 hook 在 daemon 不在线时不自行清除 CLOSED guard。运行需要在 /sys/fs/bpf 挂载 bpffs；同 netns 使用独立 pin 目录。不兼容的 pinned map schema 拒绝启动，需要先完成保护迁移，不自动清空旧保护。整机重启的恢复属于部署边界，本版不声称跨内核重启保持这些 session。

现有实现单独管理持续保护 hook：普通 classifier 不 pin，停机时卸载；最小保护 hook 与 map 保持 pin，不让已死代理 session 因保留完整旧 classifier 而继续路由。已有未标记 DIRECT 的非 SYN 恢复路径保留，不把所有未知 TCP 改成 DROP。

恢复时核对旧 instance/owner：确认旧 socket 与任务已不存在后，按 cookie 将遗留 TERMINATING 置 CLOSED，保留旧非 SYN 保护，不清空 map；不得改动已经由新 owner 接管的项。guard 已存在而 operation 状态不明时先保证保护，再将操作核对为 completed 或 interrupted。

运行环境无法确认持续保护和原子 incarnation 时，capabilities.terminate_tcp=false，接口返回 501 feature_unavailable。禁止先返回成功，再将“下次重启可能直连”作为隐含例外。已存在的保护不能因 capability 临时关闭而被清空。

UDP 终止取消指定 association 的任务、队列和回调，并用同一原子 incarnation 协议条件失效旧 FLOW，之后的新包才能按当前规则建立新观察/association；保留共享透明监听和回复 socket。异步结果带 cookie，旧结果一律丢弃。没有 SYN，下一数据报可建立新 association 并重新匹配；无法分辨迟到旧数据报和新请求，不承诺封禁该五元组。

### 11.4 POST /flows/terminate

filter 模式与 IDs 模式互斥。filter 模式必填 dry_run、expected_generation、max_sessions；IDs 模式必填 dry_run、ids，不接受 filter/max_sessions/expected_generation，也允许只预览这些固定 ID。两者都使用 operation。

~~~json
{
  "dry_run": true,
  "expected_generation": 42,
  "filter": {"target": "proxy", "protocol": "tcp", "stale": true},
  "max_sessions": 100
}
~~~

~~~json
{"dry_run":false,"ids":["sess_inst8be41a_312","sess_inst8be41a_313"]}
~~~

空过滤还必须 all=true（仅 filter 模式支持）。filter 的实际提交可 dry_run=false，但在接受前重查 expected_generation，并在 registry 协调范围内冻结匹配 IDs；max_sessions 范围 1–1000，超出上限报 422，不终止任意前 N 个。预览 result 返回匹配 IDs 和 blocked 项；管理面板推荐以返回的 IDs 明确提交，不能使用翻页 cursor 当终止条件。

不持续追杀执行期间新建的 session。批量 TCP 先预留该批 guard 容量，能力/容量不足则全批不执行。执行时各 ID 已自然关闭、无权限能力或实例变化分别记结果；允许自然竞态造成 partial。UDP/TCP 的每项结果独立，不能关闭共享 UDP socket 来实现批量清理。

result：

~~~json
{
  "dry_run": false,
  "partial": false,
  "matched": 2,
  "terminated": 1,
  "already_closed": 1,
  "items": [
    {"id": "sess_inst8be41a_312", "status": "terminated", "error": null},
    {"id": "sess_inst8be41a_313", "status": "already_closed", "error": null}
  ],
  "change_ids": ["1092"]
}
~~~

## 12. DNS

### 12.1 GET /dns/mappings

查看 DNS_IP 与其关联元数据，过滤 ip 精确、domain 标签后缀、target、conflict=true|false。每项含 ip、domain、target、rule.index/text、config_generation、published_at、expires_at、ttl_remaining_ms、conflict、previous、attribution。

~~~json
{
  "items": [
    {
      "ip": "203.0.113.10",
      "domain": "example.org",
      "target": {"type": "group", "name": "proxy"},
      "rule": {"index": 6, "text": "MATCH,proxy"},
      "config_generation": 42,
      "published_at": "2026-10-13T03:40:00Z",
      "expires_at": "2026-10-13T03:50:00Z",
      "ttl_remaining_ms": 540000,
      "conflict": true,
      "previous": {
        "domain": "direct.example.net",
        "target": {"type": "direct"},
        "observed_at": "2026-10-13T03:39:00Z"
      },
      "attribution": "known"
    }
  ],
  "next_cursor": null,
  "total": 1
}
~~~

conflict 表示当前有效 TTL 窗口内发生过不同 domain 且不同 target 的覆盖；previous 只保存最近一次冲突，不是全历史。字段在 TTL 到期后清理，conflicts_total 为累计值。用户态关联和 map 同步维护；map 条目缺少对应元数据时字段为 null、attribution=unattributed。

这是“最近一次解析”的解释，不证明实际连接有该域名；已有 FLOW 的固定判定不被新映射改写。新 generation 重判仍用新的 generation/rule 元数据。过期映射默认不列出，不能参与 match 有效判定。

### 12.2 GET /dns/cache

domain 为标签后缀过滤，type 精确，upstream 精确。每项含 domain、type、upstream、answers、cached_at、expires_at、ttl_remaining_ms。DNS key 的 qtype/class 与传输策略需要保留，不把同域名全部条目合成一条。

热重载改变 DNS 上游、选择策略或相关规则集时，会切换解析版本并清空应答缓存。旧版本尚在等待的查询收到 SERVFAIL，客户端可以用新策略重试。已有 DNS_IP 映射继续按其原有期限维护。纯转发规则变更复用应答缓存，按新规则重判映射。

### 12.3 DELETE /dns/cache

domain 参数是精确规范域名；没有 domain 表示全清，必须另带 all=true。type 可选，只清该域名相应 qtype。result 为 removed（本操作清掉的条目数）和 scope。

只清正式响应缓存，不清 DNS_IP，不删 FLOW，不取消其他查询。清理有线性化的 cache revision：清理之前已开始的查询可以向等待客户端正常回包，但不能在完成后把旧 response 再写回被清的缓存；清理后开始的查询可重新填充。这些客户端回包仍按正常路径更新 DNS_IP。

没有自动“顺便重新解析所有域名”。需要重新解析的下一次客户端查询按当前策略执行。

### 12.4 GET /dns/upstreams

按配置顺序列出 name、via、servers。每台 server 含 address、up（未知为 null）、last_response_at、latency_ms、queries_total、timeouts_total、failures_total 和 counter_epoch。queries_total 是实际发往这台 server 的尝试次数，重试会计数，不等于客户端请求数。

健康来自正常响应/失败的观测；GET 不主动探测。不回显地址中秘密，不把上游的代理 DNS 字节重复算入客户端 payload。

## 13. DHCP 租约与撤销

### 13.1 GET /dhcp/leases

新增可选过滤 `lan=<稳定LAN名称>`，例如 `?lan=office`。不传则聚合当前配置中全部 LAN，每行含 `lan_id`；同一 MAC 在不同 LAN 的记录独立。响应始终含 `pools` 数组，每项为该 LAN 的池统计并带 `lan_id`。选定一个 LAN 或只有一个 LAN 时，旧字段 `pool` 保留该对象；多个 LAN 聚合时 `pool: null`。冻结分页和 10,000 行预算覆盖所有 LAN 合计，截断仍通过 scan metadata 报告。

过滤 mac、ip 精确，kind=lease|reservation|guard。缺省返回所有三类；同 IP 上配置 reservation 与实际 lease 可以并存，身份与 kind 分开。snapshot 固定持久状态，时长字段按其采集时间计算。

~~~json
{
  "pool": {
    "lan_id": "default",
    "start": "10.88.0.100",
    "end": "10.88.0.250",
    "size": 151,
    "active_dynamic": 36,
    "active_static_in_pool": 0,
    "offers": 1,
    "held_by_guards": 1,
    "reserved_in_pool": 2,
    "unavailable_unique_ips": 40
  },
  "items": [
    {
      "kind": "lease",
      "lan_id": "default",
      "lease_id": "lease_c23a",
      "mac": "12:22:33:44:55:66",
      "ip": "10.88.0.123",
      "hostname": "phone",
      "static_binding": false,
      "granted_at": "2026-10-13T01:02:44Z",
      "expires_at": "2026-10-13T13:02:44Z",
      "can_revoke": true
    },
    {
      "kind": "reservation",
      "lan_id": "default",
      "mac": "aa:bb:cc:dd:ee:ff",
      "ip": "10.88.0.10",
      "lease_id": null,
      "expires_at": null,
      "can_revoke": false
    }
  ],
  "next_cursor": null,
  "total": 2
}
~~~

static binding 是配置保留地址，不等于一个永不过期的 DHCP 租约。实际 ACK 无论静态/动态都有有限 expires_at；无客户端租约的 reservation 不计 active。pool 各分项可重叠，unavailable_unique_ips 按 IP 去重且只计池内，不能直接相加得到 used。

lease_id 在首次 grant 时生成并持久化，同一有效租约续期保持 ID；过期后重新 grant、Release 后再 grant、撤销后再 grant 产生新 ID。client identity 除 MAC 还需要匹配 DHCP client identifier；公开 DTO 可返回非秘密的 client_id 指纹。

### 13.2 DELETE /dhcp/leases/{mac}

~~~http
DELETE /api/v1/dhcp/leases/12:22:33:44:55:66?lan=default&expected_lease_id=lease_c23a
Idempotency-Key: revoke-lease-c23a
~~~

expected_lease_id 必填。当前 MAC 对应其他 lease、IP/identity 已变则 409 lease_conflict，不能撤销新租约。静态绑定的租约返回 409 lease_static；移除静态绑定需修改文件。

`lan` 为 `lans[].name`，区分大小写；多 LAN 必填，只有一个 LAN 时可以省略以兼容旧客户端。撤销、地址保护、operation intent 和恢复幂等均绑定 LAN 作用域，只影响指定 LAN。旧数据库数据统一迁移到 `default`；不会因新网段碰巧包含旧 IP 而自动认领。`GET /system` 的 `interfaces.lans` 展示全部 LAN，旧 `interfaces.lan` 仅单 LAN 时有值，多 LAN 时为 null；`GET /config` 同样提供完整 `lans`，旧 `lan`/`dhcp` 多 LAN 时为 null。

撤销步骤：

1. 在同一 DHCP owner 协调范围内重查 lease ID，冻结该租约最新 expires_at。
2. SQLite 同事务撤销 lease、写 address guard、operation 效果、审计/outbox。
3. 发布到内存分配器，拒绝针对原租约/IP 的 REQUEST 续租，按协议 NAK。
4. guard 对所有客户端禁止重新分配该 IP；配置 reload、新静态 reservation、重启恢复均不能绕过。

guard 的 hold_until 展示值 = 最新已承诺 expires_at + 60 秒；实际到期判定遵循下述时钟规则。guard 不因 daemon 重启消失。Release/Decline 不自动清除 API 撤销 guard。

协调范围覆盖重查、持久事务和内存发布全过程；grant/renew 的持久化与 ACK 发送也由同一 owner 串行。撤销前已发送或已形成发送意图的 ACK，其承诺期限必须先落盘并计入 guard；撤销后丢弃旧排队 ACK。启动完成 lease/guard 恢复前不开放分配和 ACK。

同一内核周期使用持久 boot_id + CLOCK_BOOTTIME 截止值执行 guard，到期判断不受 UTC 向前/向后跳变影响，包含休眠时间；hold_until 为对应展示值。跨内核重启要求可信 UTC；发现时间不可信时从恢复时起保守保留原 lease duration + 60 秒并报告 degraded，不能直接判定旧占用已过期。

客户端可重新 DISCOVER 获得另一地址；该新 grant 有新 lease ID。相同 Idempotency-Key 返回原结果；没有 key 但原撤销 guard 仍在且 ID 相同，可返回 already_revoked=true。旧 guard 结束后不存在的租约返回 404。

result：

~~~json
{
  "revoked": {
    "lease_id": "lease_c23a",
    "mac": "12:22:33:44:55:66",
    "ip": "10.88.0.123"
  },
  "already_revoked": false,
  "hold_until": "2026-10-13T13:03:44Z",
  "client_notified": false,
  "control_revision": "109",
  "change_ids": ["1093"]
}
~~~

撤销表示服务端不再承认租约，不能主动收回终端已经配置的 IP，也不是网络隔离。客户端在续租前仍可能使用旧地址，因此必须保留占用。

## 14. 汇总统计

### 14.1 GET /stats

dataplane 的 lan_ingress 范围指进入分流计数路径的数据包。DHCP、本机管理连接、53 端口劫持和持续保护 hook 提前丢弃的包不包含在这些计数中。l3_bytes_total 使用 IPv4 total length，不含二层头与填充。flow_observations_created_total 记录 FLOW 插入观察，LRU 淘汰后重新建立观察会再次计数，不能用它推算唯一连接数。

~~~json
{
  "counter_epoch": "ctr_inst_8be41a",
  "counter_since": "2026-10-13T01:02:03Z",
  "sample_started_at": "2026-10-13T03:45:00Z",
  "sample_completed_at": "2026-10-13T03:45:00.004Z",
  "proxy": {
    "sessions_open": {"tcp": 128, "udp": 36},
    "sessions_created_total": "816",
    "sessions_closed_total": "652",
    "stale_generation_sessions_open": 41,
    "payload_from_client_total": "251932881",
    "payload_to_client_total": "4019283741"
  },
  "flow_observations": {
    "cached_entries": 1832,
    "counted_at": "2026-10-13T03:44:30Z",
    "complete": true,
    "by_target": {"DIRECT": 1412, "proxy": 420},
    "approximate": true
  },
  "dataplane": {
    "scope": "lan_ingress",
    "packets_total": "193824",
    "l3_bytes_total": "6129384756",
    "unattributed_packets_total": "81"
  },
  "dns": {
    "queries_total": "225318",
    "cache_hits_total": "139697",
    "aaaa_suppressed_total": "80331",
    "decisions_total": "160214",
    "decision_overflow_total": "0",
    "decision_counts_complete": true,
    "mapping_conflicts_total": "42"
  },
  "dhcp": {"leases_active": 37, "revocation_guards": 1},
  "termination_guards": {"used": 12, "capacity": 65536}
}
~~~

session gauges 为 registry 的实际数量；FLOW 数是缓存观察，REJECT 条目也不代表活动连接。没有 DIRECT 双向连接跟踪时不提供“全网活动连接数”和“全网下载字节”的伪精确值。

DNS 业务总数按本 counter_epoch 累计；主动诊断和热更新重判不增加计数。规则决策按 generation、rule index 和 target 记录，最多保留 8192 个计数 key，无淘汰。已存在的 key 在容量满后仍持续精确累计；新 key 无法记录时增加 decision_overflow_total，并使 decision_counts_complete=false。此时未记录规则的计数显示 null，不能冒充零。

counter_epoch 变化后累计数不可直接求差。cache_hit_ratio 如需展示由同一 epoch 的两个计数计算，分母为零时 null。所有累计字段遵循十进制字符串；gauges 为有界整数。

/metrics 供长期趋势，与这些指标的统计点一致；避免将 session ID、域名、IP 或无限增长的历史 generation 全部作为 Prometheus label。API 可以展示历史规则明细，Prometheus 的历史 label 采用有界导出策略。

## 15. 审计日志

### 15.1 GET /changes

过滤 kind=config|selection|provider|node|host|flow|dns|dhcp|operation、actor、operation_id、since/until（UTC，since 包含、until 不包含）。固定第一次查询的高水位，再按持久 id 升序 keyset 分页，不被后续插入挤动。为该 60 秒快照 pin 所需保留区间；如果无法继续保留，返回 410 cursor_expired，不因清理旧行而无声少页。

~~~json
{
  "items": [
    {
      "id": "1093",
      "time": "2026-10-13T03:46:00Z",
      "kind": "dhcp",
      "action": "lease.revoked",
      "actor": "api:administrator",
      "credential_revision": "cred_9ad2",
      "request_id": "req_8ade",
      "operation_id": "op_01JXV5",
      "config_generation": 42,
      "control_revision": "109",
      "target": {"lease_id": "lease_c23a", "ip": "10.88.0.123"},
      "before": {"state": "active"},
      "after": {"state": "revoked", "hold_until": "2026-10-13T13:03:44Z"},
      "outcome": "applied",
      "error": null
    }
  ],
  "next_cursor": null,
  "total": 1
}
~~~

记录系统启动/退出的宿主修改、漂移翻转、reconcile、配置准备/提交结果、provider 尝试、显式选择与自动切换、节点健康翻转、终止汇总、DNS 清理、租约撤销、操作失败/恢复。只读 GET 和每次正常 DNS/数据包不写控制审计；访问日志另处理。

before/after 只包含理解变更所需字段，不保存完整秘密配置。批量终止可记录聚合和固定 ID 列表，不把客户端 payload 存入数据库。MAC/IP/domain 等管理数据按 token 权限访问。

日志、operation 终态、幂等索引和事件最长保留 90 天，受审计容量配额约束，空间不足会提前裁剪已完成历史，以分批清理避免长事务；未解决的意图/outbox 不删除，分页与回放的短期 pin 可延迟其区间的清理。SQLite 故障时不执行依赖持久审计的管理写操作；已有数据面继续运行并报告 storage 降级。审计不是普通 debug 日志轮转文件。

## 16. SSE 与恢复

### 16.1 GET /events

~~~http
GET /api/v1/events?types=node,selection,config,host
Authorization: Bearer <token>
Accept: text/event-stream
Last-Event-ID: events_a714:1093
~~~

types 为事件家族逗号列表；缺省全部，未知值 400。持久事件 ID 为 <event_epoch>:<decimal_id>。event_epoch 是此审计数据库初始化时生成的持久随机标识，不随 daemon 重启变化；换数据库/恢复不兼容备份时换 epoch，避免同序号冒充同事件。

控制事件由审计/outbox 产生，event 的 decimal_id 使用同一持久 change ID。序号可有间隙，不等于事件条数。一个 action 可有多条审计，每个可发布项自己有固定 ID，不能给不同事件复用同 ID。

~~~text
id: events_a714:1093
event: dhcp.lease_revoked
data: {"change_id":"1093","operation_id":"op_01JXV5","config_generation":42,"control_revision":"109","lease_id":"lease_c23a","time":"2026-10-13T03:46:00Z"}

event: heartbeat
data: {}

~~~

| 家族 | 主要事件 |
|---|---|
| config | config.reloaded、config.reload_failed |
| provider | rule_provider.updated、rule_provider.failed |
| selection | selection.changed、group.switched |
| node | node.up、node.down |
| host | host.drift、host.reconciled |
| flow | flow.terminated（操作汇总，不为每个自然关闭持久化） |
| dns | dns.cache_cleared |
| dhcp | dhcp.lease_revoked |
| operation | operation.finished |

group.switched 在本版也持久化并可回放。heartbeat、stream.ready、stream.checkpoint、resync-required 为传输控制消息，非审计业务事件。stats 实时采样不塞进持久控制事件；客户端定期 GET /stats。

### 16.2 水位与补发

只发布 runtime 已确认生效或失败已确认的 outbox 项。通知不早于其可读状态；不能先通知选择变化，再让随后的 GET 无提示地读到旧选择。

数据库持久保存 published_frontier 和 pruned_through。每个审计/outbox 序号为 pending、ready 或 suppressed（无需发布/已解决）；前沿只能跨过连续已解决前缀，不用 MAX(ready ID) 推算。1093 待确认、1094 已 ready 时不能先发布 1094 或把 checkpoint 推到 1094。清理前沿同样不能用剩余表的 MIN/MAX 推算，序号有空洞且清理后表可能为空。

连接建立的顺序：

1. 在与发布/清理协调的范围内检查 epoch/保留前沿，注册实时缓冲、捕获连续 published_frontier 为 W，并固定回放读快照或 pin 所需区间。
2. 有 Last-Event-ID 则回放 (last,W] 中符合 types 的事件，按 ID 升序。
3. 回放完成后发送 stream.ready，id 为完整 <event_epoch>:W，含 event_epoch 和 W；这也确认未匹配 types 的序号已跨过。
4. 再发送已缓冲的 >W 事件，去重后转入实时发送。实时亦按全局序号有序。

没有 Last-Event-ID 时不回放历史，先 stream.ready 再发送 >W。客户端先订阅、缓冲事件、加载资源，再用事件提示刷新；不以 SSE payload 代替读取资源的最终权威状态。

每 15 秒 heartbeat。若仅产生被过滤的事件，可发 stream.checkpoint（id 为 <event_epoch>:最近已跨过的全局水位），避免过滤客户端的游标永远不前进。ready/checkpoint 的 ID 不代表新增审计行。客户端按收到的 ID 去重，只有实际收到的水位可作为下次 Last-Event-ID。

初始 Last-Event-ID epoch 不同返回 409 event_epoch_mismatch，序号大于 published_frontier 返回 400；last < pruned_through 返回 409 event_history_expired，last == pruned_through 仍可回放其后。details 给 pruned_through、published_frontier 和 epoch。尚未开始 SSE 时使用 JSON 错误。回放期间的清理不得删除未交付区间；保留 pin 失效时要求 resync，不能少发后继续。

每连接缓冲最多 512 条或 1 MiB，回放最长 30 秒，单次网络写超时 10 秒。溢出/回放超过预算时发送 resync-required 后关闭；无法写消息就直接关闭。必须重新读取资源并建立订阅，不能跳过丢失的事件假装继续。

断线重连不自动重发管理写请求。SSE 使用同一身份权限；连接数每 principal 最多 4 条，全局 128 条，超限 429。

## 17. 实现状态与回归要求

### 17.1 已实现的核心能力

| 能力 | 现有实现 | 环境或资源未就绪行为 |
|---|---|---|
| 安全 TCP 终止 | 非 LRU guard、持续 pin 保护 hook、与新 SYN/清理共享的 incarnation 协议、容量预留 | terminate_tcp=false；501 |
| UDP session 终止 | 独立 association registry、带 cookie 的任务/回调取消，共享 socket 所有权 | terminate_udp=false；501 |
| 分规则归属 | FLOW/session 不可变 generation/index，STATS key 含 generation，历史元数据引用与预算 | 对应计数 null/能力 false，不伪造值 |
| 固定候选提交 | 不可变依赖快照、预建资源生命周期、CAS、持久 commit intent、发布/恢复协议 | validate 可诊断；reload 501 |
| 可追溯持久控制 | operation/幂等/审计/outbox schema 与同事务状态写入 | 管理写 503，不先动后补日志 |
| DHCP 撤销 | 持久 lease ID、guard、allocator/ACK 与撤销协调、跨重启恢复 | 撤销 501 |
| API LAN 保护 | input hook 的本机 TCP 匹配、配置校验、独立 metrics 同等边界 | 不开放监听 |
| 有界观测 | registry、map 有界采集、签名 cursor、资源配额 | 429/截断信息，不无界扫描 |

这些能力均有实现与对应测试。capabilities 反映当前运行环境与资源的实际状态；不可确认的保护、归属或完整采样仍按表中规则拒绝操作或返回未知值。测试命令见 README；不以静态声明代替运行时状态。

### 17.2 实现结构

实现使用 Rust/tokio 和 axum/tower，OpenAPI 3.1 由 api/openapi.rs 维护，可用 xgatewayctl openapi 导出到 docs/openapi.json。xgatewayctl 仅作为 HTTP/UDS 客户端，不建第二套控制协议。管理服务调用核心 typed command，不从 handler 直接操作 map、nft 或 SQLite。

~~~text
HTTP/UDS
  ├─ auth / request-id / limits
  ├─ read views → config snapshot / bounded sampler / database read
  └─ typed commands → operation store
                        ├─ parallel preparation workers
                        ├─ short commit coordinator
                        ├─ host resource executor
                        └─ session/DHCP/cache owners
                              ↓
                    state + audit + outbox
                              ↓
                    runtime publication barrier
                              ↓
                         ordered SSE
~~~

接口、enum、错误 code、nullable、计数字符串、分页 envelope、所有 role 和条件参数均放入 OpenAPI。HTTP 和 UDS 共用路由与校验；UDS 只替换认证入口。

daemon 采用 SQLite WAL/FULL，在共享连接上持久保存 operations、idempotency、changes/outbox、commit_intents、control_metadata、lease identity、revocation_guards 和轻量规则归档。候选秘密不作为普通 JSON 列写入操作结果；需要崩溃恢复的 staging 文件权限受限并有清理策略。

### 17.3 已落地模块

1. DTO/OpenAPI、认证/UDS、只读快照、稳定 ID、统计归属和有界扫描。
2. operation/审计/outbox、提交协调器、候选 validate/reload、持久 selection、provider 与探测结果版本检查。
3. DHCP guard、DNS cache revision、持续 TCP guard、incarnation 与代理 session 终止。
4. host reconcile、SSE 恢复及 HTTP/UDS CLI。前端可按本契约接入，当前仓库不包含前端。

### 17.4 验收场景

以下场景作为持续回归要求，覆盖单元测试、HTTP/UDS 集成测试及隔离内核/daemon 测试。运行方式见 README；测试是否通过以实际执行结果为准：

- YAML 相同但本地 provider/token 已改：候选提交拒绝；远端在 validate 后变化不改变该候选。
- 两个同基准候选、两个同 candidate 并发提交：最多一次发布；no-op 候选也不能重复消费。
- 下载期间切换 select：提交保留最新有效 override；删除成员时准确清掉失效 override。
- SQLite 成功、runtime 发布前崩溃：恢复可判定；SSE 不提前通知未生效状态。
- 新旧 generation 的同 index 规则并存：旧包仍记旧 key；未知归属计数单列。
- FLOW LRU 淘汰：session ID 不变，旧元数据不被当前规则/节点替换。
- TCP 安装 guard 后关闭 socket，旧非 SYN、LRU 淘汰、guard 满、daemon 崩溃/重启/升级、迟到清理均不造成直连窗口；未知旧 DIRECT 行为保持。
- 五元组复用后提交旧 ID：不能关闭新 session；fresh SYN 与旧 guard/清理有原子归属。
- UDP 一个 association 终止后旧回调丢弃；其他 association 和共享监听继续工作。
- DHCP 撤销后续租/并发 ACK/reload/重启：guard 期限内地址不分给其他客户端；旧 lease ID 不撤销新 grant。
- 动态 map 不断增删：扫描有界、页内/跨页不重复、过期游标明确失败，采集不阻塞数据面。
- SSE 回放与实时发布交错、types 过滤、日志清理、慢客户端、数据库 epoch 更换均能正确补发或要求重同步。
- allow-lan 各组合、wildcard、管理地址经 LAN 到达、远端同端口流量、独立 metrics 监听验证正确 hook 与目的地址范围。
- reconcile 与配置提交并发：旧宿主命令不能覆盖新期望；失败明确报告已完成项。

本文描述已实现的管理 API 与 CLI 契约；后续后端修改和客户端接入继续遵循这些可验证语义。

`GET /system/host` 的 `policy_routing.return_routes` 报告启用 `return-gateway` 的 LAN 的专用表、规则与路由状态，并纳入整体 `in_sync`；未启用时为空列表。
