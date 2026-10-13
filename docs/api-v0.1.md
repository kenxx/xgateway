# xgateway 管理 API 设计

> 设计稿 v0.1，配合 `xgateway-design.md` v0.4 阅读

## 1. 设计原则

1. **配置文件是唯一的配置来源**。API 不提供"上传配置""修改规则"之类的接口。要改配置，就改文件，再调用 reload。这样不会出现运行时状态和文件不一致、重启后修改丢失的问题
2. **运行时操作通过 API 完成**：切换 select、测速、reload、更新规则集、断开代理连接、刷新 DNS 缓存、释放 DHCP 租约、修复系统状态漂移
3. **所有变更都可追溯**：xgatewayd 对系统做的修改（sysctl、策略路由、nftables、tc）、配置 reload、select 切换、API 操作，全部写入变更日志，可通过 API 查询
4. **只读和可写分权**：token 分 `read` / `admin` 两种角色
5. 不兼容 Clash RESTful API

## 2. 通用约定

### 2.1 监听与传输

| 方式 | 用途 | 认证 |
|---|---|---|
| TCP（HTTP/1.1，JSON） | 远程管理、监控、面板 | Bearer token |
| Unix socket `/run/xgateway/api.sock` | 本机 CLI（`xgatewayctl`） | 文件权限 `0600 root`，视为 `admin`，actor 记为 `unix` |

- 路径前缀：`/api/v1`
- Prometheus 指标保留在 `/metrics`，不带前缀，可单独配置是否需要认证
- v1 不内置 TLS。TCP 监听只应绑定在管理网段；需要跨网访问时，在前面加反向代理
- 实现：`axum`；接口定义以 OpenAPI 3.1 维护（`utoipa` 生成），作为面板和 CLI 的契约

### 2.2 安全边界

API **不能暴露在 SSID 所在的 LAN**，否则任何连上这个 SSID 的客户端都可以访问管理接口。两层保护：

1. 启动校验：`api.listen` 的地址如果属于 LAN 网段，或者是 `0.0.0.0`，拒绝启动，除非显式配置 `allow-lan: true`
2. 纵深防御：xgatewayd 在自己的 nftables 表里加一条规则，丢弃从 LAN 接口进入、目的端口为 API 端口的包

### 2.3 认证与角色

```
Authorization: Bearer <token>
```

| 角色 | 权限 |
|---|---|
| `read` | 所有 `GET` 接口、`/events`、`/metrics` |
| `admin` | 全部接口 |

token 从文件读取，不写在主配置里：

```yaml
api:
  listen: 192.168.10.5:9090      # 管理网段地址
  unix-socket: /run/xgateway/api.sock
  metrics-auth: false
  tokens:
    - name: admin
      role: admin
      token-file: /etc/xgateway/tokens/admin
    - name: grafana
      role: read
      token-file: /etc/xgateway/tokens/grafana
```

- token 比较使用常量时间比较
- 变更日志里的 actor 记为 `api:<token 名称>`
- token 文件变更随 reload 生效

### 2.4 请求与响应

- 请求、响应均为 `application/json`
- 时间：RFC 3339，UTC（`2026-10-13T03:40:12Z`）
- 时长：毫秒整数，字段名以 `_ms` 结尾
- 流量：字节整数，字段名以 `_bytes` 结尾
- 每个响应带 `X-Request-Id`；请求带了这个头就原样返回，否则由服务端生成
- 敏感字段（节点密码、token）**任何接口都不返回**

### 2.5 列表与分页

返回列表的接口统一使用游标分页：

```
GET /api/v1/flows?limit=100&cursor=eyJrIjoi...
```

```json
{
  "items": [ ... ],
  "next_cursor": "eyJrIjoi...",
  "total": 1832
}
```

- `limit` 默认 100，最大 1000
- `next_cursor` 为 `null` 表示没有更多数据
- `total` 只在代价不高时返回，否则为 `null`

### 2.6 错误格式

```json
{
  "error": {
    "code": "member_not_found",
    "message": "group `proxy` has no member named `sg1`",
    "details": null,
    "request_id": "01JA8Z3K4M6Q2W7E9R1T5Y8U0I"
  }
}
```

| HTTP | code | 场景 |
|---|---|---|
| 400 | `invalid_argument` | 参数格式错误 |
| 401 | `unauthorized` | 缺少 token 或 token 无效 |
| 403 | `forbidden` | `read` 角色调用写接口 |
| 404 | `not_found` / `group_not_found` / `member_not_found` / `node_not_found` | 资源不存在 |
| 409 | `operation_in_progress` | 已有 reload 或规则集更新在进行 |
| 409 | `group_not_selectable` | 对非 `select` 组调用切换 |
| 409 | `config_changed` | reload 时配置文件哈希与 `expected_sha256` 不一致 |
| 409 | `lease_static` | 试图释放静态绑定的 DHCP 租约 |
| 422 | `config_invalid` | 配置校验失败，`details` 带错误位置 |
| 422 | `cannot_terminate_direct` | 试图断开直连连接 |
| 500 | `internal` | 内部错误 |
| 503 | `not_ready` | 启动尚未完成 |

### 2.7 异步操作

reload、规则集更新、测速这类可能耗时的操作，统一走"操作（operation）"模型：

- 发起：`POST` 返回 `202 Accepted` 和操作对象
- 查询：`GET /api/v1/operations/{id}`
- 等待：发起时带 `?wait=30s`，在超时内完成就直接返回 `200` 和最终结果；超时则返回 `202`，客户端再去查询

操作对象：

```json
{
  "id": "op_01JA8Z3K4M6Q2W7E9R1T5Y8U0I",
  "type": "config.reload",
  "status": "running",
  "actor": "api:admin",
  "created_at": "2026-10-13T03:40:12Z",
  "finished_at": null,
  "result": null,
  "error": null
}
```

`status`：`pending` → `running` → `succeeded` / `failed`。

同一时间只允许一个配置类操作（`config.reload`、`rule_provider.update`）。冲突时返回 `409 operation_in_progress`，`details` 里带正在进行的操作 id。

操作记录在内存中保留最近 100 条，持久化的历史见变更日志（第 10 节）。

## 3. 接口总览

| 方法 | 路径 | 角色 | 说明 |
|---|---|---|---|
| GET | `/system` | read | 版本、运行时间、内核、当前配置 generation |
| GET | `/system/health` | read | 各组件健康状态 |
| GET | `/system/host` | read | 系统变更的当前状态：期望值、实际值、是否漂移 |
| POST | `/system/host/reconcile` | admin | 把系统状态修复为期望值 |
| GET | `/changes` | read | 变更日志 |
| GET | `/config` | read | 当前生效的配置（脱敏） |
| POST | `/config/validate` | admin | 校验磁盘上的配置文件，返回差异，不应用 |
| POST | `/config/reload` | admin | 热更新 |
| GET | `/operations/{id}` | read | 查询异步操作 |
| GET | `/groups` | read | 代理组列表 |
| GET | `/groups/{name}` | read | 单个代理组 |
| PUT | `/groups/{name}/selection` | admin | 切换 select 组成员 |
| DELETE | `/groups/{name}/selection` | admin | select 组恢复配置默认值 |
| POST | `/groups/{name}/healthcheck` | admin | 对组内节点立即测速 |
| GET | `/nodes` | read | 节点列表 |
| GET | `/nodes/{name}` | read | 单个节点 |
| POST | `/nodes/{name}/healthcheck` | admin | 对单个节点立即测速 |
| GET | `/rules` | read | 有序规则表与命中统计 |
| GET | `/rules/match` | read | 给定域名或 IP，返回会命中哪条规则 |
| GET | `/rule-providers` | read | 规则集状态 |
| POST | `/rule-providers/{name}/update` | admin | 立即更新某个规则集 |
| POST | `/rule-providers/update` | admin | 更新全部远程规则集 |
| GET | `/flows` | read | 当前连接 |
| DELETE | `/flows/{id}` | admin | 断开单个代理连接 |
| POST | `/flows/terminate` | admin | 按条件批量断开代理连接 |
| GET | `/dns/mappings` | read | `DNS_IP` 条目（IP → 域名 → target） |
| GET | `/dns/cache` | read | DNS 缓存 |
| DELETE | `/dns/cache` | admin | 清空 DNS 缓存 |
| GET | `/dns/upstreams` | read | DNS 上游状态 |
| GET | `/dhcp/leases` | read | DHCP 租约 |
| DELETE | `/dhcp/leases/{mac}` | admin | 释放租约 |
| GET | `/stats` | read | 汇总统计 |
| GET | `/events` | read | 事件流（SSE） |

以下所有路径省略 `/api/v1` 前缀。

## 4. 系统

### 4.1 `GET /system`

```http
GET /api/v1/system
Authorization: Bearer <token>
```

```json
{
  "version": "0.1.0",
  "git_commit": "3f9c2ab",
  "started_at": "2026-10-13T01:02:03Z",
  "uptime_ms": 9489000,
  "kernel": "6.12.48+deb13-amd64",
  "config": {
    "path": "/etc/xgateway/config.yaml",
    "sha256": "5b1e0c...e9",
    "loaded_at": "2026-10-13T03:40:13Z",
    "generation": 7,
    "file_changed": false
  },
  "interfaces": {
    "lan": { "name": "ens19", "address": "10.88.0.1/24" },
    "wan": { "name": "ens18" }
  }
}
```

`file_changed` 为 `true` 表示磁盘上的配置文件和当前生效的版本不同（已修改但尚未 reload）。

### 4.2 `GET /system/health`

```http
GET /api/v1/system/health
```

```json
{
  "status": "degraded",
  "components": {
    "ebpf":       { "status": "ok" },
    "dns":        { "status": "ok" },
    "dhcp":       { "status": "ok" },
    "proxy":      { "status": "ok" },
    "nodes":      { "status": "degraded", "message": "1 of 2 nodes down: jp1" },
    "host_state": { "status": "ok" }
  }
}
```

- `status`：`ok` / `degraded` / `failed`
- 任一核心组件（`ebpf`、`dns`、`dhcp`、`proxy`）为 `failed` 时返回 HTTP 503，其余返回 200，方便直接接负载探测

## 5. 系统变更状态

xgatewayd 对宿主系统做了四类修改（见设计文档 3 节）。这一组接口用来查看这些修改的**当前状态**，以及在被外部改动后**修复**。历史记录见第 10 节变更日志。

### 5.1 `GET /system/host`

每次请求都实时读取系统状态并与期望值比较。

```http
GET /api/v1/system/host
```

```json
{
  "checked_at": "2026-10-13T03:45:00Z",
  "generation": 7,
  "in_sync": false,
  "sysctl": [
    {
      "key": "net.ipv4.ip_forward",
      "expected": "1",
      "actual": "1",
      "original": "0",
      "in_sync": true
    },
    {
      "key": "net.ipv4.conf.all.rp_filter",
      "expected": "0",
      "actual": "0",
      "original": "2",
      "in_sync": true
    },
    {
      "key": "net.ipv4.conf.ens19.rp_filter",
      "expected": "0",
      "actual": "1",
      "original": "2",
      "in_sync": false
    }
  ],
  "policy_routing": {
    "rules": [
      { "priority": 100, "fwmark": 1, "table": 100, "present": true }
    ],
    "routes": [
      { "table": 100, "type": "local", "dst": "0.0.0.0/0", "dev": "lo", "present": true }
    ]
  },
  "nftables": {
    "table": "inet xgateway",
    "present": true,
    "expected_sha256": "a41f...7c",
    "actual_sha256": "a41f...7c",
    "in_sync": true
  },
  "tc": [
    {
      "interface": "ens19",
      "direction": "ingress",
      "attach_type": "tcx",
      "program": "xgateway_ingress",
      "prog_id": 412,
      "link_id": 38,
      "attached": true
    }
  ],
  "bpf_maps": [
    { "name": "FLOW",       "type": "lru_hash", "max_entries": 262144, "entries": 1832,  "counted_at": "2026-10-13T03:44:30Z" },
    { "name": "DNS_IP",     "type": "lru_hash", "max_entries": 65536,  "entries": 5231,  "counted_at": "2026-10-13T03:44:30Z" },
    { "name": "CIDR",       "type": "lpm_trie", "max_entries": 131072, "entries": 8946,  "counted_at": "2026-10-13T03:40:13Z" },
    { "name": "GROUP_PORT", "type": "array",    "max_entries": 64,     "entries": 3,     "counted_at": "2026-10-13T03:40:13Z" }
  ]
}
```

字段说明：

- `original`：xgatewayd 首次修改前的值，在第一次启动时记录到 SQLite，之后不再覆盖
- `in_sync: false`：实际值被外部修改过（手工操作、其他程序、系统升级等）
- `nftables` 的哈希：对 `nft -j list table inet xgateway` 的输出去掉 `handle` 等运行时字段后计算，只比较规则内容
- `bpf_maps.entries`：哈希类 map 的条目数需要遍历才能得到，因此返回的是最近一次后台清理扫描时的计数，`counted_at` 标明时间；`CIDR` 和 `GROUP_PORT` 由用户态写入，计数为写入时的值
- 发现漂移时，同时写入变更日志并推送 `host.drift` 事件；后台每 60 秒自动检查一次

### 5.2 `POST /system/host/reconcile`

把所有漂移项修复为期望值。不会重新加载 eBPF 程序；如果 tc 程序被外部卸载，会重新挂载。

```http
POST /api/v1/system/host/reconcile
Authorization: Bearer <admin-token>
Content-Type: application/json

{ "dry_run": false }
```

```json
{
  "in_sync": true,
  "applied": [
    {
      "kind": "sysctl",
      "key": "net.ipv4.conf.ens19.rp_filter",
      "before": "1",
      "after": "0"
    }
  ],
  "change_ids": [1088]
}
```

`dry_run: true` 时只返回 `applied` 里**将要**做的修改，不执行，`change_ids` 为空。

## 6. 配置

### 6.1 `GET /config`

返回当前**生效**的配置（不是磁盘上的文件），解析后的结构，敏感字段替换为 `"<redacted>"`。

```http
GET /api/v1/config
```

```json
{
  "generation": 7,
  "sha256": "5b1e0c...e9",
  "config": {
    "lan": { "interface": "ens19", "address": "10.88.0.1/24" },
    "nodes": [
      {
        "name": "hk1",
        "type": "ss2022",
        "address": "x.x.x.x:8388",
        "method": "2022-blake3-aes-256-gcm",
        "password": "<redacted>"
      }
    ],
    "...": "..."
  }
}
```

### 6.2 `POST /config/validate`

读取磁盘上的配置文件，完整解析和编译，与当前生效版本比较，**不应用**。用于修改配置后先确认改动范围。

```http
POST /api/v1/config/validate
Authorization: Bearer <admin-token>
```

成功：

```json
{
  "valid": true,
  "sha256": "c07d...12",
  "diff": {
    "nodes":  { "added": ["jp2"], "removed": [], "changed": ["hk1"] },
    "groups": { "added": ["lb"], "removed": [], "changed": ["proxy"] },
    "rules":  { "before": 7, "after": 8 },
    "cidr":   { "insert": 120, "update": 3, "delete": 40 },
    "dns_ip": { "reevaluate": 5231, "will_change": 18 },
    "host":   []
  }
}
```

失败（HTTP 422）：

```json
{
  "error": {
    "code": "config_invalid",
    "message": "configuration has 2 errors",
    "details": [
      {
        "file": "/etc/xgateway/config.yaml",
        "line": 61,
        "column": 5,
        "message": "group `lb`: missing field `strategy`"
      },
      {
        "file": "/etc/xgateway/config.yaml",
        "line": 98,
        "column": 5,
        "message": "rule 3 references unknown rule-provider `my-proxy`"
      }
    ],
    "request_id": "01JA8Z..."
  }
}
```

- 语法和结构错误带行列号（来自 `serde-saphyr`）；语义错误（引用不存在的组、组嵌套成环等）尽量定位到对应条目的位置
- `diff.dns_ip.will_change`：按新规则重判后 target 会变化的 `DNS_IP` 条目数，用来预估改动影响
- `diff.host`：如果新配置会改变系统状态（例如换了 LAN 接口名、fwmark、路由表号），在这里列出将要做的修改

### 6.3 `POST /config/reload`

执行设计文档 9.4 节的热更新流程。已有连接不受影响。

```http
POST /api/v1/config/reload?wait=30s
Authorization: Bearer <admin-token>
Content-Type: application/json

{ "expected_sha256": "c07d...12" }
```

- `expected_sha256` 可选：传入 validate 时拿到的哈希，如果文件在 validate 之后又被改过，返回 `409 config_changed`，避免应用了没检查过的版本

完成（HTTP 200）：

```json
{
  "id": "op_01JA8Z3K4M6Q2W7E9R1T5Y8U0I",
  "type": "config.reload",
  "status": "succeeded",
  "actor": "api:admin",
  "created_at": "2026-10-13T03:40:12Z",
  "finished_at": "2026-10-13T03:40:13Z",
  "result": {
    "generation": { "from": 6, "to": 7 },
    "diff": {
      "nodes":  { "added": ["jp2"], "removed": [], "changed": ["hk1"] },
      "groups": { "added": ["lb"], "removed": [], "draining": [] },
      "rules":  { "before": 7, "after": 8 },
      "cidr":   { "inserted": 120, "updated": 3, "deleted": 40 },
      "dns_ip": { "reevaluated": 5231, "changed": 18 },
      "host":   []
    },
    "change_ids": [1051]
  },
  "error": null
}
```

失败时 `status` 为 `failed`，`error` 与 6.2 的错误格式相同；旧配置继续生效，数据面不受影响。

SIGHUP 和文件监听触发的 reload 走同一流程，在变更日志里 actor 分别记为 `signal` 和 `inotify`。

### 6.4 `GET /operations/{id}`

```http
GET /api/v1/operations/op_01JA8Z3K4M6Q2W7E9R1T5Y8U0I
```

返回 2.7 节的操作对象。

## 7. 代理组与节点

### 7.1 `GET /groups`

```http
GET /api/v1/groups
```

```json
{
  "items": [
    {
      "name": "proxy",
      "type": "select",
      "group_id": 1,
      "listen_port": 7891,
      "state": "active",
      "members": ["auto", "hk1", "jp1"],
      "default": "auto",
      "selected": "hk1",
      "selected_source": "api",
      "resolved_node": "hk1",
      "flows": { "tcp": 120, "udp": 8 }
    },
    {
      "name": "auto",
      "type": "auto",
      "group_id": 2,
      "listen_port": 7892,
      "state": "active",
      "members": ["hk1", "jp1"],
      "selected": "hk1",
      "resolved_node": "hk1",
      "url": "http://www.gstatic.com/generate_204",
      "interval_ms": 300000,
      "tolerance_ms": 50,
      "flows": { "tcp": 0, "udp": 0 }
    },
    {
      "name": "lb",
      "type": "lb",
      "group_id": 3,
      "listen_port": 7893,
      "state": "active",
      "strategy": "consistent-hashing",
      "members": ["hk1", "jp1"],
      "available_members": ["hk1"],
      "flows": { "tcp": 34, "udp": 2 }
    }
  ],
  "next_cursor": null,
  "total": 3
}
```

- `selected`：该组当前直接选中的成员（可能是另一个组）
- `resolved_node`：沿嵌套解析到的最终节点；`lb` 组没有单一节点，不返回该字段
- `selected_source`（仅 select）：`default`（配置默认值）或 `api`（被 API 切换过，持久化在 SQLite）
- `state`：`active` 或 `draining`（已从配置中删除、等待连接排空）
- `flows`：当前判定到该组的连接数（来自 `FLOW` 扫描计数）

### 7.2 `GET /groups/{name}`

返回单个组，字段同 7.1，另附成员详情：

```json
{
  "name": "auto",
  "type": "auto",
  "selected": "hk1",
  "members_detail": [
    { "name": "hk1", "kind": "node", "up": true,  "latency_ms": 86 },
    { "name": "jp1", "kind": "node", "up": false, "latency_ms": null }
  ],
  "...": "..."
}
```

### 7.3 `PUT /groups/{name}/selection`

切换 select 组的成员。只影响**新连接**，已有连接保持原上游。

```http
PUT /api/v1/groups/proxy/selection
Authorization: Bearer <admin-token>
Content-Type: application/json

{ "member": "jp1" }
```

```json
{
  "group": "proxy",
  "previous": "hk1",
  "selected": "jp1",
  "resolved_node": "jp1",
  "effective_for": "new_connections",
  "change_id": 1052
}
```

- 选择写入 SQLite（`group_selection` 表），重启后保持
- 选中的成员当前不可用时仍然允许切换，但响应带 `"warning": "member jp1 is currently down"`
- 错误：
  - `404 group_not_found`
  - `404 member_not_found`：`member` 不在该组成员列表中
  - `409 group_not_selectable`：该组不是 `select` 类型

想让已有连接也切到新节点，配合 `POST /flows/terminate`（9.3 节）断开该组的旧连接，客户端重连后会走新节点。

### 7.4 `DELETE /groups/{name}/selection`

恢复为配置中的 `default`，同时删除 SQLite 中的选择记录。

```http
DELETE /api/v1/groups/proxy/selection
Authorization: Bearer <admin-token>
```

```json
{
  "group": "proxy",
  "previous": "jp1",
  "selected": "auto",
  "selected_source": "default",
  "change_id": 1053
}
```

### 7.5 `POST /groups/{name}/healthcheck`

对组内所有节点（递归展开嵌套组）立即测速。

```http
POST /api/v1/groups/auto/healthcheck?wait=10s
Authorization: Bearer <admin-token>
```

```json
{
  "id": "op_01JA90...",
  "type": "group.healthcheck",
  "status": "succeeded",
  "result": {
    "group": "auto",
    "selected_before": "hk1",
    "selected_after": "hk1",
    "nodes": [
      { "name": "hk1", "up": true,  "latency_ms": 82 },
      { "name": "jp1", "up": false, "latency_ms": null, "error": "connect timeout after 5000 ms" }
    ]
  }
}
```

对 `auto` / `fallback` 组，测速结果可能立即改变选择，`selected_after` 反映测速后的结果。

### 7.6 `GET /nodes`

```http
GET /api/v1/nodes
```

```json
{
  "items": [
    {
      "name": "hk1",
      "type": "ss2022",
      "address": "x.x.x.x:8388",
      "method": "2022-blake3-aes-256-gcm",
      "up": true,
      "latency_ms": 82,
      "last_check_at": "2026-10-13T03:45:10Z",
      "consecutive_failures": 0,
      "used_by": ["auto", "proxy", "lb"],
      "connections": { "tcp": 95, "udp": 4 },
      "traffic": { "up_bytes": 183741822, "down_bytes": 2918374652 }
    }
  ],
  "next_cursor": null,
  "total": 2
}
```

`traffic` 为进程启动以来的累计值。

### 7.7 `GET /nodes/{name}` / `POST /nodes/{name}/healthcheck`

字段与 7.6 单项、7.5 单节点结果相同。

## 8. 规则

### 8.1 `GET /rules`

```http
GET /api/v1/rules
```

```json
{
  "generation": 7,
  "items": [
    { "index": 0, "rule": "GEOSITE,private,DIRECT",           "kind": "domain", "target": "DIRECT", "hits": 3812,   "bytes": null },
    { "index": 1, "rule": "RULE-SET,my-direct,DIRECT",        "kind": "domain", "target": "DIRECT", "hits": 92,     "bytes": null },
    { "index": 2, "rule": "GEOSITE,category-ads-all,REJECT",  "kind": "domain", "target": "REJECT", "hits": 18233,  "bytes": null },
    { "index": 3, "rule": "GEOSITE,cn,DIRECT",                "kind": "domain", "target": "DIRECT", "hits": 152003, "bytes": 8817264512 },
    { "index": 4, "rule": "GEOIP,private,DIRECT",             "kind": "ip",     "target": "DIRECT", "hits": 41,     "bytes": 104832 },
    { "index": 5, "rule": "GEOIP,CN,DIRECT",                  "kind": "ip",     "target": "DIRECT", "hits": 22918,  "bytes": 1938274611 },
    { "index": 6, "rule": "MATCH,proxy",                      "kind": "final",  "target": "proxy",  "hits": 40182,  "bytes": 5129384756 }
  ],
  "next_cursor": null,
  "total": 7
}
```

- `hits` / `bytes` 来自 eBPF `STATS` map，按连接数和字节数计；进程重启或规则 generation 变化时清零
- 规则 generation 变化后，规则序号可能变化，统计不跨 generation 累计
- `bytes` 为 `null` 表示该规则只在 DNS 阶段命中但还没有产生连接

### 8.2 `GET /rules/match`

调试用：给定域名或 IP，返回会命中哪条规则、最终走哪个节点。

**按域名：**

```http
GET /api/v1/rules/match?domain=www.google.com&resolve=true
```

```json
{
  "input": { "domain": "www.google.com", "ip": null },
  "domain_match": null,
  "resolved": [
    {
      "ip": "142.250.66.100",
      "upstream": "global",
      "matched": { "index": 6, "rule": "MATCH,proxy" },
      "target": { "type": "group", "name": "proxy", "resolved_node": "hk1" }
    }
  ]
}
```

- `resolve=true`：按 DNS 策略实际解析该域名，对每个 A 记录走设计文档 5.2 节"路径 A"的完整判定
- `resolve=false`（默认）：只做域名类规则匹配；若没有域名规则命中，`domain_match` 为 `null`，并提示"需要解析结果才能继续判定"
- 这个接口只计算，不写 `DNS_IP`，不影响客户端

**按 IP：**

```http
GET /api/v1/rules/match?ip=142.250.66.100
```

```json
{
  "input": { "domain": null, "ip": "142.250.66.100" },
  "dns_ip_entry": {
    "domain": "www.google.com",
    "target": "proxy",
    "rule_index": 6,
    "expires_at": "2026-10-13T03:50:12Z"
  },
  "cidr_match": null,
  "default": "proxy",
  "effective": {
    "source": "dns_ip",
    "target": { "type": "group", "name": "proxy", "resolved_node": "hk1" }
  }
}
```

- 完全按照 eBPF 数据面的查找顺序（`DNS_IP` → `CIDR` → 默认）展示每一层的结果，`effective` 是新连接实际会得到的判定
- 这一层排查的典型问题："这个 IP 为什么走了直连"

### 8.3 `GET /rule-providers`

```http
GET /api/v1/rule-providers
```

```json
{
  "items": [
    {
      "name": "geosite",
      "type": "geosite-dat",
      "source": { "kind": "url", "url": "https://.../geosite.dat", "via": "proxy" },
      "interval_ms": 86400000,
      "status": "ok",
      "updated_at": "2026-10-13T00:00:05Z",
      "next_update_at": "2026-10-14T00:00:05Z",
      "sha256": "9e1a...44",
      "size_bytes": 2741893,
      "last_error": null
    },
    {
      "name": "my-direct",
      "type": "clash",
      "behavior": "domain",
      "source": { "kind": "file", "path": "rules/my-direct.txt" },
      "status": "ok",
      "updated_at": "2026-10-12T09:13:44Z",
      "entries": 37,
      "last_error": null
    }
  ],
  "next_cursor": null,
  "total": 3
}
```

`status`：`ok` / `stale`（上次更新失败，仍在使用旧版本）/ `failed`（从未成功加载）。

### 8.4 `POST /rule-providers/{name}/update`

立即下载并应用某个远程规则集。内容有变化时，自动执行一次规则热更新（generation 加一）。

```http
POST /api/v1/rule-providers/geosite/update?wait=60s
Authorization: Bearer <admin-token>
```

```json
{
  "id": "op_01JA91...",
  "type": "rule_provider.update",
  "status": "succeeded",
  "result": {
    "provider": "geosite",
    "changed": true,
    "sha256": { "from": "9e1a...44", "to": "b72c...0d" },
    "generation": { "from": 7, "to": 8 },
    "change_ids": [1060]
  }
}
```

内容无变化时 `changed: false`，不触发热更新，generation 不变。

`POST /rule-providers/update` 更新全部远程规则集，所有下载完成后**只做一次**热更新，`result.providers` 为每个规则集的结果数组。

## 9. 连接

### 9.1 `GET /flows`

数据来自 `FLOW` map，代理连接再合并用户态的上游信息。

```http
GET /api/v1/flows?target=proxy&stale=true&limit=50
```

查询参数：

| 参数 | 说明 |
|---|---|
| `client` | 客户端 IP |
| `proto` | `tcp` / `udp` |
| `target` | `DIRECT` / `REJECT` / 组名 |
| `node` | 上游节点名（只对代理连接有效） |
| `stale` | `true` 只返回判定于旧规则 generation 的连接 |

```json
{
  "items": [
    {
      "id": "tcp:10.88.0.123:51522-142.250.66.100:443",
      "proto": "tcp",
      "client": "10.88.0.123:51522",
      "destination": "142.250.66.100:443",
      "domain": "www.google.com",
      "target": "proxy",
      "rule": { "index": 6, "rule": "MATCH,proxy" },
      "generation": 6,
      "stale": true,
      "idle_ms": 1200,
      "state": "established",
      "proxy": {
        "node": "hk1",
        "started_at": "2026-10-13T03:31:02Z",
        "up_bytes": 18233,
        "down_bytes": 912833
      }
    }
  ],
  "next_cursor": "eyJrIjoi...",
  "total": null
}
```

- `id` 由五元组拼成，可以直接用于 `DELETE /flows/{id}`
- `domain` 来自用户态反查表，没有 DNS 记录时为 `null`
- 直连连接不经过用户态，没有 `proxy` 字段，也没有字节数
- `state`（TCP）：`established` / `closing`；UDP 固定为 `active`

### 9.2 `DELETE /flows/{id}`

断开单个**代理**连接：关闭用户态两侧 socket（客户端侧发 RST），删除 `FLOW` 条目。

```http
DELETE /api/v1/flows/tcp:10.88.0.123:51522-142.250.66.100:443
Authorization: Bearer <admin-token>
```

```json
{ "terminated": 1, "change_id": 1070 }
```

直连连接返回 `422 cannot_terminate_direct`：直连流量由内核转发，xgatewayd 不持有它的 socket，无法可靠地断开。

### 9.3 `POST /flows/terminate`

按条件批量断开代理连接。典型用途：切换 select 后，让旧连接也迁移到新节点；或 reload 后让旧规则判定的连接重新判定。

```http
POST /api/v1/flows/terminate
Authorization: Bearer <admin-token>
Content-Type: application/json

{
  "filter": {
    "group": "proxy",
    "node": "hk1",
    "stale": false,
    "client": null
  },
  "dry_run": false
}
```

```json
{
  "matched": 95,
  "terminated": 95,
  "skipped_direct": 0,
  "change_id": 1071
}
```

- `filter` 至少要有一个非空条件，空过滤器返回 `400`，防止误操作断开全部连接
- `dry_run: true` 只返回 `matched`，不执行
- 过滤结果中如果有直连连接，跳过并计入 `skipped_direct`

## 10. 变更日志

### 10.1 记录范围

| kind | 记录内容 | actor |
|---|---|---|
| `host` | sysctl 写入、策略路由增删、nftables 表重建、tc 挂载卸载、漂移检测与修复 | `system` / `api:<name>` |
| `config` | reload 成功或失败、generation 变化、差异摘要 | `api:<name>` / `signal` / `inotify` |
| `rule_provider` | 规则集更新 | `system`（定时）/ `api:<name>` |
| `selection` | select 切换与恢复默认 | `api:<name>` / `unix` |
| `node` | 节点 up / down 状态变化 | `system` |
| `flow` | API 断开连接 | `api:<name>` |
| `dhcp` | API 释放租约 | `api:<name>` |
| `lifecycle` | 进程启动、正常退出、退出清理 | `system` |

`node` 状态变化可能很频繁，只记录状态翻转，不记录每次测速。

### 10.2 `GET /changes`

```http
GET /api/v1/changes?kind=host&since=2026-10-13T00:00:00Z&limit=3
```

```json
{
  "items": [
    {
      "id": 1001,
      "time": "2026-10-13T01:02:03Z",
      "kind": "host",
      "action": "sysctl.set",
      "subject": "net.ipv4.conf.ens19.rp_filter",
      "before": "2",
      "after": "0",
      "actor": "system",
      "reason": "startup",
      "generation": 1,
      "operation_id": null
    },
    {
      "id": 1002,
      "time": "2026-10-13T01:02:03Z",
      "kind": "host",
      "action": "route.add",
      "subject": "table 100: local 0.0.0.0/0 dev lo",
      "before": null,
      "after": "present",
      "actor": "system",
      "reason": "startup",
      "generation": 1,
      "operation_id": null
    },
    {
      "id": 1087,
      "time": "2026-10-13T03:44:00Z",
      "kind": "host",
      "action": "drift.detected",
      "subject": "net.ipv4.conf.ens19.rp_filter",
      "before": "0",
      "after": "1",
      "actor": "system",
      "reason": "periodic_check",
      "generation": 7,
      "operation_id": null
    }
  ],
  "next_cursor": "eyJpZCI6MTA4N30",
  "total": null
}
```

查询参数：`kind`（可多个，逗号分隔）、`actor`、`subject`（前缀匹配）、`since`、`until`。

`config` 类条目的 `before` / `after` 为对象：

```json
{
  "id": 1051,
  "time": "2026-10-13T03:40:13Z",
  "kind": "config",
  "action": "config.reload",
  "subject": "/etc/xgateway/config.yaml",
  "before": { "generation": 6, "sha256": "5b1e...e9" },
  "after":  { "generation": 7, "sha256": "c07d...12", "diff": { "...": "..." } },
  "actor": "api:admin",
  "reason": null,
  "generation": 7,
  "operation_id": "op_01JA8Z3K4M6Q2W7E9R1T5Y8U0I"
}
```

### 10.3 存储与保留

存入 SQLite `change_log` 表（见设计文档 10 节），默认保留 90 天，由配置 `api.change-log-retention` 调整，后台每天清理一次。

## 11. DNS

### 11.1 `GET /dns/mappings`

查看 `DNS_IP` 条目，也就是"哪个 IP 因为哪个域名被判定成了什么"。

```http
GET /api/v1/dns/mappings?domain=google.com&limit=2
```

```json
{
  "items": [
    {
      "ip": "142.250.66.100",
      "domain": "www.google.com",
      "target": "proxy",
      "rule": { "index": 6, "rule": "MATCH,proxy" },
      "generation": 7,
      "expires_at": "2026-10-13T03:50:12Z",
      "conflict": false
    },
    {
      "ip": "142.250.66.110",
      "domain": "fonts.google.com",
      "target": "proxy",
      "rule": { "index": 6, "rule": "MATCH,proxy" },
      "generation": 7,
      "expires_at": "2026-10-13T03:49:58Z",
      "conflict": false
    }
  ],
  "next_cursor": "eyJpcCI6...",
  "total": null
}
```

- 查询参数：`ip`（精确）、`domain`（后缀匹配）、`target`、`conflict`
- `conflict: true`：同一 IP 最近被两个不同 target 的域名解析到，后写的覆盖了先写的（设计文档风险表中的 CDN 共享 IP 问题），`previous` 字段给出被覆盖的域名和 target

### 11.2 `GET /dns/cache` / `DELETE /dns/cache`

```http
GET /api/v1/dns/cache?domain=www.google.com
```

```json
{
  "items": [
    {
      "domain": "www.google.com",
      "type": "A",
      "upstream": "global",
      "answers": ["142.250.66.100"],
      "ttl_remaining_ms": 214000
    }
  ],
  "next_cursor": null,
  "total": 1
}
```

```http
DELETE /api/v1/dns/cache?domain=www.google.com
Authorization: Bearer <admin-token>
```

```json
{ "removed": 1 }
```

- 不带 `domain` 时清空整个缓存
- **只清 DNS 缓存，不清 `DNS_IP`，也不影响已有连接**；下次查询会重新向上游解析并刷新 `DNS_IP`

### 11.3 `GET /dns/upstreams`

```json
{
  "items": [
    {
      "name": "cn",
      "via": "DIRECT",
      "servers": [
        { "address": "223.5.5.5:53",    "up": true, "latency_ms": 6,  "queries": 120332, "failures": 12 },
        { "address": "119.29.29.29:53", "up": true, "latency_ms": 11, "queries": 44012,  "failures": 3 }
      ]
    },
    {
      "name": "global",
      "via": "proxy",
      "servers": [
        { "address": "1.1.1.1:53", "up": true, "latency_ms": 92, "queries": 61022, "failures": 41 }
      ]
    }
  ],
  "next_cursor": null,
  "total": 2
}
```

## 12. DHCP

### 12.1 `GET /dhcp/leases`

```http
GET /api/v1/dhcp/leases
```

```json
{
  "pool": { "start": "10.88.0.100", "end": "10.88.0.250", "size": 151, "used": 37 },
  "items": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "ip": "10.88.0.10",
      "hostname": "kenneth-mbp",
      "static": true,
      "expires_at": null
    },
    {
      "mac": "11:22:33:44:55:66",
      "ip": "10.88.0.123",
      "hostname": "iPhone",
      "static": false,
      "expires_at": "2026-10-13T13:02:44Z"
    }
  ],
  "next_cursor": null,
  "total": 38
}
```

### 12.2 `DELETE /dhcp/leases/{mac}`

```http
DELETE /api/v1/dhcp/leases/11:22:33:44:55:66
Authorization: Bearer <admin-token>
```

```json
{
  "released": { "mac": "11:22:33:44:55:66", "ip": "10.88.0.123" },
  "change_id": 1080
}
```

- 静态绑定不能释放，返回 `409 lease_static`
- 服务端释放后客户端并不知情，会继续使用该地址直到下次续约时被拒绝（NAK）。在此期间该地址不会分配给其他客户端（保留到原租期结束），避免地址冲突

## 13. 统计

### 13.1 `GET /stats`

```json
{
  "since": "2026-10-13T01:02:03Z",
  "flows": {
    "active": { "tcp": 1630, "udp": 202 },
    "by_target": { "DIRECT": 1412, "REJECT": 0, "proxy": 128, "lb": 36, "auto": 0 },
    "stale_generation": 41
  },
  "dns": { "queries": 225318, "cache_hit_ratio": 0.62, "aaaa_suppressed": 80331 },
  "proxy": { "up_bytes": 251932881, "down_bytes": 4019283741 },
  "dhcp": { "leases_active": 38 }
}
```

长期趋势用 `/metrics` + Prometheus，`/stats` 只给当前快照。

## 14. 事件流

### 14.1 `GET /events`

Server-Sent Events，用于面板实时刷新和告警。

```http
GET /api/v1/events?types=node,selection,config,host
Authorization: Bearer <token>
Accept: text/event-stream
```

```
id: 1052
event: selection.changed
data: {"group":"proxy","previous":"hk1","selected":"jp1","actor":"api:admin","time":"2026-10-13T03:46:00Z"}

id: 1053
event: node.down
data: {"node":"jp1","consecutive_failures":3,"error":"connect timeout after 5000 ms","time":"2026-10-13T03:47:10Z"}

id: 1054
event: config.reloaded
data: {"generation":8,"operation_id":"op_01JA91...","actor":"inotify","time":"2026-10-13T03:50:00Z"}

event: heartbeat
data: {}
```

| 事件 | 触发 |
|---|---|
| `config.reloaded` / `config.reload_failed` | 热更新结束 |
| `rule_provider.updated` / `rule_provider.failed` | 规则集更新结束 |
| `selection.changed` | select 切换或恢复默认 |
| `group.switched` | `auto` / `fallback` 自动切换成员 |
| `node.up` / `node.down` | 节点状态翻转 |
| `host.drift` / `host.reconciled` | 系统状态漂移被发现 / 修复 |
| `heartbeat` | 每 15 秒一次，保持连接 |

- 带 id 的事件与变更日志 id 一致；断线重连时带 `Last-Event-ID`，服务端从变更日志补发之后的事件
- `group.switched` 不进变更日志，没有 id，断线期间的不补发

## 15. 实现要点

- 路由与中间件：`axum`，认证、角色检查、request id、访问日志作为 tower 中间件
- 写接口全部经过同一个"控制面串行器"（一个 tokio task + channel）执行，保证 reload、规则集更新、select 切换之间不会交错修改状态
- 读接口直接读 `arc-swap` 持有的当前快照，不阻塞控制面
- 读 BPF map 的接口（`/flows`、`/dns/mappings`）做分页遍历，不一次性把整个 map 读入内存
- `/system/host` 的实时检查耗时取决于 `nft` 调用，设置 5 秒超时，超时的检查项返回 `"in_sync": null` 和错误说明
- CLI `xgatewayctl` 只是这套 API 的客户端，默认连 unix socket，不另设协议
