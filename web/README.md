# xgateway 管理后台

pnpm + Vite + TypeScript + React + Tailwind CSS。页面通过 `/api/v1` 控制真实 daemon；不附带模拟数据服务。产品版本取自 `/system`。

界面布局、配色、组件尺寸和表格密度见 [控制台界面规范](DESIGN.md)。

## 开发

Node 24+，pnpm 11.25.0：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev
```

打开 `http://127.0.0.1:5173/`。Vite 将 `/api/v1` 代理到 `http://127.0.0.1:9091`；daemon 需要显式开启 TCP API 和 Bearer 凭据。使用其他地址时：

```sh
XGATEWAY_API_PROXY=http://127.0.0.1:9191 pnpm --dir web dev
```

该环境变量只配置开发代理，不包含 token。登录地址默认使用当前站点来源。浏览器始终同源请求，独立部署需反向代理 API，不能直接访问另一个来源。

## 构建与部署

```sh
pnpm --dir web typecheck
pnpm --dir web build
```

`build` 先进行 TypeScript 检查，再生成 `web/dist/`。页面使用 hash 路由，不要求服务器把未知 API 路径改写成 HTML。Release 构建把静态文件放入 Deb 的 `/usr/share/xgateway/ui` 和 tar 的 `share/xgateway/ui`，由 `xgatewayd` 同源提供。

启用、只读凭据及远程访问见 [后台部署说明](../docs/web-deployment.md)。使用前端独立服务器时，将 `dist/` 整体发布，并透传 `/api/v1`、`Authorization`、`Idempotency-Key`、`Last-Event-ID` 和 SSE 流。静态文件服务器可挂在来源下的前缀路径；登录地址填对应的 API 基础路径。

## 模块与操作语义

| 模块 | 职责 |
| --- | --- |
| `src/api` | DTO、同源 Bearer 客户端、幂等操作、fetch SSE、64 位计数格式 |
| `src/hooks` | 连接生命周期、权限、事件重连、操作跟踪、查询和冻结分页 |
| `src/components` | 表单、表格、确认对话框、错误与部分结果 |
| `src/pages` | 概览、策略、服务、配置、宿主和审计页面 |
| `src/App.tsx` | 响应式导航与路由 |

token 只在当前页面内存中保存，刷新或断开需要重新输入。`GET /auth` 验证角色，401 立即结束连接。写请求使用固定幂等标识；失败 operation 显示服务端错误和已完成的部分结果。网络结果不确定时保留原标识，手动重试可以查询原操作。

如果网关已无法查询曾接受的任务，页面提示先核对生效结果。显式发起新操作时生成新的幂等标识。重新提交配置前先重新校验并取得新候选。

列表沿同一个服务端快照翻页；事件变化提示重新取快照，过期快照不能继续翻页。SSE 通过 fetch 发送 Authorization 和 Last-Event-ID，断线自动退避重连。后台显示代理载荷和观测缓存的真实边界，未提供的统计显示 `—`。

DNS 上游页显示每个地址的 UDP、TCP、DoH 或 DoT 协议及运行观测，并提供可展开的配置说明。裸 IP 标为兼容模式，上游 UDP/TCP 跟随客户端。上游定义和 bootstrap 地址在服务器配置文件中修改，经“配置管理”校验后提交；协议、代理路由和引导解析示例见 [DNS 上游配置](../README.md#dns-上游协议)。
