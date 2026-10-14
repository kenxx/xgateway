# xgateway 管理后台

pnpm + Vite + TypeScript + React + Tailwind CSS。正式页面通过 `/api/v1` 控制真实 daemon，产品版本取自 `/system`。单独的演示构建使用只读示例数据。

## macOS / Docker 预览

安装 Docker Desktop，在仓库根目录运行：

```sh
docker compose up --build
```

打开 `http://127.0.0.1:5173/`，点击 **进入演示控制台**。不需要 Node、真实网关或 token。支持 Intel 和 Apple Silicon，镜像按本机架构构建；首次需要下载 Node 镜像和 pnpm 依赖。

这会启动现有前端与只读演示 API，所有数据均为示例，页面持续显示演示标识。可以浏览概览、代理组、节点、连接、DNS、DHCP、规则、规则集、配置、宿主与审计；修改、探测、规则诊断及宿主修复不执行。操作中心可查询示例 ID `op_demo_update`。停止使用 `docker compose down`。

本机 5173 已占用时：

```sh
XGATEWAY_PREVIEW_PORT=5174 docker compose up --build
```

不使用 Docker，也可在 Node 24+ 下运行：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web demo
```

该命令构建 `dist-demo/`，默认仅监听 `http://127.0.0.1:8080/`。正式 `pnpm build` 继续生成真实 API 模式的 `dist/`；演示服务器与数据不会进入 Deb/tar。

`xgatewayd` 自身依赖 Linux 内核、eBPF/TCX、BTF、bpffs、nftables 和透明代理权限。Docker Desktop 的 Linux VM 不保证这些内核功能，也不能直接提供 Mac 的物理 LAN/VLAN；此 Compose 用于看界面，完整网关需部署在符合要求的 Linux 环境。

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

列表沿同一个服务端快照翻页；事件变化提示重新取快照，过期快照不能继续翻页。SSE 通过 fetch 发送 Authorization 和 Last-Event-ID，断线自动退避重连。后台显示代理载荷和观测缓存的真实边界，未提供的统计显示 `—`。
