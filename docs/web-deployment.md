# Web 管理后台部署

后台使用 pnpm、Vite、TypeScript、React 和 Tailwind CSS 构建。Release 的 Deb 和 tar 包包含完整静态资源，`xgatewayd` 在 TCP API 的同一个地址提供页面与 `/api/v1`，不需要常驻 Node 服务、单独的 Web server 或跨域配置。运行时只需要既有网关依赖。

## 首次安装并启用后台

按照 [Debian 部署说明](deployment.md) 安装对应架构的包，再显式指定 Web 监听地址：

```sh
sudo xgateway-setup \
  --lan-interface ens19 \
  --wan-interface ens18 \
  --lan-address 10.88.0.1/24 \
  --web-listen 127.0.0.1:9091
```

网卡和网段需要替换成实际环境。没有 `--web-listen` 时，setup 仍只启用 root-only Unix socket，不开放浏览器入口。

该命令同时完成网关配置、随机 admin Bearer token 创建、daemon 校验、systemd 启动与生效配置 SHA256 就绪检查。后台在 `http://127.0.0.1:9091/`，登录时输入 token。setup 只输出取 token 的命令，不输出 token 内容：

```sh
sudo cat /etc/xgateway/tokens/web-admin
```

token 从至少 32 个随机字节生成；目录为 root `0700`，文件为 root `0600`。token 不写入 YAML、链接或默认日志。退出后台清除浏览器中的当前登录凭据；`read` 和 `admin` 权限由服务器验证。

## 已有配置只开启后台

已有 UDS API 配置的用户执行：

```sh
sudo xgateway-setup --enable-web --web-listen 127.0.0.1:9091
```

`--enable-web` 读取当前 YAML，仅修改 API 的监听地址、`allow-lan`、静态目录，并增加专用 admin token；已有节点、组、规则、DHCP、DNS、provider 和其他 token 保留。现有 Unix socket 路径也保留。配置会重新排版，原始文件以 root-only `config.yaml.bak-<id>` 保留。它复用 setup 的事务锁、运行中控制发布检查、daemon 校验和失败恢复流程，不接受 LAN/WAN 等重建参数。

**不要用 `--force` 来开启后台**：`--force` 是重新生成 DIRECT 网关配置，会替换自定义节点与规则。已有配置默认禁止普通初始 setup 覆盖。

若正在运行的旧配置完全没有 API，先执行 `sudo systemctl stop xgateway`，再执行上述 `--enable-web` 命令。对已有 API 的运行实例，helper 会通过 UDS 确认当前控制发布稳定，再停服切换；启动后检查生效 SHA256。`--no-start` 可只准备配置，但不能更换正在运行的实例。

专用 `web-admin` token 只创建一次。重复启用、`--force`、失败重试和 Deb 升级都不覆盖已有 token。失败时新建的私有 token 保留供重试；旧 token 文件不修改。若现有 `web-admin` 名称使用不同文件路径或权限角色，helper 拒绝覆盖，需按下面的手工配置步骤保留既有凭据。

## 从其他电脑访问

### SSH 转发

保持 `127.0.0.1` 监听，在管理电脑上运行：

```sh
ssh -N -L 9091:127.0.0.1:9091 root@YOUR_GATEWAY
```

然后打开 `http://127.0.0.1:9091/`。Bearer token 仍在登录表单输入。

### 显式允许客户端 LAN

需要 LAN 客户端访问时，将监听改为网关的 LAN 地址，并显式允许：

```sh
sudo xgateway-setup --enable-web \
  --web-listen 10.88.0.1:9091 --web-allow-lan
```

`0.0.0.0:9091` 同样要求 `--web-allow-lan`。绑定独立管理网的本机 IPv4 地址无需开放客户端 LAN；服务器继续通过已有 API 保护规则阻止客户端 LAN 经路由访问该管理入口。其他防火墙规则仍可能阻止访问。

TCP API 不内置 TLS。跨网访问使用受信任的 HTTPS 反向代理，让代理同时转发页面和 `/api/v1` 到该 loopback 地址，并透传 `Authorization`。API 始终自行验证 Bearer；代理身份头不授予权限。HTTPS 页面与 API 使用同一浏览器来源。

## 手工配置与只读凭据

可以保留全部既有配置，手工编辑 `api` 部分。下面只展示该部分，不能用它替换整个配置文件：

```yaml
api:
  unix-socket: /run/xgateway/api.sock
  listen: 127.0.0.1:9091
  allow-lan: false
  ui-directory: /usr/share/xgateway/ui
  tokens:
    - name: administrator
      role: admin
      token-file: /etc/xgateway/tokens/admin
    - name: dashboard
      role: read
      token-file: /etc/xgateway/tokens/read
```

每个 token 文件需要包含至少 32 个随机字节生成的 ASCII token，由 root 所有且组/其他用户不可访问。创建一个新的只读 token 时，以下命令拒绝覆盖已有文件，也不将内容输出到终端：

```sh
sudo install -d -m 0700 /etc/xgateway/tokens
sudo python3 - <<'PY'
import os
import secrets

fd = os.open('/etc/xgateway/tokens/read', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'w') as token:
    os.fchmod(token.fileno(), 0o600)
    token.write(secrets.token_urlsafe(32) + '\n')
PY
```

将对应 `read` 条目加入现有 `api.tokens` 后，校验并重启以启用监听或静态目录变更：

```sh
sudo xgatewayd --check -c /etc/xgateway/config.yaml
sudo systemctl restart xgateway
sudo xgatewayctl GET /system
```

只有 token 内容/角色改变时，可以通过既有配置发布流程更新；TCP 监听和静态目录变更需要重启。只读登录可以观察网关状态，写操作始终需要服务器验证的 admin 角色。

## 包内容、升级与源码构建

| 内容 | 安装位置 |
| --- | --- |
| Vite `index.html` 与全部 JS/CSS/静态资源 | `/usr/share/xgateway/ui` |
| API 和页面服务器 | `/usr/bin/xgatewayd` |
| 专用 admin token | `/etc/xgateway/tokens/web-admin` |
| 配置中的静态目录 | `api.ui-directory` |

升级 Deb 会替换匹配版本的 daemon 和页面文件，保留 `/etc/xgateway`、所有 token 与 SQLite；不自动开放 TCP。tar 用户需把包内 `share/xgateway/ui` 整体复制到 `/usr/share/xgateway/ui`，目录权限 `0755`、文件 `0644`，再按包内 `INSTALL.md` 安装其他组件。

源码构建先安装前端依赖并生成 `web/dist`，再执行原有 Rust、eBPF 和打包步骤：

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
```

Node 和 pnpm 仅用于构建。Deb/tar 打包共同校验 `web/dist/index.html`、HTML 引用的本地文件、非空 JS/CSS 和普通文件类型，然后完整复制整个目录；缺失或不完整构建直接报错，避免产生不包含后台的 Release。
