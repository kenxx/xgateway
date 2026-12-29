# Debian 安装与部署

推荐 **Debian 13、Linux 6.12 或更新的内核**，提供 `amd64` 和 `arm64` 包。包包含同一次构建的 daemon、CLI、eBPF、Web 后台、systemd 单元和部署工具。实际 libc / libgcc 等动态库依赖由构建时 `dpkg-shlibdeps` 检测，`apt` 会安装 Python、YAML、iproute2、nftables 等依赖；目标内核需提供 BTF `/sys/kernel/btf/vmlinux`。

默认安装只提供 root-only Unix socket。浏览器入口、已有配置保留及只读凭据见 [后台部署说明](web-deployment.md)。

## 安装后一步配置

下载 [GitHub Release](https://github.com/kenxx/xgateway/releases) 中与 CPU 对应的 `.deb` 和 `.deb.sha256`，在下载目录执行：

```sh
sha256sum --check xgateway_0.1.0_amd64.deb.sha256
sudo apt install ./xgateway_0.1.0_amd64.deb

# 下面网卡和地址是示例，替换成实际 VLAN/LAN、WAN 和网关地址。
sudo xgateway-setup \
  --lan-interface ens19 \
  --wan-interface ens18 \
  --lan-address 10.88.0.1/24
```

`arm64` 将文件名中的 `amd64` 换成 `arm64`。安装包不会复制示例配置、猜测网卡或启动一个未配置的网关。setup 所需的三个参数对应真实网络环境：LAN/VLAN 接口必须已存在，WAN 必须已配置正常 IPv4 上游连接和默认路由。交换机/无线控制器需将对应 SSID 的 VLAN 交给该 LAN 接口，启用本机 DHCP 时该 VLAN 的冲突 DHCP server/relay 需由管理员处理。setup 不创建 VLAN、不配置 WAN、不停止其他系统服务。

setup 非交互执行，并完成：

- 检查 Linux/BTF、二进制架构、真实网卡、WAN 默认路由、LAN 网段冲突和本地 DHCP/DNS 端口冲突。
- 生成 root 所有的 `0600 /etc/xgateway/config.yaml`；state、runtime 和配置目录设为 `0700`。
- 自动选择不包含网关、网络地址和广播地址的 DHCP 范围，最多 151 个地址；也可显式传入 `--dhcp-range 10.88.0.100,10.88.0.250`。只需网关时可用 `--no-dhcp`，无需生成地址池。
- 默认 `MATCH,DIRECT`，不含代理密钥，开启 root-only `/run/xgateway/api.sock`，不开放 TCP 管理端口。DNS 默认经 DIRECT 使用 `1.1.1.1`、`8.8.8.8`，可重复传入 `--dns-upstream IPV4` 替换。
- 调用 daemon 的 `--check` 校验，再启用并启动 systemd 服务，确认 Unix socket API 已就绪。

自动 DHCP 范围不能探测静态地址或其他机器的地址占用。已有静态设备时应明确选择空闲池，并配置静态租约。已有其他 DHCP 服务且不打算替换时，用 `--no-dhcp`。

首次配置若在写入后启动失败，会在核对文件仍属于本次操作后移除新配置，可修正环境并用相同命令重试；并发替换的配置会保留。

已有配置时默认拒绝覆盖。`--force` 会保留 root-only `config.yaml.bak-<id>`，在校验新配置后停止旧服务、原子替换并启动；若启动失败，会恢复旧配置，并尝试恢复原先运行的服务。就绪检查会等待控制发布完成，核对生效输入的 SHA256；未能确认恢复时会明确提示，保留 SQLite、pending intent 和 TCP 保护 pins，不擅自删除恢复记录。控制发布正在更新时拒绝替换配置，等待它完成后重试。它会重新生成 DIRECT 配置，使用自定义代理、规则或凭据时应先备份并人工修改，或通过管理 API 更新。`--no-start` 只准备配置，适用于暂不启动的网关；不能覆盖仍在运行的服务。

## 一个实例接入多个 LAN

PVE 给同一 VM 增加分别接入各 VLAN 的虚拟网卡；VLAN 标签由 PVE 处理，VM 内各网卡分别对应一个 LAN。先停服务，按 `config.example.yaml` 的多 LAN 示例，把旧顶层 `lan` 和 `dhcp` 两段替换为 `lans` 列表，每项提供 `name`、`interface`和 `address`；每个 LAN 各自配置 `dhcp`，写 `dhcp: null` 或省略即关闭。新旧格式不能混用。

- 支持 1..32 个 LAN，各名称、接口唯一，各网段互不重叠，也不能与 WAN 当前 IPv4 网段重叠。
- 原 LAN 使用 `name: default`，保持原地址和地址池，可继续恢复旧租约；新增 LAN 使用其他稳定名称，例如 `office`、`iot`。
- 每个 LAN 客户端获得各自的网关和 DNS 地址，共用 WAN、规则、SS 节点、代理组及 DNS 缓存。LAN 间直接路由互通。
- LAN 增删、改名、接口或网关地址变更或启停 DHCP 需要重启；已启用 LAN 的 DHCP 池、租期、固定绑定支持热更新。
- `xgateway-setup` 初次生成兼容的单 LAN 配置；`--enable-web` 可读取已有多 LAN 配置，并对任一 LAN 网段执行管理监听权限检查。

升级前停服务并备份 `/var/lib/xgateway`（包括 SQLite 数据库及其 WAL/SHM 文件）。新版本首次打开数据库时，在事务中把旧租约、身份和撤销保护迁移到 `default` 作用域；其他 LAN 的分配、续租和撤销不会操作这些记录。数据库升级后不要直接使用旧 daemon 读取，应保留对应版本备份用于回退。

修改完成后执行常规配置校验并启动，查看 `GET /system/host` 中每个 `lan_interfaces` 的地址、link、网段重叠观测和各接口 TC 状态。后台 DHCP 页面可以按 LAN 筛选；API 使用 `GET /dhcp/leases?lan=office`。同 MAC 在多个 LAN 有租约时，撤销必须明确 `lan`，避免误操作。

## 自动处理的运行环境

| 路径/组件 | 包和服务的处理 |
| --- | --- |
| `/usr/bin/xgatewayd`、`xgatewayctl`、`xgateway-setup` | 安装可执行文件 |
| `/usr/lib/xgateway/xgateway-ebpf` | 安装匹配的 eBPF 对象和部署 helper |
| `/lib/systemd/system/xgateway.service` | root 运行、限制 capability、私有 state/runtime 目录、自动重启 |
| `xgateway-bpffs.service` | 复用已有 bpffs，未挂载时自动挂载 `/sys/fs/bpf`；没有卸载动作 |
| `/etc/xgateway` | 配置目录 `0700`，配置 `0600`；升级保留 |
| `/var/lib/xgateway` | SQLite、provider 缓存和恢复输入，目录 `0700`；升级和卸载保留 |
| `/run/xgateway` | systemd 自动创建 `0700` runtime 目录；UDS 为 root-only |
| `/run/xgateway-setup` | root-only 配置事务锁，独立于服务启停期间会删除的 runtime 目录 |
| `/usr/share/doc/xgateway` | README、当前部署/发布/API/架构文档、单份示例配置及构建来源记录 |

服务启动前只检查运行时前提，不重新读取并否决当前 YAML，保证 daemon 自身的已验证冻结配置恢复仍能运行。LAN 地址、sysctl、策略路由和独占 `inet xgateway` nftables 表由 daemon 管理，正常停止会按所有权清理；安装脚本不会另写永久 sysctl，也不会修改管理员的防火墙。

### systemd 的 BPF 权限

服务以 root 运行，`CapabilityBoundingSet` 包含网络操作所需的 `CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_NET_BIND_SERVICE`，以及：

- `CAP_BPF`：加载 eBPF 程序和管理 map。
- `CAP_PERFMON`：允许验证器的特权指针检查；缺少时即使 UID 为 0，也可能出现带有 `!root` 的指针运算拒绝。

常驻 daemon 不需要 `CAP_SYS_ADMIN`：TCX 检查只查询程序 ID 和顺序，不按 ID 打开 FD；保护程序和 link 都从 bpffs pin 获取已有 FD，并通过已有程序 FD 验证 `TCP_GUARD` map 身份。恢复时原子更新原保护 link，保留共享 map 及挂载位置。服务保留 `NoNewPrivileges=yes` 和文件系统限制，root 服务无需另设 `AmbientCapabilities`。bpffs 挂载所需的 `CAP_SYS_ADMIN` 仅由独立的 `xgateway-bpffs.service` 短时使用。

对于尚未包含该修复的 `0.0.1`，可在目标机器创建单独的临时 drop-in：

```sh
sudo install -d -m 0755 /etc/systemd/system/xgateway.service.d
sudo tee /etc/systemd/system/xgateway.service.d/90-xgateway-bpf-permissions.conf >/dev/null <<'EOF'
[Service]
CapabilityBoundingSet=CAP_PERFMON CAP_SYS_ADMIN
EOF
sudo systemctl daemon-reload
sudo systemctl restart xgateway
sudo xgatewayctl GET /system/health
```

systemd 的多条非取反 `CapabilityBoundingSet` 按并集合并，这会保留包中原有能力，见 [systemd 文档](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#CapabilityBoundingSet=)。配置段和每个配置项必须分别换行。

### 从 0.0.1 迁移已有保护 pins

旧版只有保护 link pin，没有 program pin；首次升级后需要在停止 daemon 时显式执行一次迁移。使用新包中的二进制，以管理员身份在服务之外执行：

```sh
sudo systemctl stop xgateway
sudo /usr/bin/xgatewayd --migrate-guardian-pins
```

该命令需要管理员的 `CAP_SYS_ADMIN`，仅用于这一次旧版程序 FD 获取，详见 [内核权限检查](https://github.com/torvalds/linux/blob/v6.12/kernel/bpf/syscall.c#L4357-L4416)。命令先取得同一网络 namespace 的独占锁，验证既有 map 和 link，再补齐真实 program FD 的 pin；不重建 map、不清空 guard、不卸载保护 link。已有正确 program pin 时重复执行会跳过。原 map pin 缺失、身份不匹配或 daemon 仍在运行时会拒绝迁移。

迁移必须使用 daemon 所在的网络 namespace；若服务自定义了 `XGATEWAY_GUARD_PIN_ROOT`，执行迁移时也需显式传入相同值。

迁移成功后，只删除上述本次创建的临时 drop-in 文件，再执行：

```sh
sudo systemctl daemon-reload
sudo systemctl start xgateway
sudo xgatewayctl GET /system/health
```

若此前通过 `systemctl edit` 将临时 capability 写在 `override.conf` 中，则审阅后仅移除临时设置，保留其他配置；不要删除整个 drop-in 目录。临时 drop-in 中遗留的 `CAP_SYS_ADMIN` 会继续与新包的能力集合并，需明确移除才能收窄权限。新安装没有旧 pins 时无需迁移。

## 检查、更新与卸载

```sh
sudo xgatewayctl GET /system
sudo systemctl status xgateway
sudo journalctl -u xgateway -n 100 --no-pager

# 修改配置后先验证，再 reload；更换网卡、地址或监听端口需要 restart。
sudo xgatewayd --check -c /etc/xgateway/config.yaml
sudo systemctl reload xgateway

# 升级：仍使用 apt 安装本地新版本；保留配置和 SQLite。
sudo apt install ./xgateway_<VERSION>_amd64.deb

sudo apt remove xgateway
```

升级保持旧进程运行到新文件安装完成，再按 Debian 的 `policy-rc.d` 和 enable/disable 状态重启。已有活动服务交给 daemon 恢复启动；未运行的服务只有在已有配置通过校验时才尝试启动，首次无配置则仅提示 setup。包不会自动升级内核，内核不满足要求时需管理员升级并重启。

`remove` 和 `purge` 都保留 `/etc/xgateway`、`/var/lib/xgateway`，不删除 bpffs 中的保护 map/link，也不卸载 bpffs。最小 TCP 保护继续阻止旧代理 TCP 在服务停止间隙回落 DIRECT；同一内核启动期间仍有效，重启主机后失效。不要手工删除这些 pins 来解决升级问题。持久目录可在确认不再需要配置、租约和恢复记录后由管理员备份并删除。

DNS 的 loopback-only `systemd-resolved`（如 `127.0.0.53:53`）通常无需停用；监听 `0.0.0.0:53`、LAN 地址 `:53` 的其他 DNS 服务会与 xgateway 冲突。setup 会报错，不会关闭它们。DHCP relay/server 冲突同样需要管理员处理。通过 `ss -lntup` 检查占用，修改对应服务的监听地址或禁用该 VLAN 上的 DHCP 功能。

此前 tar 手工安装若创建了 `/etc/systemd/system/xgateway.service`，这个管理员单元会覆盖 deb 提供的单元。迁移时先检查和备份它，确认没有需要保留的定制后移除旧覆盖单元，再 `systemctl daemon-reload`，使用包提供的 `/usr/bin` 路径。不要用旧 `/usr/local/bin/xgatewayd` 与新 eBPF 混搭。

## 源码打包

在对应架构的 Debian/Ubuntu 原生 runner 安装 `dpkg-dev`，准备 Node/pnpm、Rust、固定版本的 nightly 与 bpf-linker，并从已提交、干净的源码工作树构建：

```sh
python3 scripts/build-release.py x86_64-unknown-linux-gnu
./scripts/package-release.sh x86_64-unknown-linux-gnu
./scripts/package-deb.py x86_64-unknown-linux-gnu
# arm64 原生 runner：
python3 scripts/build-release.py aarch64-unknown-linux-gnu
./scripts/package-deb.py aarch64-unknown-linux-gnu
```

统一构建入口执行 Web 依赖冻结安装和构建、daemon/CLI 构建、同架构 eBPF 构建，全部成功后在 `target/<target>/release/xgateway-build.json` 写入来源提交、版本、目标架构及两个二进制、eBPF 和完整 Web 资产的 SHA-256。失败的重建会撤销旧记录。设置 `CARGO_TARGET_DIR` 时，记录随对应输出目录移动。

两个打包入口都要求这份记录与当前干净工作树、提交、版本和实际产物逐项一致；残留的旧 ELF、旧 Web 目录、缺少记录或构建后的修改会被拒绝。打包完成前还会核对复制到暂存目录的产物。`build-provenance.json` 随 tar 包及 Debian 包的 `/usr/share/doc/xgateway/` 一同发布，便于追溯；它是本地构建记录，并非独立签名证明。

打包脚本检查 ELF 架构，并使用提交时间或 `SOURCE_DATE_EPOCH` 固定包时间戳。发行版本 `0.0.1` 生成 `dist/xgateway_0.1.0_amd64.deb` 及 `.sha256`；预发布 `0.0.1-alpha.1` 的 Debian 版本为 `0.0.1~alpha.1`，符合 Debian 预发布排序。打包不安装、不修改构建宿主网络。

## 数据库容量与维护

默认容量目标为 **200 MiB（数据库主文件加 WAL）**。有效页面达到 160 MiB 时，分批裁剪历史，向 128 MiB 回收；健康接口 `/system/health` 的 `storage` 返回实际占用、可复用空间和容量压力。

审计历史同时受 90 天、64 MiB 文档预算、100,000 条存储记录约束，达到任一容量配额就提前清理已完成历史，通常降至 48 MiB / 75,000 条。整库压力下进一步降至 24 MiB / 25,000 条。记录数包含操作、变更、outbox 和 intent，并非仅 `/changes` 条目数。

清理保留未完成操作、待发布 outbox、恢复状态、DHCP 和有效回放 pin。无法腾出配额时，新管理操作返回 `resource_limit`，既有操作完成及关键状态仍可写入。新管理历史还检查主文件和 WAL 的实际占用；WAL 超过 8 MiB 或写入余量不足时暂停接收新的可选记录，空间回收后恢复。过期事件游标按现有协议返回历史已过期，序号不会重用。维护失败会告警和重试，不因清理失败终止网关。

新数据库开启增量空间回收。旧库不超过 16 MiB 时，启动会转换为支持增量回收的格式；更大的旧库先裁剪历史并复用空页，避免启动时执行漫长的全库重建。需要离线收缩时，`maintenance_required=true` 会明确报告。仅升级程序不会立即把已经膨胀的大文件变小。

200 MiB 是历史容量控制目标，**不是阻止所有 SQLite 写入的绝对上限**。关键状态、暂时无法释放的回放历史、长读取占用的 WAL 或一次正在完成的事务可能使实际文件暂时超过目标。系统保留关键状态并报告压力，而不是让 DHCP 和恢复事务因 `SQLITE_FULL` 失败。

流量统计还受分钟/小时行数、终身身份数量和单次写入准入限制；容量不足会缩短可查询历史，不删除已记录的终身累计。具体口径和限制见[流量统计](traffic-accounting.md)。


## 内网回流路由（可选）

如果 xgateway 是某个 VLAN 的默认网关，而三层 Core 仍负责内网 VLAN 互访，可在对应 LAN 配置，例如：

```yaml
lans:
  - name: vlan11
    interface: eth1
    address: 192.168.11.254/24
    internal-routes:
      - destination: 192.168.0.0/16
        via: 192.168.11.1
```

这段仅示例 LAN，其他必填配置照常保留。旧版单 LAN 写法将相同的 `internal-routes` 放在 `lan` 下。省略即保持原行为。本功能不需要 DHCP；下一跳必须在本 LAN，且在任何启用的 DHCP 动态池外。目标 CIDR 不允许默认路由，允许包含直连 LAN 的聚合，较精确的本实例 LAN 网段仍使用直连。多个目标按最长前缀匹配。固定 DHCP 出口绑定仍优先于此功能；不改变固定出口的 fail-closed 设计。

未绑定固定出口的匹配流量绕过代理与 DNS 拦截，Linux 只对该入接口执行专用策略路由，经 Core 原地址转发，不经 WAN SNAT。内网流量从 WAN 意外出接口时丢弃，避免静默回退到 NAT；公网转发维持现有行为。Core 必须能够到达目标且不能把目标再交回 xgateway。经过 Core 的请求与经过 xgateway 的应答仍可能不完全对称；请实测内网两方向的新 TCP 连接及防火墙。现有连接的 conntrack NAT 不被主动清空。

每个启用 LAN 使用专用 IPv4 路由表（20000..20031，根据 LAN 名称排序）和规则优先级 101，要求不被其他软件占用。启用时关闭相应 LAN 的 ICMP redirects（及 all 的 send_redirects），停止时按所有权恢复。配置变更需按正常 service restart 流程，禁止强制杀进程后直接修改路由配置；发现冲突将拒绝启动。Host 状态可核对 internal_routes。修改之前先备份配置，使用 `xgatewayd --check -c /etc/xgateway/config.yaml` 检查，再重启；在一个非关键客户端验证后逐步推广。


### 跨子网 PBR 与自动回程网关（可选）

当上游路由器通过 PBR 将其他网段的客户端流量送到 xgateway LAN 时，可以配置回程下一跳，而无需手工维护主路由表：

```yaml
lans:
  - name: vlan11
    interface: eth2
    address: 192.168.11.2/24
    return-gateway: 192.168.11.1
```

其他必填配置照常保留。旧版单 LAN 可在 `lan` 下使用相同字段。省略 `return-networks`（或空列表）时，覆盖 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`；同时启用多个 LAN 时，必须显式指定互不重叠的 RFC1918 范围。网关必须是该 LAN 的可用地址，且在 DHCP 动态池和静态租约之外；不依赖 DHCP。已有 `internal-routes` 保留，按原入接口优先级处理特殊目的地址。

回程策略对匹配目标地址生效（不限制入接口），主表的等长直连路由及更具体路由优先，其余转发到配置的回程下一跳；专用路由缺失时不回退至 WAN 默认路由。私网目标绕过代理和 WAN SNAT，固定 DHCP 出口绑定保持原有优先级。普通直连 LAN 和公网流量保持原行为。跨子网客户端按实际源 IP 统计，不能将 Core 的 MAC 当作客户端 MAC。必须确认 Core 已掌握对应网段的路由，不会把回程流量再次 PBR 到 xgateway。此功能仅支持由 xgateway 所管理 LAN 作为 PBR 入口，不是 WAN 单臂代理模式。

专用回程表为 20100..20131（按 LAN 名称固定排序），规则优先级 102、103、104；不得与其他路由策略重复。主表不写入；冲突时拒绝启动。启动和停止按所有权管理规则及路由，需通过正常服务重启应用修改，不能强制杀进程后直接修改配置。管理 API `/system/host` 的 `policy_routing.return_routes` 报告每个回程表的规则及路由同步状态。
