# xgateway

## 0.0.1

### Patch Changes

- 5663e56: 提供管理 API v0.2、xgatewayctl、持久操作和审计、配置候选、稳定分页及 SSE 恢复。
  
  代理 session 具有不可变归属，TCP 终止使用持续内核保护，UDP 终止保留共享 socket；统计按 generation 区分。
  
  增加由 Changesets 驱动的 GitHub Actions 发布：生成版本 PR，合并后构建 Linux amd64/arm64 的 daemon、CLI 和 eBPF，发布带 SHA256 校验文件的 GitHub Release。
  
  按职责拆分运行时、管理 API、持久化、代理会话、BPF 和配置模块。提供 amd64/arm64 Debian 包及首次配置工具，自动处理依赖、私有目录、bpffs 和 systemd 服务；支持配置与数据保留的升级。
  
  增加 pnpm、Vite、TypeScript、React 和 Tailwind CSS 管理后台，提供策略组控制、连接、DNS、DHCP、规则集、配置候选、宿主状态、审计和操作跟踪。由 daemon 同源提供页面，Deb/tar 包含完整静态资源；支持保留已有配置的后台启用工具与只读身份。
  
  更新全部直接 Rust 依赖到当前最新稳定版，同步 Cargo.lock，并适配 Aya、DNS、MMDB、YAML、SQLite、HMAC/SHA 和 Tokio 接口。
