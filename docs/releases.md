# Binary 发布

发布由 Changesets 和 GitHub Actions 管理。正式发布分支为 `main`，日常开发在独立分支进行。Rust workspace、daemon 和 CLI 统一使用一个产品版本。

```mermaid
flowchart LR
  A[开发分支提交代码和 changeset] --> B[代码 PR 合并到 main]
  B --> G[main 完整 CI]
  G --> V[Actions 更新指向 main 的版本 PR]
  V --> C[版本 PR 合并到 main]
  C --> L[版本一致性与 CI 门禁]
  L --> D[amd64 / arm64 编译]
  D --> E[SHA256 校验]
  E --> F[GitHub Release]
```

## 一次性设置

在仓库 **Settings → Actions → General → Workflow permissions** 勾选 **Allow GitHub Actions to create and approve pull requests**。工作流自行申请 `contents: write` 和 `pull-requests: write`，使用 GitHub 提供的 `GITHUB_TOKEN`；无需配置 npm token。

Node 24 和 npm 用于版本管理，pnpm 11.25.0 构建 Web 后台。根 `package.json` 和 `web/package.json` 均为 private，不发布 npm 包；Node 和 pnpm 不是网关运行时依赖。

JavaScript Actions 使用已确认支持 Node 24 的固定版本；`setup-node` 的 `node-version` 单独控制项目构建工具。CI 与发布 runner 固定为 `ubuntu-24.04`，arm64 包使用 `ubuntu-24.04-arm`，避免 `ubuntu-latest` 自动迁移影响工具链或 glibc 基线。

## 提交变更

```bash
npm ci --ignore-scripts
npm run changeset
```

选择产品 `xgateway` 和 `patch`、`minor` 或 `major`，填写变更说明。把生成的 `.changeset/*.md` 与代码一同提交到开发分支，通过代码 PR 合并到 `main`。开发分支上的提交不会启动发布工作流。

代码 PR 合并到 `main` 后，Actions 生成或更新标题为 `chore: release xgateway v<VERSION>` 的版本 PR，分支为 `changeset-release/main`，目标是 `main`。版本 PR 会：

- 消费待发布的 changeset，生成 `CHANGELOG.md`。
- 同步 `package.json`、`package-lock.json`、Cargo workspace version 和 `Cargo.lock` 中三个本地 crate 的版本。
- 使用 `Kenneth <kenneth@kenx.cc>` 提交版本修改。

产品版本见根 `package.json`，历史变更见 `CHANGELOG.md`。代码 PR 不手工修改版本号；版本 PR 消费待发布的 changeset 并统一升级产品版本。审阅并把版本 PR 合并到 `main` 后，Actions 自动开始发布。管理 API 路径版本 `/api/v1`、API 文档修订号和产品版本分别管理。

GitHub 默认 `GITHUB_TOKEN` 创建或更新版本 PR 时，PR CI 会等待人工批准。在版本 PR 页面点击 **Approve workflows to run** 后开始运行；这与上面的允许 Actions 创建 PR 设置是两项不同的要求。

版本 PR 合并到 `main` 后，由正常 push 触发 core CI，无需上述 PR 工作流批准。验证通过后才启动发布构建，而非先构建再等待 CI。

## Release 产物

| 架构 | 编译 runner | tar 包 | Debian 包 |
|---|---|---|---|
| amd64 | `ubuntu-24.04` | `xgateway-v<VERSION>-x86_64-unknown-linux-gnu.tar.gz` | `xgateway_<VERSION>_amd64.deb` |
| arm64 | `ubuntu-24.04-arm` | `xgateway-v<VERSION>-aarch64-unknown-linux-gnu.tar.gz` | `xgateway_<VERSION>_arm64.deb` |

两种架构分别原生编译，使用锁定的 Cargo 依赖、nightly `2026-10-13` 和经 SHA256 校验的 bpf-linker `0.11.1`。eBPF 与用户态产物取自相同的 commit，并针对对应架构设置 BPF cfg。Tar 与 Deb 通过共同的 `release_artifacts.py` 校验版本和 ELF 架构；Deb 由 `dpkg-shlibdeps` 推导真实动态库依赖。

构建工作流先按 `web/pnpm-lock.yaml` 安装依赖、进行 TypeScript 检查并生成 Vite 静态产物，然后完整打入两个架构的 Deb/tar。`core` 工作流包含独立的 Web 编译 job；页面缺失或编译失败会阻止完整工作流成功。后台产品版本取自 daemon，`web/package.json` 不参与 Changesets 版本递增。

`Package preview` 按需手动运行。在 **Actions → Package preview → Run workflow** 中选择工作分支；GitHub 将该分支固定为一次运行的 commit SHA，再调用同一套 `build-packages.yml`，生成两个架构的 tar、Deb 和校验文件。产物在该 run 的 Artifacts 中下载，不创建 tag 或 GitHub Release。

修改打包、部署工具或发布构建时，可以合并前手动生成预览包。预览包使用所选提交的当前产品版本；正式 Release 自动构建完整双架构产物。

## PR 检查

| 提交场景 | 自动运行 |
| --- | --- |
| 工作分支 push，尚未创建 PR | 无 |
| 仅前端实现变更的 PR（不含共享契约） | 文件分流 + Web 类型检查与构建 |
| Rust、eBPF、构建脚本、部署工具或示例配置变更的 PR | 文件分流 + core 完整检查 |
| 工作流、`web/src/api/contract.json` 或同时修改前后端的 PR | 文件分流 + Web + core |
| 仅 `docs/openapi.json` 变更的 PR | 文件分流 + core（核对生成契约） |
| 其他仅文档/changeset 变更的 PR | 文件分流，Web/core 跳过 |
| 纯版本 PR | 版本/锁文件同步与严格内容校验，不重复运行 Web/core |
| 纯版本 PR 合并到 `main` | 仅在直接父提交已经通过完整主线 CI 时复用结果，否则完整检查 |
| 其他合并到 `main` | 仅复用已证明同一 Git tree 的 PR 组件检查，未验证组件执行全量；CI 成功后 Changesets 处理版本 PR/发布 |

工作分支不再同时运行 push 和 PR 两套检查；同一 PR 的新提交会取消旧检查。无法确定变化范围或父提交验证失败时执行 Web/core。`core` 和 `web` 检查名称保留；建议以始终运行的 `CI gate` 作为必需检查，明确验证每个应执行 job 的结果。

`main` 的检查按 commit 独立运行，不因后续提交取消；版本快速路径只允许 Changesets 生成的普通稳定版递增版本字段、changelog 新版本条目及消费的 changeset Markdown；不允许依赖、代码、配置或工作流变动。`main` 必须取得直接父提交完整 CI（含 Linux 6.12 VM）成功的证明，若无法核实则回退完整 CI。发布始终要求目标 commit 的主线 CI 已成功。

普通合并可按组件复用已经通过的同仓库非 draft PR 检查：必须关联唯一的已合并 PR、其精确 base/head、成功的 CI run/attempt、实际执行的 Web 或 Linux VM，以及隔离 gate 记录的 synthetic merge tree。GitHub 的 Git commit 对象必须证明该 tree 与 main 的 tree 完全相同。修改工作流或 CI 判定脚本、无法下载/验证证明、PR 非直接合并或任何 API 异常都回退完整检查。版本快速路径的父提交也必须有完整组件验证（实际执行或重新核实的 PR 证明）。证明只保留 14 天，过期后不复用。

CI 和发布固定相同的 Rust 1.101.0，更新时同时调整两处工作流，避免稳定版自动升级导致 release 依赖 cache 全部失效。正式构建把已固定的 nightly 和校验过的 BPF linker 准备与 native 编译重叠，仍等待准备成功才编译 eBPF，保持双架构、原有 release profile/LTO 和包来源校验。Runner 已有 dpkg/binutils 时不再执行无意义的 apt 升级。

Deb 包安装路径和首次配置工具见 [部署说明](deployment.md)。推荐 Debian 13 用 `apt install ./xgateway_<VERSION>_<ARCH>.deb` 安装。预发布版本的第一个 `-` 在 Debian 版本中替换为 `~`，例如 `0.0.1-alpha.1` → `0.0.1~alpha.1`。

每个压缩包包含：

```text
xgateway-v<VERSION>-<TARGET>/
  bin/xgatewayd
  bin/xgatewayctl
  lib/xgateway-ebpf
  share/xgateway/ui/index.html
  share/xgateway/ui/assets/
  config.example.yaml
  deploy/xgateway.service
  docs/
  README.md
  CHANGELOG.md
  INSTALL.md
```

Release 同时提供四个包各自的 `.sha256` 和汇总 `SHA256SUMS`。GNU binary 要求 glibc **2.39+**、Linux **6.12+**；支持 Debian 13。安装时配套使用同一个 Release 的 daemon 和 eBPF，tar 的部署步骤见包内 `INSTALL.md`，Deb 由包安装和 `xgateway-setup` 处理。

## 发布与重试

工作流在主线 core CI 成功后触发，且在双架构构建前验证实际发布源 commit 的 CI 及版本。已有 tag/draft 的 commit 不变；尚无 tag/draft 时固定首次引入该产品版本的主线 commit。完成两种架构的构建和 tar/Deb 制作后，再核对 CI 与固定来源，创建 draft、上传并校验全部资产，最后公开 Release。构建或上传失败会使 Actions 报错，不公开缺少架构、Deb/tar 或校验文件的 Release。

`GITHUB_TOKEN` 创建 tag 不会触发另一个 workflow，因此构建和上传都在同一个发布 workflow 中完成。

失败后从 Actions 对应 run 页面选择 **Re-run all jobs**。已有 draft 或 tag 时继续使用原 tag 的 commit，不移动 tag；已公开的版本会跳过。发布完成后，下一次发布提交新的 changeset。手动 Run workflow 只在 main 上启用，也必须验证对应的主线 CI，未通过时不会启动打包。

只有 `main` 触发发布工作流；代码和版本修改均通过 PR 合并到 `main`。将来更换发布分支时，同时更新 `.changeset/config.json` 的 `baseBranch` 和 `.github/workflows/release.yml` 的 workflow_run 分支、job 条件、版本 PR 的 base branch，以及 CI 来源验证。
