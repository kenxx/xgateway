# Binary 发布

发布由 Changesets 和 GitHub Actions 管理。正式发布分支为 `main`，日常开发在独立分支进行。Rust workspace、daemon 和 CLI 统一使用一个产品版本。

```mermaid
flowchart LR
  A[开发分支提交代码和 changeset] --> B[代码 PR 合并到 main]
  B --> V[Actions 更新指向 main 的版本 PR]
  V --> C[版本 PR 合并到 main]
  C --> D[amd64 / arm64 编译]
  D --> E[CI 与 SHA256 校验]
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

代码 PR 合并到 `main` 后，Actions 生成或更新标题为 **chore: release xgateway** 的版本 PR，分支为 `changeset-release/main`，目标是 `main`。版本 PR 会：

- 消费待发布的 changeset，生成 `CHANGELOG.md`。
- 同步 `package.json`、`package-lock.json`、Cargo workspace version 和 `Cargo.lock` 中三个本地 crate 的版本。
- 使用 `Kenneth <kenneth@kenx.cc>` 提交版本修改。

当前首发 changeset 为 patch，未发布的版本基线为 `0.0.0`，第一个正式版本为 `0.0.1`。代码 PR 保留这个 changeset 和 `0.0.0` 版本；版本 PR 才消费 changeset 并升级到 `0.0.1`。审阅并把版本 PR 合并到 `main` 后，Actions 自动开始发布。管理 API 的协议版本 `v0.2` 与产品发布版本分别管理。

GitHub 默认 `GITHUB_TOKEN` 创建或更新版本 PR 时，PR CI 会等待人工批准。在版本 PR 页面点击 **Approve workflows to run** 后开始运行；这与上面的允许 Actions 创建 PR 设置是两项不同的要求。

版本 PR 合并到 `main` 后，由正常 push 触发现有 core CI，无需上述 PR 工作流批准；发布工作流等待 `main` 上相同 commit 的 push core CI 成功才公开 Release。

## Release 产物

| 架构 | 编译 runner | tar 包 | Debian 包 |
|---|---|---|---|
| amd64 | `ubuntu-24.04` | `xgateway-v<VERSION>-x86_64-unknown-linux-gnu.tar.gz` | `xgateway_<VERSION>_amd64.deb` |
| arm64 | `ubuntu-24.04-arm` | `xgateway-v<VERSION>-aarch64-unknown-linux-gnu.tar.gz` | `xgateway_<VERSION>_arm64.deb` |

两种架构分别原生编译，使用锁定的 Cargo 依赖、nightly `2026-10-13` 和经 SHA256 校验的 bpf-linker `0.11.1`。eBPF 与用户态产物取自相同的 commit，并针对对应架构设置 BPF cfg。Tar 与 Deb 通过共同的 `release_artifacts.py` 校验版本和 ELF 架构；Deb 由 `dpkg-shlibdeps` 推导真实动态库依赖。

构建工作流先按 `web/pnpm-lock.yaml` 安装依赖、进行 TypeScript 检查并生成 Vite 静态产物，然后完整打入两个架构的 Deb/tar。`core` 工作流包含独立的 Web 编译 job；页面缺失或编译失败会阻止完整工作流成功。后台产品版本取自 daemon，`web/package.json` 不参与 Changesets 版本递增。

`Package preview` 改为按需手动运行，避免每次更新 PR 都重新构建两种架构。合并本工作流后，在 **Actions → Package preview → Run workflow** 中选择工作分支；GitHub 将该分支固定为一次运行的 commit SHA，再调用同一套 `build-packages.yml`，生成两个架构的 tar、Deb 和校验文件。产物在该 run 的 Artifacts 中下载，不创建 tag 或 GitHub Release。首次在 `main` 合并 `workflow_dispatch` 定义后，手动入口才会出现。

修改打包、部署工具或发布构建时，可以合并前手动生成预览包。未发布基线下的预览包版本为 `0.0.0`，正式首发仍由 main 的版本 PR 生成 `0.0.1`；正式 Release 始终自动构建完整双架构产物。

## PR 检查

| 提交场景 | 自动运行 |
| --- | --- |
| 工作分支 push，尚未创建 PR | 无 |
| 仅前端变更的 PR | 文件分流 + Web 类型检查与构建 |
| Rust、eBPF、构建脚本、部署工具或示例配置变更的 PR | 文件分流 + core 完整检查 |
| 工作流修改或同时修改前后端的 PR | 文件分流 + Web + core |
| 仅文档/changeset 变更的 PR | 文件分流，Web/core 跳过 |
| 合并到 `main` | Web + core 完整检查；Changesets 处理版本 PR/发布 |

工作分支不再同时运行 push 和 PR 两套检查；同一 PR 的新提交会取消旧检查。文件分流失败时仍执行 Web/core，并保留分流失败状态。`core` 和 `web` 检查名称保留，跳过的 job 有明确状态。

`main` 的检查按 commit 独立运行，不因后续提交取消；发布流程等待目标版本 commit 的完整 push CI 成功。该约束保证优化 PR 开销后仍能验证正式发布来源。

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

工作流先完成两种架构的构建和 tar/Deb 制作。发布阶段核对 core CI、固定 tag 对应的 commit，再创建 draft、上传并校验全部资产，最后公开 Release。构建或上传失败会使 Actions 报错，不公开缺少架构、Deb/tar 或校验文件的 Release。

`GITHUB_TOKEN` 创建 tag 不会触发另一个 workflow，因此构建和上传都在同一个发布 workflow 中完成。

失败后从 Actions 对应 run 页面选择 **Re-run all jobs**。已有 draft 或 tag 时继续使用原 tag 的 commit，不移动 tag；已公开的版本会跳过。发布完成后，下一次发布提交新的 changeset。

只有 `main` 触发发布工作流；代码和版本修改均通过 PR 合并到 `main`。将来更换发布分支时，同时更新 `.changeset/config.json` 的 `baseBranch` 和 `.github/workflows/release.yml` 的 push 分支、job 条件、版本 PR 的 base branch。
