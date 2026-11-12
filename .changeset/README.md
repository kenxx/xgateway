# Changesets

发布分支是 `main`，整个 Rust workspace 作为一个产品 `xgateway` 统一版本。

产品版本见根 `package.json` 与 `CHANGELOG.md`。每次用户可见的修改添加相应 changeset，版本 PR 统一递增产品版本。

```bash
npm ci
npm run changeset
```

选择 `xgateway` 和 `patch` / `minor` / `major`，填写用户可见的变更说明，把生成的 Markdown 文件与代码一同提交到开发分支，通过 PR 合并到 `main`。

代码 PR 合并到 `main` 后，Actions 自动维护 `changeset-release/main` → `main` 的版本 PR。再把版本 PR 合并到 `main`，Actions 编译 Linux amd64、arm64 的发布包并上传 GitHub Release。无需手动改 Cargo 版本或创建 tag，也不发布到 npm/crates.io。

详细流程见 [发布说明](../docs/releases.md)。
