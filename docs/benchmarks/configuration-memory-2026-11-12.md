# 配置热更新内存优化实现与验证

基线为 `main` 的 `3ff67ff0f4042f383df327438976c8bd1994440b`，包含 PR #28。实现保留规则首次匹配、旧连接定义、原子发布和持久恢复流程，默认配置内存预算仍为 512 MiB。

## 实现变化

- RuleSet 按不可变内容共享。分类、总表及 Geosite 属性条目持有同一 matcher 的引用；候选修改采用写时复制，未变 provider 不被深拷贝。解析缓存最多保存 128 个弱引用，不延长内容生命周期。
- 远程内容未变时复用原解析对象和输入，在解析、编译及 staging 之前结束准备，继续经过 supervisor 的代际复核和 operation 完成流程。检查成功推进调度时间；现有提交末尾的无变化保护继续保留。
- 自动更新只选择到期 provider。同一批保持原子发布，成功刷新保留其他 provider 的调度及失败状态；失败按阶段退避，内存受阻时采用配置的最长退避。
- 历史保存规则原文、目标映射、组与节点的展示定义及节点摘要。provider、完整配置和编译索引不进入历史；节点明文密码和预编译密钥缓存也不进入历史。
- 旧传输对象单独保留，确认无引用并经过宽限期后释放；轻量元数据保留 24 小时。仍有在途读者的实际对象继续计费。不能为了腾额度回收仍被引用的旧连接定义。
- 配置账本跟踪原始输入、解析内容、编译规则、候选、读者及运行历史的对象生命周期，共享载荷只计一次。解析条目构建和编译具有准备限额，取消或失败释放预留，候选转为生效配置不重复计费。
- 内核引用通过 FLOW 和 SESSION_META 的独立 bucket cursor 分批收集；切换 generation 时重启扫描轮次。用户态单独读取会话代际，避免公开列表的 10,000 行投影上限。未完成的轮次不提供缺席证据。

本次采用共享 matcher 引用实现载荷去重，分类和属性不再复制字符串；没有为此引入新的编号 arena 或全局字符串驻留池。后续若要替换引用布局，应继续通过本基准和规则差分验证，而不是假定某种布局必然更省。

## 可复现的分配对比

数据由 [configuration-memory.rs](../../xgateway/examples/configuration-memory.rs) 在进程内生成：每组包含一个 `cn` 分类、指定数量的根域名，每四条增加一个 `ads` 属性。两版使用相同源码、相同输入和 Rust 工具链，构建模式均为 dev。每种规模、每个版本各测一次；输入生成不计入存活分配增量，RSS 包含输入。

表中单位为 MiB，箭头为基线 → 优化版。

| 规则条数 | 解析后 provider 存活分配 | 克隆整个 RuleSet 新增堆分配 | provider 与克隆同时存在时的 RSS |
| --- | --- | --- | --- |
| 10,000 | 2.81 → 2.03 | 2.42 → 0.00 | 9.82 → 6.09 |
| 100,000 | 26.40 → 19.04 | 24.50 → 0.00 | 65.92 → 28.67 |

[原始结果与编译信息](configuration-memory-2026-11-12.json)保存字节数、输入大小、编译索引存活分配和源码摘要。

0 字节指 RuleSet 克隆共享已有载荷，不代表整个更新过程不分配内存。provider 名称映射、下载缓冲、变化内容及新索引仍需要空间。RSS 同时受分配器影响；这些结果不能代替用户真实规则库的 daemon 峰值测量，也没有证明吞吐率变化。

复现方式：在基线 worktree 中复制这个新增 example，再对基线和候选分别执行以下命令，将每版生成的二进制分开保存，避免共享 target 目录覆盖结果。

```sh
cargo build --locked -p xgateway --example configuration-memory
target/debug/examples/configuration-memory 10000
target/debug/examples/configuration-memory 100000
```

现有 `rules-memory` 和真实 daemon 重载基准继续保留，分别覆盖索引结构与完整网关路径；本次新增 example 专门测量 Geosite 解析载荷和规则对象克隆。

## 配置与观测

以下字段已实现，示例见 [config.example.yaml](../../config.example.yaml)。修改这些运行参数需要重启；保持默认值即可使用共享和回收改造。

```yaml
runtime:
  config-memory-limit-mib: 512
  preparation-concurrency: 1
  retired-grace: 30s
  provider-retry-max: 30m
```

`retired-grace` 只控制无引用旧传输上下文的最短宽限期，实际释放还需要完整扫描确认。规则查询元数据及 SQLite 档案的 24 小时保留期独立处理。

`GET /system` 的 `config_memory` 返回计费口径、使用量、准备预留、额度、余量、超限状态和扫描是否仍在进行。概览页展示这些数据，并兼容缺少新字段的旧 daemon。审计详情在所选行下展开，直接展示错误码和错误信息。

新增 Prometheus 指标为 `xgateway_configuration_estimated_bytes`、`xgateway_configuration_reserved_bytes`、`xgateway_configuration_budget_bytes` 和 `xgateway_configuration_reference_scan_pending`，不增加逐代际的无界标签。

这些限额约束配置资源的估算，不能解释为进程 RSS 上限。容器元数据、配置对象和正则等仍含估算项，底层解码器的瞬时分配、分配器缓存以及代理、SQLite、内核 map 的空间需要与账本分开看。启动允许存量超预算配置继续加载，但会告警并在观测中显示更新受限。

## 验证结果

- 工作区 Rust 测试通过，包括主库 602 项；新增回归覆盖共享对象与写时复制、100 次相同检查、解析限额复位、编译限额、候选预留取消与转移、历史读者及脱离快照的规则/传输读者计费、运行对象与元数据分开回收，以及运行参数校验。
- Clippy 使用 `--workspace --all-targets --locked -- -D warnings`，格式检查通过。
- 隔离 Linux 6.12 VM 的 verifier、透明代理、单及多 LAN 包路径、管理 API 和真实 daemon 启停通过。verifier 回归新增 12,001 条 FLOW 和只存在于 SESSION_META 的代际，验证跨公开采样上限的扫描、代际切换重启轮次及旧引用清除。
- 前端契约检查、类型检查、构建和 16 项测试通过。Chromium 验证 50 行审计中的行内详情、错误可见性、移动端键盘开关、内存估算面板和旧 daemon 兼容，无页面异常。
- 发布脚本 12 项和部署 helper 11 项测试通过。

当前没有将新版部署到用户网关。针对最初报错规则库的实际占用和热更新余量，需要在运行新版后读取 `config_memory` 并按同一配置测量 daemon；合成数据的节省比例不作为该规则库的保证。
