# 后端十轮增量审查

起点：草稿 PR #41 的 `d0793a9f86c65c039808374e2e961d36a966a50e`。每轮限定一个可独立验证的改进；协议、配置发布一致性、真实内核验证不因提速而降级。所有本地测试使用隔离环境，不连接真实网关。

## 1. 目标采集写侧：避免每个检查点反复编译 SQL

同一批中检查点存在性 SQL 完全相同。复用事务内预编译语句；容量预检、溢出计数、回滚和提交边界不改。

验证：`cargo test -p xgateway --lib traffic:: --locked`。test result: ok. 46 passed; 0 failed; 0 ignored; 0 measured; 595 filtered out; finished in 1.17s

## 2. 客户端及节点排行榜：只给 Top N 生成计数 JSON

先对现有聚合及键比较，截断后再填响应。保持相同计量口径、原有并列次序、总行数和截断标记。检查客户端与分节点排名及大整数测试。

验证：`cargo test -p xgateway --lib traffic:: --locked`。test result: ok. 46 passed; 0 failed; 0 ignored; 0 measured; 595 filtered out; finished in 1.64s

## 3. SSE 回放：每条业务事件只编码一次

首批、分页回放、实时追赶原来分别先序列化计预算，再序列化输出。统一逻辑，先完整检查整批上限，超限仍发送原重同步信号，不发送半批；照常保留事件类型与游标。

验证：`cargo test -p xgateway --lib events --locked`。test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 627 filtered out; finished in 0.36s

## 4. 配置变更通知：队列有界，溢出请求全量重扫

监控线程不可阻塞，也不能因为队列满就静默漏掉一次真正的写入。保留正常路径过滤，使用固定容量，满队列、原生重扫通知和 watcher 错误走独立的合并信号；读打开事件仍忽略。用极小容量验证溢出边界。

验证：`cargo test -p xgateway --lib config_watch --locked`。test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 638 filtered out; finished in 0.10s

## 5. 配置监听目录：注册成功才记账，注销失效目录

启动和配置发布共用同一个目录同步逻辑，空父目录统一为当前目录。注册失败不污染已监听集合，下一次同步仍能重试；已经不再使用的目录注销。用真实本地 watcher 检查失败后可重试。

验证：`cargo test -p xgateway --lib config_watch --locked`。test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 638 filtered out; finished in 0.10s

## 6. 规则集自动刷新：把故障和退避限制在一个规则集

定时任务每次取最早到期的一个，发布仍走原有候选、提交和回执路径。失败只退避该项，其他到期项下一轮可继续。手动整批操作不变；代价是多个变化可能形成多个发布代次。补足同批一坏一好的调度回归。

验证：`cargo test -p xgateway --lib providers --locked`。test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 636 filtered out; finished in 0.03s

## 7. 持久签名：统一十六进制编码，避免逐字节分配

候选内容、规则代次归档、幂等签名共用定长 SHA-256 小写十六进制编码。一趟写入预分配字符串，保留已有字节格式，避免让新版本无法读取旧记录。

验证：`cargo test -p xgateway --lib api:: --locked`。test result: ok. 144 passed; 0 failed; 0 ignored; 0 measured; 502 filtered out; finished in 0.63s

## 8. 幂等请求：移除手写的递归 JSON 重建

归一化交给 serde_json 的对象排序，数组次序不动；参数仍忽略 wait、按键值排序。加入先前格式的固定哈希样本，验证和已存签名完全兼容。

验证：`cargo test -p xgateway --lib api:: --locked`。test result: ok. 144 passed; 0 failed; 0 ignored; 0 measured; 502 filtered out; finished in 1.63s

## 9. native watcher 回归：用同队列的真实事件作结束屏障

原测试读完后赌 100 ms 内通知都来齐；改为等待同一个 inotify watcher 里、最后一次读之后写入另一文件的变更，并检查此前全部相关事件。保留三次真实读与 OPEN 断言，也不缩减实际内核覆盖。

验证：`cargo test -p xgateway --lib config_watch --locked`。test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 640 filtered out; finished in 0.00s

## 10. 202 异步操作测试：显式暂停任务，再验证断开后完成

去掉 mock 在成功路径上的统一定时器。专门用例通过通知放行，先验证客户端收到 202 并丢弃响应时任务尚未结束，再观察任务进入终态、执行且只执行一次。等待真实完成而非固定睡 150 ms。

最终交叉复核：目录监听的单个注册失败不应挡住后续可用目录；先尝试所有新目录，失败时暂不移除旧目录并保留重试资格。补部分失败验收。

最终本地验收：Rust workspace：675 项通过，14 项需额外前置条件而忽略。 Python 部署和打包 26 项通过；格式与 Clippy（-D warnings）通过。真实系统未变更，内核 VM 以 GitHub CI 单独验收。
