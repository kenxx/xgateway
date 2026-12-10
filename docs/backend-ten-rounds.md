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
