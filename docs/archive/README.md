# 历史资料

以下文档保留设计演进和已完成验证的上下文，不随发行包分发：

- [核心设计 v0.3](design-v0.3.md)：早期单 LAN 设计；多 LAN、持久 TCP 保护和资源管理已继续演进。
- [2026-10-20 审查清单](problem.md)与[工程修复记录](engineering-fixes.md)：对应当时审查基线，不能用作当前未解决问题清单。
- [FD 过载恢复验证](fd-recovery-results.md)：特定内核、限额和测试条件下的结果。

现行架构、API 和部署契约分别见[代码结构](../architecture.md)、[管理 API](../api-v0.2.md)和[部署说明](../deployment.md)。旧 API v0.1 草稿已移除，需要时可从 Git 历史查阅。
