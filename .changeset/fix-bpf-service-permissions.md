---
"xgateway": patch
---

补齐 systemd 服务的 CAP_PERFMON，并移除常驻 daemon 对 CAP_SYS_ADMIN 的依赖：TCX 查询直接读取程序 ID，保护程序恢复通过程序/link pin 获取 FD；基于已有 FD 验证原 TCP_GUARD map 身份，并原子更新保护 link。提供停止服务后显式执行的一次性旧版程序 pin 迁移命令。

修复宿主策略路由检查，将 ip -N -j 返回的数值类型 2（包括数字和字符串）识别为 local 路由，避免 host_state 误报降级及重复规划路由修复。
