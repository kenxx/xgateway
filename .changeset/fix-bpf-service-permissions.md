---
"xgateway": patch
---

补齐 systemd 服务的 CAP_PERFMON 和 CAP_SYS_ADMIN：允许 eBPF 验证器所需的特权指针检查，并支持 Aya 的 TCX 查询及保护程序恢复中按 ID 获取程序 FD。

修复宿主策略路由检查，将 ip -N -j 返回的数值类型 2（包括数字和字符串）识别为 local 路由，避免 host_state 误报降级及重复规划路由修复。
