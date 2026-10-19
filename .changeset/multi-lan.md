---
"xgateway": patch
---

支持同一实例服务多个 LAN：新增兼容旧配置的 lans 列表，每个 LAN 独立网关地址、DHCP 地址池、租约与固定绑定，共享 DNS 缓存、规则、出口与 SS 节点。扩展多接口 eBPF、宿主状态修复、配置热更新、管理 API 和后台 LAN 筛选，并迁移旧租约到 default LAN。LAN 之间默认正常路由互通。
