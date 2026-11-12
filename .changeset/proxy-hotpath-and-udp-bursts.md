---
"xgateway": patch
---

优化代理转发与流量统计热路径，复用 UDP 载荷和 SS 节点配置，修复 SS2022 UDP 密码缓存键，改善 TCP 下载与短连接性能，并为 UDP 突发缓冲设置共享内存预算。新增丢包诊断及可复现的 benchmark；远端 shadowsocks-rust 服务的缓存缺陷需在对应服务端同步修复。
