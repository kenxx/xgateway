---
"xgateway": patch
---

支持通过 URL 显式配置 UDP、TCP、DoH 和 DoT DNS 上游，上游协议独立于客户端连接方式。所有协议遵循 DIRECT/代理组策略，支持域名 bootstrap 和 TCP/TLS/HTTPS 连接复用，并在后台展示协议与配置说明。

修复 SS2022 仅发送目标地址的首包随机使用零 padding 导致的偶发连接失败，保留服务器先发数据的协议支持。
