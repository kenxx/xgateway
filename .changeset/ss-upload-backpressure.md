---
"xgateway": patch
---

修复 SS2022 TCP 在发送背压下丢失字节的问题：保存待发送加密帧的原始明文长度，避免把 Tokio 后续追加、尚未发送的字节误报为已发送，导致上传等流量的 TLS bad-record-MAC 错误。
