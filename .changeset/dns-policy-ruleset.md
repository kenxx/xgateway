---
"xgateway": patch
---

支持在 DNS policy 中通过 `rule-set:provider-name` 或 `RULE-SET:provider-name` 引用已配置的规则集，复用预编译的域名匹配索引选择 DNS 上游。仅显式配置的 DNS policy 参与匹配，混合集合忽略 IP 规则，并校验引用的 provider 名称。补充配置示例与使用说明。
