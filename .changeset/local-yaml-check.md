---
"xgateway": patch
---

Make xgatewayd --check validate only the local YAML syntax, schema and static configuration constraints, without network access or reading provider, cache or token files. Full dependency validation remains part of startup and reload.
