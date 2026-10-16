# Vendored Shadowsocks transport

`shadowsocks/` contains the published `shadowsocks` **1.25.0** crate from
[crates.io](https://crates.io/crates/shadowsocks/1.25.0), under its original
[MIT license](shadowsocks/LICENSE). The normalized published `Cargo.toml`, source,
upstream README, and tests are retained; `Cargo.toml.upstream` preserves the
published manifest. The unused `env_logger` development dependency is omitted
from the build manifest so the boundary unit test can run under the workspace
lockfile; production dependencies are unchanged. The registry bookkeeping and its standalone
lockfile are omitted. The workspace lockfile controls dependency resolution.

Upstream source commit: `ab388c7466d21f979430e33cc9ef10e22fb05955`, path
`crates/shadowsocks` in
[shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust/tree/ab388c7466d21f979430e33cc9ef10e22fb05955/crates/shadowsocks).

Published crate archive SHA-256:
`e2065b026dbe4f47048eca384adf07f693bf901050d80abd3adb7b2422709b2d`.

The only production patch is in `src/relay/mod.rs`: header-only SS2022 TCP
requests draw padding from **1..=900**, replacing upstream's **0..=900**.
SIP022 requires padding when no application payload accompanies the header;
upstream's server correctly rejects the zero-padding outcome, causing intermittent
connection failures. Nonempty payload handling, encryption, authentication,
replay protection, and the remainder of the upstream source are unchanged.
The shared helper also supplies padding for empty UDP payloads; the nonzero
range remains valid for those packets.

The sampler is extracted into a private helper so its lower boundary is tested
with a deterministic RNG, rather than relying on random test repetitions. The
test `relay::tests::header_only_padding_has_nonzero_minimum` fails with the
original zero-inclusive range.

The workspace uses `[patch.crates-io]` to apply this copy. Remove the patch and
vendored crate after an upstream release provides the same fix.

Run the padding regression with the workspace dependency graph:

```sh
cargo test -p shadowsocks --lib --locked relay::tests::header_only_padding_has_nonzero_minimum
```
