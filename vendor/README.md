# Vendored Shadowsocks transport

`shadowsocks/` contains the published `shadowsocks` **1.25.0** crate from
[crates.io](https://crates.io/crates/shadowsocks/1.25.0), under its original
[MIT license](shadowsocks/LICENSE). The normalized published `Cargo.toml`, source,
upstream README, and tests are retained; `Cargo.toml.upstream` preserves the
published manifest. The unused `env_logger` development dependency and its
optional integration-test initialization calls are omitted so the declared test
targets compile under the workspace lockfile; production dependencies are unchanged.
The registry bookkeeping and its standalone
lockfile are omitted. The workspace lockfile controls dependency resolution.

Upstream source commit: `ab388c7466d21f979430e33cc9ef10e22fb05955`, path
`crates/shadowsocks` in
[shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust/tree/ab388c7466d21f979430e33cc9ef10e22fb05955/crates/shadowsocks).

Published crate archive SHA-256:
`e2065b026dbe4f47048eca384adf07f693bf901050d80abd3adb7b2422709b2d`.

## Local patches

In `src/relay/mod.rs`, header-only SS2022 TCP
requests draw padding from **1..=900**, replacing upstream's **0..=900**.
SIP022 requires padding when no application payload accompanies the header;
upstream's server correctly rejects the zero-padding outcome, causing intermittent
connection failures.
The shared helper also supplies padding for empty UDP payloads; the nonzero
range remains valid for those packets.

The sampler is extracted into a private helper so its lower boundary is tested
with a deterministic RNG, rather than relying on random test repetitions. The
test `relay::tests::header_only_padding_has_nonzero_minimum` fails with the
original zero-inclusive range.

In `src/relay/tcprelay/aead_2022.rs`, the encrypted writer retains each pending
frame's original plaintext length. Tokio's copy routines can append more
plaintext to the same buffer after a write returns `Pending`. Upstream finishes
sending the previously encrypted frame but reports the current input length,
silently consuming the appended bytes without sending them. The patched writer
reports only the saved plaintext length, so the caller submits the remaining
bytes in the next write. This applies to all three SS2022 ciphers and to both
header and subsequent data frames. It prevents byte loss that can corrupt an
inner TLS stream during uploads under backpressure.

The `aead_2022::tests::*pending_growth*` tests force a partial ciphertext write,
then `Pending`, and retry with a longer plaintext buffer. They check the exact
acknowledged length and authenticate/decrypt the complete resulting byte stream.
All three SS2022 ciphers have separate first-frame and later-frame cases; each
case fails deterministically if the writer returns the retry buffer's length.

In `src/relay/udprelay/aead_2022.rs`, the UDP cipher cache owns the
algorithm/key identity instead of retaining a `ServerConfig` key's raw address.
This prevents a freed/reused address from selecting a cipher for old credentials.
Fixed-size key storage avoids allocating on each lookup; lexicographic cache
ordering replaces repeated hashing inside `Ord` and agrees with equality.
ChaCha20 (and optional ChaCha8) cache entries omit the session ID: their UDP
cipher uses the PSK directly. In particular, decryption no longer reads the
still-encrypted session header as a cache key, which previously made almost
every incoming packet create a new entry. AES retains the real authenticated
session ID needed for its derived key. Cache expiry/capacity remain unchanged.

The `udprelay::aead_2022::cache_tests` regressions cover equal keys at different
addresses, replacement credentials at the same address, cipher/session
separation for AES, and 1,000 distinct ChaCha nonces with cache reuse and
rejected tampering/wrong keys. Gateway transport tests separately cover replay
windows and all three methods in both directions. Performance experiments must
vary gateway and server independently: changing the gateway does not patch a
remote upstream server.

Ciphertext construction, authentication, nonce handling, replay protection,
and the SS2022 wire format are unchanged.

The workspace uses `[patch.crates-io]` to apply this copy. Remove the patch and
vendored crate after upstream releases provide all of these fixes.

Run the deterministic regressions and compile all declared maintenance test
targets with the workspace dependency graph:

```sh
cargo test -p shadowsocks --lib --locked
cargo check -p shadowsocks --tests --locked
```

The workspace dependency selects `default-features = false` and
`aead-cipher-2022`; Cargo does not accept `--features` for an excluded package
selected through `-p`.

The retained upstream integration tests use public network destinations and
fixed listening ports. The maintenance check above compiles those targets;
CI runs the local library tests without executing the network integrations.
