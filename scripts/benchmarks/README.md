# Gateway and statistics benchmarks

Run from a checkout with Cargo available:

```sh
git fetch origin main
python3 scripts/benchmark-statistics.py --baseline origin/main --candidate HEAD --repeats 5
```

By default **both revisions** use `Store::sample_traffic` and
`Store::flush_traffic`. This compares changes between two buffered implementations
without attributing the existing batching behavior to a new change. The harness
discards the sampling return value, supporting both the older boolean and the
new committed-counter receipt without changing the submitted samples.
Use `--baseline-mode immediate` explicitly only when comparing against a historical
unbuffered implementation; metadata records this different collection policy.
Pass `--previous <commit>` to include an earlier buffered implementation in
the same trial matrix. Three-way runs rotate the order so each version runs
first once per three repetitions. The previous revision must also expose the
two buffered methods. Raw results record all three exact commit IDs.
For iterative work on the same host and Rust toolchain, `--reuse-builds <run-dir>`
can reuse binaries with matching commit IDs, harness and optimization profile.
Only compilation is skipped; every trial and correctness check runs again.
Binary hashes and their source paths are recorded in metadata. Reuse requires
matching Rust/Cargo versions, harness, collection modes, release-profile settings,
`RUSTFLAGS`, and recorded binary hashes. Old runs lacking these fingerprints
are rejected. `--build-only` prepares binaries without running trials; pass that
run directory to `--reuse-builds` when ready to measure.
The harness changes no production files in the current checkout: it instruments disposable, detached worktrees,
copies their optimized test binaries, and removes those worktrees afterward.
`--source-repo PATH` selects a separate repository containing frozen baseline and
candidate commits while using the harness from this checkout. Honor an existing
`CARGO_TARGET_DIR` to share the optimized dependency build with other benchmarks.

Results, compiler logs and the two binaries are saved under
`target/statistics-bench/<timestamp>/`. `metadata.json` records exact revisions;
`raw.jsonl` contains every trial, `trials/` preserves full test stdout/stderr, and
`summary.json` contains medians plus ratios paired by repetition. Ratios are
candidate/baseline; values below one mean less time, memory, or I/O, depending on
the metric. A zero baseline produces a null ratio. These are paired observations,
not a confidence interval. The
script alternates version order and pins each process to the same CPU when
`taskset` is available; `--cpu N` chooses a specific allowed CPU. Both builds use release optimization, LTO disabled and
16 codegen units. Initial compilation can take several minutes.

Three workloads run at 1, 32 and 256 clients by default:

- `write`: replay 720 five-second samples (one logical hour), then flush.
- `mixed`: the same replay, plus a one-hour minute-resolution traffic report
  and Prometheus traffic exposition every three samples (15 logical seconds).
- `query`: prepare five samples, then time 200 report/metrics pairs. Both
  buffered revisions merge the same bytes from pending samples. Final
  persistence is excluded from query timing.

`--write-samples` and `--query-pairs` override those counts for a smoke run or a
longer trial and are recorded in metadata. Every trial uses the same initial
logical timestamp and advances Tokio time identically.

Each client has an L3 source and a proxy source. Databases are preloaded with
up to 48 hours of minute rows and 31 days of hour rows, capped at 40,000 and
20,000 fixture rows respectively. Setup and cleanup are excluded from timing.
Every queried report and each final durable total is checked against all four
expected L3/proxy upload/download counters. The final check reopens the database
after the flush. CPU time includes all process threads (`getrusage`); latencies
use the real monotonic clock, while Tokio time is advanced to preserve actual
batch deadlines without spending an hour waiting. RSS is measured after setup
and after the workload, not the daemon's steady-state memory footprint.

Keep the result/data directory on the same disk-backed filesystem for both
versions. Linux `/proc/self/io` supplies `write_bytes` (storage-accounted dirty
bytes), `wchar` (bytes passed to write calls) and `syscw` (write calls).
`write_bytes` is not a measurement of physical SSD/NVMe traffic. Compressed
time also changes kernel writeback timing relative to production, so compare
these counters alongside `wchar` and observed commits.

This measures the real SQLite collection and report code, including the new
pending overlay. Synthetic cumulative sources do not exercise `ProxyMeter`
retirement or measure recovery from its capacity limit; use the dedicated
capacity/retirement regression for that correctness claim. This benchmark also
does not measure packet forwarding, encryption, kernel
BPF execution, actual API map scans, network throughput or long-term daemon
memory growth. Shared telemetry scan caching has separate correctness tests;
its live-kernel performance needs a privileged gateway benchmark.


## Full native gateway baseline

`../benchmark-gateway.py` runs the release daemon, matching eBPF ELF, real
transparent forwarding, NAT and an official SS2022 peer inside a disposable
privileged Docker container with `--network none`. It never changes the host
network namespace. The independent statistics harness above remains useful
for repeatable SQLite/report workloads with populated history.

See [the measured main baseline](../../docs/benchmarks/main-baseline-2026-11-11.md)
for prerequisites, exact commands, hardware/resource definitions and limitations.
The baseline includes plain Linux, DIRECT and all three supported SS2022
ciphers, TCP/UDP throughput, packet loss, idle/steady resource use and fresh /
persistent TCP echo latency. Raw iperf JSON is retained alongside process and
container accounting; `summarize-gateway.py` generates medians and CSV.

Use a fresh output directory for every run. The `--without-flowtable` adapter
is an explicit exception for a test kernel lacking nft flowtable, not a
production setting. Keep results obtained with it separate from flowtable-
enabled or differently offloaded baselines. The [upstream analysis](../../docs/benchmarks/openwrt-openclash-analysis-2026-11-11.md)
records pinned OpenWrt, OpenClash, LuCI, mihomo and nlbwmon implementation links.

## UDP / eBPF candidate comparison

`../benchmark-gateway-comparison.py` compares frozen daemon/BPF pairs with the
same container and harness. It alternates version order across three rounds,
then records a continuous 60-second 20Mbps workload for DIRECT and AES128.
`--baseline-ref` / `--candidate-ref` record binary source separately from the
current harness checkout; preserve the matching binary files and hashes. A full
40-character commit ID may name a frozen commit in a separate build repository.
Short names are resolved in the harness checkout.

Use `--image` and `--ss-server` to select one fixed container and peer for both
versions. The peer and daemon/BPF binaries must live inside the checkout mount.
Peers built by `build-ssserver-cache-fix.sh` need
`--ss-single-threaded-implicit`, because their current-thread runtime does not
accept the official multi-threaded binary's `--single-threaded` option.
`--gateway-cpus`, `--client-cpus` and `--server-cpus` record and apply each role's
CPU affinity. `host.json` retains CPU model/topology along with the resource
limits; results from a different host are context, not a paired percentage
baseline.

The default matrix includes six TCP/UDP workloads and fresh/persistent echo.
For a small-packet supplement, select `--cases udp-up-64 udp-down-64`,
`--steady-seconds 0` and optionally `--no-latency`. `--diagnostics` records
additional kernel/process counters. Keep this instrumentation identical for
both versions, and finish all compilation before starting measurements.

`summarize-gateway-comparison.py` validates all rounds, echo counts, database
integrity, binary hashes and the common image/kernel/peer/harness, then emits
CSV and JSON. `--archive` saves compressed raw records and configuration/map
observations to a fresh directory. See [the comparison report](../../docs/benchmarks/udp-ebpf-optimization-2026-11-11.md).
Echo accounting distinguishes successful exchanges, failures and requests skipped
after a deadline or setup failure. Partial trials remain in the output with
`echo_validation: failed`; their successful-request quantiles must not be treated
as an all-success latency comparison. `latency` reports median per-trial CPS and
P50/P95/P99 plus all counts. `gateway_cpu_seconds_per_gbit` divides the gateway
process's measured CPU time by receiver-delivered bytes; the older whole-test
container metric remains available separately.

`udp-allocation.rs` measures only payload allocation using the production
buffer implementation and an allocator counter. It excludes network I/O,
SS and BPF, so its allocation savings are not network throughput savings.

## Management SSE idle cost

`../benchmark-engineering-sse.py` builds the same public-API example against two
frozen revisions in disposable worktrees. Each trial creates a fresh disk-backed
SQLite database with 256 recent audit changes, opens 1, 4, or 32 authenticated
SSE subscriptions, and continuously consumes every response body. It uses the
production router, event stream, and `ControlStore`; the unused data-plane
backend is a stub. There are no TCP sockets, BPF operations, or network traffic.

```sh
export CARGO_TARGET_DIR=/workspace/xgateway/target/engineering-bench-build
python3 scripts/benchmark-engineering-sse.py \
  --source-repo /workspace/xgateway-bench-frozen \
  --baseline BASELINE_COMMIT --candidate CANDIDATE_COMMIT \
  --output /workspace/xgateway/target/sse-build --build-only
# Run only after all compilation and other benchmarks have stopped.
python3 scripts/benchmark-engineering-sse.py \
  --source-repo /workspace/xgateway-bench-frozen \
  --baseline BASELINE_COMMIT --candidate CANDIDATE_COMMIT \
  --reuse-builds /workspace/xgateway/target/sse-build \
  --output /workspace/xgateway/target/sse-results
```

The default window is five real seconds, with three alternating paired repeats
on the same pinned CPU. Registration, ready frames, a 250ms warmup, and a final
live-delivery probe are outside timing. CPU uses all-thread process `getrusage`;
RSS is the benchmark process snapshot, not whole-daemon memory. Both sides use
release optimization with LTO disabled and 16 codegen units. No allocator or
version-specific polling counter is inserted into either timed implementation.
Source revisions, binaries, toolchain, build settings, raw outputs, per-trial
SQLite databases, and median paired ratios are retained in the output directory.
`CARGO_TARGET_DIR` is a base directory: baseline and candidate compile in separate
full-commit-SHA children to avoid cross-worktree Cargo freshness
errors. The build fingerprint rejects binaries made with the older shared-target
strategy. `--build-worktrees PATH` can reuse clean, exact-revision
`worktree-baseline` and `worktree-candidate` source trees without deleting them.

The post-timing probe validates each subscriber's event payload and checkpoint,
and records exact business cursors. A baseline's known malformed business cursor
is preserved as `business_cursor_valid=false`; the candidate must pass this
check. This does not turn idle CPU measurements into proof of reconnect behavior;
the separate regression tests cover reconnection. Always keep the bodies actively
polled: reading only `stream.ready` and retaining an unpolled body would disable
the older implementation's polling loop and invalidate the comparison.

## Engineering review: providers and groups

`engineering-rules.py` benchmarks the actual provider preparation/update and
proxy group methods from two committed snapshots. It installs one identical
example into disposable worktrees; it does not edit either snapshot's production
source. Preparing a run does not compile or measure anything:

```bash
python3 scripts/benchmarks/engineering-rules.py prepare \
  --source-repo /path/to/frozen-repository \
  --baseline BASELINE_COMMIT --candidate CANDIDATE_COMMIT \
  --target-dir /path/to/variant-build-caches --output /path/to/fresh-results
python3 scripts/benchmarks/engineering-rules.py build --output /path/to/fresh-results
# Finish all compilation and other CPU-intensive work before this phase.
python3 scripts/benchmarks/engineering-rules.py run --output /path/to/fresh-results
```

Build outputs are isolated under `--target-dir/baseline` and
`--target-dir/candidate`; both compiler caches and the resulting binary hashes
are recorded. Do not share a package target directory across source revisions.

The default matrix covers 10,000/100,000 GeoSite entries with intersecting
attributes, complete frozen provider preparation, updating one small provider
while a large provider stays unchanged, and 100/1,000-node select, round-robin
and consistent-hashing groups. Old inputs/compiled rules remain alive during
provider update; old group state remains alive during group preparation. Input
hashes, ordered routing decisions, attribute intersections, exact round-robin
choices and paired selection checksums must agree before results are summarized.

Four binaries use the same optimized release profile (LTO disabled, 16 codegen
units) and production library. A custom cfg is passed only to the example crate:
plain binaries provide five rounds of timing/RSS comparisons; metered binaries
provide a separate round of requested allocation counts/bytes. No instrumented
CPU or latency number should replace the plain result. `--rounds`,
`--allocation-rounds`, `--counts`, `--nodes`, `--queries` and `--cpu` customize the
plan. Each trial runs in a fresh process on one CPU; version order alternates.

The fixture downloader returns deterministic in-memory bytes. These measurements
do not include network latency, BPF publication, database intent/confirmation,
forwarding throughput or long-term daemon RSS. Requested allocation bytes exclude
allocator overhead; RSS/HWM also include fixture generation, allocator retention,
executor threads and verification. Preserve `plan.json`, `build.json`, compiler
logs, all JSONL trials and `summary.json`, including regressions and min/max.
