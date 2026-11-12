# Gateway and statistics benchmarks

Run from a checkout with Cargo available:

```sh
git fetch origin main
python3 scripts/benchmark-statistics.py --baseline origin/main --candidate HEAD --repeats 5
```

The candidate must include `Store::sample_traffic` and `Store::flush_traffic`.
Pass `--previous <commit>` to include an earlier buffered implementation in
the same trial matrix. Three-way runs rotate the order so each version runs
first once per three repetitions. The previous revision must also expose the
two buffered methods. Raw results record all three exact commit IDs.
For iterative work on the same host and Rust toolchain, `--reuse-builds <run-dir>`
can reuse binaries with matching commit IDs, harness and optimization profile.
Only compilation is skipped; every trial and correctness check runs again.
Binary hashes and their source paths are recorded in metadata. Do not reuse
builds from another compiler or from a different `RUSTFLAGS` configuration.
The baseline uses `Store::record_traffic`. The harness changes no production
files in the current checkout: it instruments disposable, detached worktrees,
copies their optimized test binaries, and removes those worktrees afterward.

Results, compiler logs and the two binaries are saved under
`target/statistics-bench/<timestamp>/`. `metadata.json` records exact revisions;
`raw.jsonl` contains every trial and `summary.json` contains medians. The
script alternates version order and pins each process to the same CPU when
`taskset` is available. Both builds use release optimization, LTO disabled and
16 codegen units. Initial compilation can take several minutes.

Three workloads run at 1, 32 and 256 clients by default:

- `write`: replay 720 five-second samples (one logical hour), then flush.
- `mixed`: the same replay, plus a one-hour minute-resolution traffic report
  and Prometheus traffic exposition every three samples (15 logical seconds).
- `query`: prepare five samples, then time 200 report/metrics pairs. Baseline
  has committed those samples; candidate must merge the same bytes from its
  pending buffer. Its final flush is excluded from query timing.

Each client has an L3 source and a proxy source. Databases are preloaded with
up to 48 hours of minute rows and 31 days of hour rows, capped at 40,000 and
20,000 fixture rows respectively. Setup and cleanup are excluded from timing.
Every queried report and each final durable total is checked against the
expected bytes. CPU time includes all process threads (`getrusage`); latencies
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
pending overlay. It does not measure packet forwarding, encryption, kernel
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
current harness checkout; preserve the matching binary files and hashes.

`summarize-gateway-comparison.py` validates all rounds, echo counts, database
integrity, binary hashes and the common image/kernel/peer/harness, then emits
CSV and JSON. `--archive` saves compressed raw records and configuration/map
observations to a fresh directory. See [the comparison report](../../docs/benchmarks/udp-ebpf-optimization-2026-11-11.md).

`udp-allocation.rs` measures only payload allocation using the production
buffer implementation and an allocator counter. It excludes network I/O,
SS and BPF, so its allocation savings are not network throughput savings.
