# Build measurements and unqualified runtime costs

On one x86_64 Linux guest (AMD Ryzen 7 260, 23.5 GiB RAM), two optimized
builds per tool used the same program sources, public dependency pins,
[compiler environment](../CONTRIBUTING.md) and five jobs. The targets were
`vpnctl`, `vpn-controllerd` and `vpn-controller-guard`. Measurements exclude
bootstrap, fetching, tests, the simulator and packaging. These samples cover
the program build before the archive rule and inventory metadata were added.
They do not measure service performance.

Each cell gives **both samples**, in run order within each tool. The fresh
build and its changed rebuild ran together. The order of pairs was Cargo,
Bazel, Bazel, Cargo. Disk and memory use binary MiB.

| Optimized build | Wall seconds | Output tree MiB | Peak sampled tree RSS MiB |
| --- | ---: | ---: | ---: |
| Cargo fresh | 90.609 / 93.596 | 332.58 / 332.58 | 1315.32 / 1307.42 |
| Cargo changed | 12.625 / 14.315 | 332.58 / 332.58 | 829.41 / 817.85 |
| Bazel fresh | 219.281 / 207.926 | 767.76 / 764.51 | 1995.20 / 2204.55 |
| Bazel changed | 47.989 / 17.240 | 745.82 / 745.82 | 1369.25 / 1419.09 |

## Method and interpretation

* Start each pair with a separate copy of the same tracked inputs and an empty
  Cargo target directory or Bazel output base. Warm public download caches,
  the Nix store and OS caches are shared, not previously compiled application
  outputs. First fetch locked inputs for the target outside the timer.
* Time `cargo build --locked --offline --jobs 5 --bins --release` or
  `bazel --batch --output_base="$tree" build --lockfile_mode=error -c opt --jobs=5 --nofetch //:vpnctl //:vpn-controllerd //:vpn-controller-guard`.
  Include startup and exit, including a new JVM for each Bazel invocation.
  Replace `"invalid arguments"` in `src/lib.rs` with `"invalid program arguments"`
  in the temporary copy only. This entry helper remains shared by the three
  thin `src/bin/` roots. Include all seven `src/` subtrees in both builds.
  Repeat the same command with its existing tree.
  This measures an incremental **rebuild**, not a compiler incremental mode.
* Use a monotonic timer. Sample the command and its descendants via Linux
  `statm` and task child lists approximately every 250 ms. Summed RSS can
  count shared pages more than once and miss short peaks. Measure allocated
  bytes after each invocation with `du --exclude=inaccessibleHelperDir -sB1`.
  Include Bazel external materializations and output-base bookkeeping, not
  shared downloads, source copies or Nix dependencies. This is not binary size.
* Both changed Bazel runs reported the same four sandbox actions and 1,098
  action cache hits, but critical paths of 32.00 and 11.55 seconds. With just
  two samples and uncontrolled host load this is not a stable timing estimate.
  Same-tool repetitions agreed on each program's bytes at each source state.
  Do not equate Cargo and Bazel binaries. Their flags, build graphs and
  [TLS features](build.md) differ. Neither repetition is independent release
  qualification.

## Still pending

No isolated service or packet measurements have been made. Idle CPU, resident
memory, observed probe and resolver counts per hour, detection delay, time to
confirmed closure and actual kernel expiration are **unmeasured**. A three-second
check target and ten-second evidence window are not measurements. Before any
deployment, set and approve a host-specific budget, measure steady state and
failure paths with the exact artifacts in isolation, and reject over-budget
or unverified configurations. See the [release gates](release.md).

## Qualification worksheet (not results)

For **each** fresh independent builder, time the locked optimized Bazel build
including `//:release_bundle` from process start through successful exit. Use
an empty private output base, no action results, prepared public source inputs
and the same flags and job count. Record wall milliseconds, peak sampled RSS
of the process tree and allocated output tree KiB, rounding up. Preserve the
sampling cadence, CPU, kernel, memory, jobs, tool versions, cache state, disk
accounting, test inventories and exact command privately. Do not substitute
historical timings, cache hits or the Cargo package for either clean sample.

Before testing on hardware, have the host and provider owners approve limits
and request rates. With the exact installation, take two disjoint 3600 second
windows at steady state with no foreground workload or manual refresh. Sample
combined controller, worker and helper RSS at least once per second (at least
3600 samples **per window**). Report the peak in KiB. Divide accumulated CPU
seconds by wall seconds and multiply by 1000 for average millicores. Round
positive fractional costs up. Count actual verifier HTTPS requests and DNS
queries per hour separately from background tunnel traffic. Verify attribution
with both application and packet observations. Retain the tunnel overhead,
failed probes, bursts, timeouts, retries and failure-load runs separately.

* `locked`: no authorized intent, no verifier contacts. Background maintenance
  is not an excuse for a verifier request. Observe control and status reads.
* `measured`: uninterrupted valid selection. Measure **all** recheck intervals
  start to start and retain the maximum. At the 3000 ms target 1200 complete
  rounds would issue 13200 HTTPS requests, including 7200 fresh challenges.
  The [scheduler](worker.md) can start up to 20 ms early for a periodic
  recheck. Budget for those extra requests and measure actual intervals.
  This is arithmetic, not an observed rate. The [evidence gate](qualification.md)
  requires the target in this controlled sample, at least 1199 full rounds'
  worth of requests and challenge lookups allowing for the sample boundary,
  and actual costs within the pre-approved `budget` in both windows. DNS packet
  count need not equal HTTPS count. Delayed starts, inability to count or lack
  of provider consent block qualification, not an invitation to increase load.

Both clean builder costs, these host observations, the approved budget and all
fault, packet, clock, recovery and power measurements remain pending. A recheck
miss and an expiry violation are different findings. Measure both independently.
