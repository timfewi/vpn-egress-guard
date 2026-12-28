# Operational evidence, format 1

**No operational report is supplied. Every system measurement is pending.**
The [schema](../qualification/schema.json) is a private report format, not a
profile or the small input to `vpnctl explain --offline`. No controller, module,
unit or installer consumes a pass. Example files cannot authorize anything.

## Offline operator procedure

Use a trusted, clean local Git checkout of the exact revision with complete
objects, stock Git configuration, the pinned shell and an independently
checked clock. Work offline. Keep the two original files `A`, `B` and the
private `REPORT` **outside** the checkout. Verify their custody first.

```sh
python3 -IB qualification/evidence.py --self-test
python3 -IB qualification/adapter_test.py
python3 -IB qualification/recovery_test.py
git rev-parse HEAD 'HEAD^{tree}'
sha256sum Cargo.lock Cargo.Bazel.lock MODULE.bazel.lock flake.lock
python3 -IB nix/bundle.py compare "$A" "$B"
python3 -IB nix/bundle.py inventory "$A"
python3 -IB nix/bundle.py inventory "$B"
python3 -IB qualification/evidence.py check "$REPORT"
```

Stop on any nonzero exit. `compare` requires different regular files (no hard
links), checks the canonical container, members and manifest without extracting
anything, prints both SHA-256 columns for the tar and every file and checks
byte equality. Distinct inodes do not prove independent builds. Manually
match **both** outputs to the dated builder records, the approved inventory
and the files actually staged. Never use a copy as a second build.

`check` reads one local regular file, no final symlink, at most 256 KiB and
32 levels, UTF-8 JSON. No duplicate or unknown keys at any level, floats,
nonfinite values, non-integer counts, optional fields or extensions. Use the
exact objects and constants in the schema. Object keys are the required IDs,
not caller-controlled paths. The checker uses only its local schema vocabulary
and fixed checkout inputs. It does not fetch references or follow evidence
links. It also checks dates, inventories, cross-record agreement and timing
relations that JSON Schema alone does not enforce. Invalid or missing input
returns 1 with a fixed message and no values. Zero means **consistent only**.
The self-test uses an internal synthetic context, covers an intact shape and
removes and corrupts each of 1590 required fields. It emits no usable attestation.

The separate [adapter suite](../qualification/README.md#offline-assertions-and-private-replay)
exercises the lab's own readback, identity, clock and paired-capture checks
without launching a guest or invoking network tools. The recovery suite also
uses synthetic evidence to check recovery and timing assertions. Neither suite
is part of the 24 Rust suites or their 135 passes per build. A consistent sanitized replay
is **not** an operational report. No offline test satisfies a lab or hardware
case. During the isolated lab keep the two original JSON observations, numeric
listing, identity samples, event continuity and both clocks with each phase.
Verify that the named interface maps to the submitted numeric key before and
after each active check. Only the intentional stale-index denial can show its
old decimal string, with that index independently confirmed absent and the
replacement present. Check both packet witnesses and positive controls too.

## Collect the record

* `record.kind` must be `operational`. No `ready`, exceptions, pending cases,
  skips or substitute for live measurements. Use nonzero lowercase hex SHA-256
  over original bytes unless stated otherwise. The source commit and tree are
  full 40-hex Git IDs. Compare the four lock hashes, package version, target,
  tool versions and both builders' source objects to this checkout. Report
  build completion in `built_at`, exact opt outputs, both named test inventories
  in the receipt, passing totals and [build costs](benchmarks.md) per builder.
  `builder`, `store` and `output` hash independently witnessed, private instance
  records, not the common store name, reproducible output path or program bytes.
  Reject shared action results, cache substitution or cloned output trees.
* `approved` is the separately reviewed plan. `observed` is independently
  measured after install and after a real rollback on the same host. Both have
  `candidate` and `previous`. Use the [installation review object](installation.md)
  for `review`, including all 16 members, the four integration sources, actual
  policy hashes and ten exact store paths. Rehash installed bytes, not just
  manifest text. Require compatible unit templates, runtime and integration
  for the two distinct revisions and archives. `nar` contains SHA-256 of each
  support root's actual NAR (`nix hash path --type sha256 --base16 PATH`).
  Hash each rendered main unit plus its ordered drop-ins, under the matching
  template name, including producer services. Use the same length-delimited
  file inventory on both sides (8-byte big-endian size then file bytes per
  file). Hash the bootable generation's NAR for `generation`. Verify all
  transitive paths, executable resolution, credentials and manager state too.
  The disabled example, evaluation placeholder hashes and lab wiring are not
  an operational policy.
* `lab` requires all 35 IDs in its `cases` map on the real [isolated kernel
  lab](../qualification/README.md), **including** positive controls and cold
  fallback. Bind both archive hashes and hash the driver run record. The lab
  substitute is not a provider result. `hardware` requires separate authorization and all 50
  IDs with the pinned kernel and tools, real provider account, dual-stack
  static networkd, one host namespace and the actual browser. `host`, `network`
  and `browser` bind private inventories including hardware, clocks, interfaces,
  ordered rules, UID paths, NSS, DNS, browser version and namespace identity.
* For **each** ID retain a distinct dated observation packet and two separate
  case-specific capture records, including direction, interval and controls.
  Hash these records in `observations`, `subject_capture`, `peer_capture`.
  Require positive controls (`positive4/6`) before negative tests, attempted
  guarded probes (`trials4/6`), expected successes **and** denials, zero leaks
  and zero capture loss. For single-family faults such as ND, prove the other
  family's path remains as intended. A failed echo, a missing capture or an
  empty pcap alone is never evidence. Add instrumentation or repeat the run if
  the driver log does not suffice. No public recordings.
* In addition to `recovery_ssh`, require eight separate cases in **each**
  environment. Independently review both families for every case. Authenticate
  the actual listening socket, UID zero, process and level-one slice, not just
  unit configuration. Retain connection identities and packet sequences.
  * `recovery_fresh`: new approved SSH handshake and command while closed,
    without multiplexing. `recovery_preexisting`: prove command continuity
    on the same approved connection across closure.
  * `recovery_wrong_peer` and `recovery_wrong_listener_slice`: separately
    precheck working paths, then prove denial while closed with just that
    factor changed. Show SYN arrival, no matching witness and no reply.
  * `recovery_expiry`: observe the matching tuple appear and disappear under
    the two-second timeout without reset. Waiting alone is insufficient.
    `recovery_restored`: restore the verified listener in `vpnrecovery.slice`
    and repeat fresh approved SSH while still closed.
  * `recovery_application_closed`: prove no application grant or new or
    established application traffic during recovery. `recovery_rollback`:
    repeat fresh SSH and application denial after cold fallback to the
    approved previous artifact. Require an independent console throughout.
* Both environments require `endpoint_timings` keyed by exact transport counts
  `1`, `2` and `64`. Each `trace` hashes a distinct original dated trace, never
  reused across sizes, environments, cases or grant timelines. Check the
  candidate bytes, actual service slices, pinned tools, endpoint inputs,
  complete listings and successful validation against each trace. Report
  positive integer nanoseconds from one monotonic run per size, including
  intervening overhead. Keep all repetitions and reject any overrun.
  * `mutation_ns`, `json_before_ns`, `text_ns` and `json_after_ns` each measure
    a complete sequential helper call under 150 ms. Both JSON reads follow
    mutation and surround the numeric text read.
  * `bracket_ns` spans all three reads under 450 ms. `through_read_ns` spans
    mutation through the last read under 600 ms. Neither interval can be
    shorter than the sum of its parts. `total_ns` must be longer still,
    including final validation, and under 2000 ms. Never round down.
* `timings` binds 13 distinct traces. Use elapsed whole milliseconds in one
  subject boot. `lab_expiry` starts at the lab experiment origin only. All
  others start at the **oldest** real observation for the affected grant.
  Measure submission, first confirmed effective grant, last packet permitted,
  effective loss of access (expiry or explicit removal), detection and
  confirmed closed readback separately. Detection can precede the last packet.
  Use conservative upper bounds for expiry and closure. Include timestamp
  conversion error (1 to 6 ms), reject clock steps, and observe through and
  **beyond** 10000 ms even after an apparent close. Both effective expiry plus
  error and confirmed close must be within that ceiling for this gate. A late
  write or missed reply is not confirmation. Keep raw probe cadence, readbacks
  and packet traces for review. Do not compare unsynchronized clocks.
* `costs` requires two disjoint hours and pre-agreed limits. `recovery` binds
  the actual fallback generation, failed upgrade while closed, independent
  console, both SSH families, no Direct or restored grant, locked restart and
  subsequent explicit re-verification. Preserve a privately witnessed receipt.
* Use UTC `YYYY-MM-DDTHH:MM:SSZ` throughout. Both builds precede or coincide
  with the start, observations end before or at review, review cannot be in
  the future. Expiry is exclusive, at most 30 days after **either** build.
  Invalidate sooner on clock uncertainty, changed inputs, lost custody, owner
  revocation, different host, topology, provider contract or incident. Repeat
  qualification rather than editing dates or suppressing failures.

`record_sha256` covers only `record`, serialized as ASCII by Python
`json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')`.
Every entry in `receipts` hashes a different independent review document which
must name this digest, reviewer role, evidence examined, date, limits and
expiry. Verify these documents and provenance out of band. Hashes do not prove
identity, independence, truth, permission or freshness. A forged but internally
consistent report can pass. Never turn this command into an activation hook.

## Manual sign-off, all outstanding

- [ ] Source and history owners: authenticated revision and refs, private history
  inspection, rebuild from a clean home, review all changes and known limits.
- [ ] Rights and security owners: project license, redistribution rights, notices,
  attribution and a tested private reporting channel. No assumed consent.
- [ ] Build owners: witness independent clean builders, compare both tar files,
  test names, member hashes, SPDX, ELF linkage, NARs, command logs and costs.
- [ ] Lab and budget owners: verify isolation, controls, full recordings, worst
  timing traces, approved cost limits and measured rates against those limits.
- [ ] Provider and hardware owners: repeat on real equipment with permission,
  including exit faults, browser paths, packet witnesses, sleep and power loss.
- [ ] Recovery owner: witness [closed failure and rollback](recovery.md),
  console availability, fresh boot and no persistent authorization.
- [ ] Accountable owner: authenticate every receipt and recheck expiry. Separate
  human decisions are required for source acceptance, deployment and publication.

Store reports, receipts, hashes, identifiers, logs and captures privately with
restricted retention. Use opaque digests of private records, never raw accounts,
addresses, names, credentials, profile text, payloads, local paths or URLs.
Even hashes of low-entropy inputs may identify a host. Do not place this material
in source, public CI, the bundle or a shared store. Share only redacted totals.
