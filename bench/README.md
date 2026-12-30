# CPU profiles and performance measurement

Kanhe uses one verifier and one evidence format across machines. Choose a
compiler target for the machines that will **run** the binary. Size the work
separately for each process. A 96-core host can give a container two CPUs,
and the same backup can land on an older machine during a recovery.

| Deployment | Start with | Check before changing it |
| --- | --- | --- |
| Download, mixed fleet, unknown recovery host | `portable` | Keep a tested portable copy available for recovery. |
| One host that builds and runs its own binary | `native` | Use the features visible inside that VM or container. Retest after migration. |
| Fixed hardware fleet | A name from the tables below | Check the oldest CPU **and** the VM feature mask. Build and test on a representative target. |
| Cross build | `portable` or an explicit name | Use the target toolchain and sysroot. Run tests on a matching target or emulator. |
| WebAssembly or universal macOS package | `portable` | Build the [browser verifier](../tools/wasm/README.md) separately. |

The [profile selection](../cmake/KanheCPU.cmake) is an allowlist. CMake
checks the actual compiler target and flag by compiling a small static library.
It never runs a probe built for a foreign processor. An unsupported name, an
architecture mismatch or a 32-bit target with a named profile stops
configuration. A successful compile says nothing about which processors can
safely execute the result.

## Choose a target

### AMD EPYC

| Server family | `KANHE_CPU` | GCC / Clang |
| --- | --- | --- |
| 7002 | `epyc-7002` | `-march=znver2` |
| 7003 | `epyc-7003` | `-march=znver3` |
| 9004 | `epyc-9004` | `-march=znver4` |
| 9005 | `epyc-9005` | `-march=znver5` |

Use [AMD's architecture table](https://www.amd.com/en/technologies/zen-core.html)
to identify the generation. For a new deployment, compare the targeted build
with the portable build at an identical CPU budget. On a multi-socket system,
also compare placement within a socket with placement across sockets. Record
the CPU set and memory policy of each run. Results from one topology need not
carry over to a different placement.

### Intel Xeon

| `KANHE_CPU` | Compiler option |
| --- | --- |
| `xeon-haswell`, `xeon-broadwell` | `-march=haswell`, `-march=broadwell` |
| `xeon-skylake`, `xeon-gold-6138` | Both use `-march=skylake-avx512` |
| `xeon-cascade-lake`, `xeon-cooper-lake` | `-march=cascadelake`, `-march=cooperlake` |
| `xeon-ice-lake` | `-march=icelake-server` |
| `xeon-sapphire-rapids`, `xeon-emerald-rapids` | `-march=sapphirerapids`, `-march=emeraldrapids` |
| `xeon-granite-rapids`, `xeon-sierra-forest` | `-march=graniterapids`, `-march=sierraforest` |

Confirm the exact generation. For instance, [Xeon Gold 6138](https://www.intel.com/content/www/us/en/products/sku/120476/intel-xeon-gold-6138-processor-27-5m-cache-2-00-ghz/specifications.html)
has a specific target in the table. Xeon 6 P-cores and E-cores have separate
profiles. A single AVX-512 requirement across both would exclude the latter.
Check the [x86 options](https://gcc.gnu.org/onlinedocs/gcc/x86-Options.html)
for the instruction sets a compiler can select.

### 64-bit Arm

| Target | `KANHE_CPU` | Compiler option |
| --- | --- | --- |
| Architecture baseline | `armv8-a`, `armv8.2-a`, `armv9-a` | `-march=` plus the name |
| Cortex | `cortex-a72`, `cortex-a76` | `-mcpu=` plus the name |
| Neoverse | `neoverse-n1`, `neoverse-n2`, `neoverse-v1`, `neoverse-v2`, `neoverse-v3` | `-mcpu=` plus the name |
| Apple silicon | `apple-m1`, `apple-m2`, `apple-m3`, `apple-m4`, `apple-m5` | `-mcpu=` plus the name, if the compiler accepts it |

For Graviton2, Graviton3 and Graviton4, see [AWS's C++ guide](https://github.com/aws/aws-graviton-getting-started/blob/main/c-c%2B%2B.md)
for the corresponding Neoverse targets. Check [AArch64 options](https://gcc.gnu.org/onlinedocs/gcc/AArch64-Options.html)
for the selected compiler. A 32-bit Arm toolchain cannot use these profiles.

### What the choice affects

`portable` is the default. It adds no architecture flag. The Linux and macOS
package scripts explicitly select it. Keep the compiler environment and
toolchain file clean, since inherited flags such as `CXXFLAGS=-march=native`
can still change the baseline. On the build host `native` uses `-march=native`
on x86-64 and `-mcpu=native` on AArch64.

Only [Kanhe's own C++ targets](../cmake/KanheCompilerOptions.cmake) receive
the chosen option. Dependencies retain their own settings. The range proof
wrapper must match the instruction probe for Longfellow, which needs PCLMUL on
x86-64 or PMULL on Arm. Check this separately even for a portable build.
Use `-DKANHE_RANGE_PROOFS=OFF` on machines without that feature only if your
workflow can do without those proofs. Keep a verifier with range support for
any evidence that needs it.

The compiler can schedule and vectorize ordinary C++ code for the selected
target. The cryptographic provider retains responsibility for cryptographic
operations. There is no fast mode that skips a proof, changes rounding, or
accepts a different signature.

## Build a pair

From a clean checkout with the [build prerequisites](../README.md#building),
choose a profile and use separate directories. The example assumes that the
build host and deployment host expose the same instructions. With GCC 16
installed under a different name, add `-DCMAKE_CXX_COMPILER=g++` after
checking `g++ --version`.

```sh
set -eu
target=native
for cpu in portable "$target"; do
    dir="build/perf-$cpu"
    cmake --preset gcc-release -B "$dir" -DCMAKE_BUILD_TYPE=Release -DKANHE_CPU="$cpu"
    cmake --build "$dir" --parallel 4
    ctest --test-dir "$dir" --output-on-failure
done
```

For example, set `target=epyc-9004` on a compatible fleet or
`target=neoverse-v2` on a compatible AArch64 system. Use the same source,
build type, compiler version, dependencies, and range proof setting for both
builds. The extra `CMAKE_BUILD_TYPE` above selects Release instead of the
preset's usual RelWithDebInfo. The compiler's `--parallel 4` is a build-time
limit only.

Inspect the command for a specific file in `build/perf-native/compile_commands.json`.
For a quick compiler check on a Linux x86-64 builder with GCC 16 and Clang 23,
run `python3 -B tools/compat/cpu.py`. It covers all names, cross-target flags,
invalid combinations and a switch back to the default. That check compiles
small objects. Always run the product tests on the deployment target before
rolling out a specialized build.

## Size the work

The budget is fixed on first use in a process. On Linux the
[resource query](../chain/ledger/src/parallel.cpp) considers the hardware
count, the calling thread's CPU affinity and finite `cpu.max` limits in the
visible cgroup v2 hierarchy. Fractional CPU quotas round up to a whole worker.
If a limit is unreadable, the other detected limits still apply. A missing
hardware count and no other information give one CPU. Restart after changing
limits. On other systems the automatic estimate uses the hardware count.

| Control | Affects | Example |
| --- | --- | --- |
| `KANHE_THREADS` | Ledger and verification work pool, including its caller. Positive integers override the estimate, capped at 256. Zero, overflow or malformed text selects automatic sizing. | `KANHE_THREADS=2 build/perf-portable/bench/kanhe-bench ledger --entries 4096` |
| `kanhe serve --threads N` | HTTP workers. An explicit value must be 1 through 1024. | `kanhe serve --help` |
| `kanhe executor run --concurrency N` | Concurrent requests for one executor. The automatic count uses available CPUs up to 256. A connector can have its own limit. | `kanhe executor run --help` |
| Index catch-up | Small batches run serially. From 4,096 entries it uses at most eight available CPUs. | Check catch-up while normal reads and writes continue. |

For example, a process with an eight-CPU affinity mask and `cpu.max` of
`150000 100000` has an automatic budget of two. Two busy workers can still be
throttled during a period. `KANHE_THREADS=8` explicitly permits more work in
the pool. It grants no extra CPU time. Pool limits do not cap the process's
total thread count. Account for HTTP workers, executors, storage and other
services sharing that cgroup.

The [pool](../chain/ledger/include/kanhe/ledger/parallel.hpp) starts helpers
as work arrives. Single items, small ranges and nested calls can run inline.
The caller participates. Idle helpers are reused. A short batch of expensive
signature checks may use more helpers than the same number of cheap items.
If capacity is exhausted the caller makes progress. Never treat a worker's
finish order as evidence order.

### Where memory goes

- During the parallel pass, workers read distinct entries and release each
  entry's encoded bytes as soon as the parsed values are available. The main
  verification still checks each signature against the exact key, message and
  signature and replays the ledger rules.
- During [inclusion checks](../chain/core/src/protocol/evidence.cpp) the
  verifier checks every path to the checkpoint root. Several receipts can
  share one protected header and signature. It retains each distinct seal for
  verification after replay has identified the log key. The path cache and
  duplicate proofs die before the report grows. When a policy sets a date to
  stop trusting an algorithm, coverage still accounts for every receipt.
- A report reads statements through views of the replayed history. The CLI
  streams the formatted JSON. The result itself still grows with the number of
  events and disclosed fields. Reduce worker counts when peak memory matters,
  and measure the largest delivery you actually expect.
- The [console’s sealed backup](../apps/console/src/backups.cpp) releases the
  source files after writing the archive, moves the ciphertext into its
  envelope and checks the saved file in 16 KiB blocks before pruning older
  copies. For a rehearsal or restore, C++23 span streams let the archive
  reader borrow the decrypted bytes. A library without span streams uses
  an extra owning buffer. Decryption and replay still need working memory.
  The 256 MiB input limit for a rehearsal is **not** a process memory limit.

Measure backup creation, [rehearsal and restore](../examples/trust-workflow/README.md#rehearse-recovery)
as separate processes on disposable copies. Compare the restored ledger ID,
entries and attachment bytes. Reuse the same input at each round and restore
to a fresh destination. Record the child process’s maximum resident set size
with `/usr/bin/time -v` on Linux or `/usr/bin/time -l` on macOS. Do not put
recovery codes, vault contents or production paths in a benchmark report.

## Compare two builds

Use Python 3.11 or later. Start on a quiet host and set the same worker count
for each process. One thread helps isolate code generation. Repeat at the
CPU budget you actually plan to use. Run these from the same shell as the
build commands.

```sh
before=build/perf-portable/bench/kanhe-bench
after="build/perf-$target/bench/kanhe-bench"

python3 -B bench/compare.py "$before" "$after" --threads 1 --scenario ledger
python3 -B bench/compare.py "$before" "$after" --threads 4 --scenario evidence
python3 -B bench/compare.py "$before" "$after" --threads 1 --scenario projects
python3 -B bench/compare.py "$before" "$after" --threads 4 --scenario evidence \
    --rounds 12 --json > build/evidence-comparison.json
```

The [comparison script](compare.py) runs each executable once to warm the
system and excludes those runs. It then alternates baseline first and candidate
first, using a fresh process each time. A different reported pool budget stops
the comparison. The default is eight measured pairs. The two value columns
give medians. The last column gives the median of the percentage changes
**within each pair**. This can differ from the percentage change between
the two column medians. A zero denominator gives `n/a`. Missing process totals
in an older build are omitted. The JSON option preserves the command and
every pair so a reviewer can inspect outliers.

| Measurement | Unit | How to read it |
| --- | --- | --- |
| Submit throughput | Statements per second | Higher is faster. The workload batches 128 statements. |
| Checkpoint, full replay, snapshot open | Milliseconds | Lower is faster. Compare replay and snapshot recovery independently. |
| Evidence verification | Milliseconds per verification | Lower is faster. Compare a short history, a long history and a warm cache separately. |
| Project validation, with and without parsing | Microseconds per workspace | Lower is faster. Compare each dependency shape with the same shape in the other build. |
| Process CPU | Milliseconds | User and system time summed across the process and its threads, including setup. It can exceed elapsed time. |
| Peak memory | MiB | High-water resident set for the entire process including fixtures. Virtual stack reservations and peak resident memory measure different things. |

To see individual runs and change the workload, the equivalent commands for
one executable are

```sh
"$before" ledger --entries 4096 --batch 128 --checkpoint-every 512 --json
"$before" evidence --history 256 --entries 1024 --repeat 8 --json
"$before" projects --tasks 2048 --repeat 20 --json
```

The evidence workload requires a build with the Bo compiler. It creates a
small contract, a longer history and a four-level split. Every parallel or
cached report must equal the serial one. The ledger scenario checks an open
with full replay and an open from a snapshot. All three scenarios use disposable
data in memory.

### Measure project checks

The [projects scenario](src/projects_bench.cpp) needs the console library.
To compare a revision that predates this scenario, build both revisions
with the same `bench/` sources and their respective console libraries.
The workload uses one project with 2 to 2,048 tasks. The two fixtures have
identical task IDs, assignments and dates. One has independent tasks. In the
other, each task after the first depends on its predecessor.

A sample first reads and validates a workspace from JSON bytes, then checks
the loaded state again as a save would. The first timing includes validation.
The second isolates validation with the data already in memory. Neither
includes generating the workspace, disk access, HTTP or releasing the loaded
copy. The checks run serially regardless of the reported pool budget.
The comparison uses each process's median after one warm-up per fixture.
Process CPU and peak memory include fixture creation and both workloads.

### Compare the console in Chromium

Use two release builds made on the same host with matching flags and the
same [browser checks](../CONTRIBUTING.md#browser-verification) embedded.
Each `bin/` directory needs `kanhe`, `kanhe-console` and `bo`. Install Playwright
and Chromium as in the browser instructions. From the repository root, run

```sh
node tests/browser/console_startup_bench.js \
    "$PWD/build/baseline/bin/kanhe" "$PWD/build/candidate/bin/kanhe" 30 \
    > build/console-startup.json
```

For a language comparison, append `zh-Hans-CN` or `zh-Hant-HK` after the
pair count. The default is `en`. The guest uses the browser preference and
the owner uses the saved language. The run checks the displayed language
and reports catalog requests and bytes separately.

The [driver](../tests/browser/console_startup_bench.js) creates two local
ledgers with the same fictional project and one assigned task. It discards
one warm-up per build, alternates the order and records every pair. HTTP
caching is disabled. Sign-in and Home start with a new document. Projects
measures the **additional** work to open the list from Home. Tasks measures
the next click, from that list to the first task link in the selected project.
Editor opens a new task form, then dismisses it without saving. Report the
steps separately so moving work from one to the next remains visible.

`readyMs` ends when the selected control has layout. It excludes painting and
the time a person takes to sign in. Static byte counts include response bodies
through that instant and exclude API calls. JavaScript bytes count decoded
scripts. The browser heap after garbage collection and Linux process memory
are snapshots. Compare them separately from peak memory. Check the spread of
paired readings before attributing small differences to a code change.

### Use a specific disk

Choose a separate parent directory on the volume to measure. This version
creates a fresh `kanhe-bench-XXXXXX` child for each run. Earlier versions
could remove the supplied directory, so always use a disposable parent
when comparing versions.

| Option | Scenario | What remains after normal exit |
| --- | --- | --- |
| `--disk DIR` | `ledger`, `contracts` | One child per ledger or contract workload |
| `--dir DIR` | `http`, `executor`, `registrar`, `keeper --record` | Only runs with `--keep` |
| `--state DIR` | `executor` state on a separate volume | Only runs with `--keep` |

Retained paths appear on standard error. The results stay on standard
output. An interrupted run can leave files behind. Inspect the path and
remove only the disposable child you created. Keep this data outside a
live ledger and out of backups.

By default the HTTP benchmark divides the available CPU budget between
client and server, with at least one thread on each side. Set
`--client-threads` and `--server-threads` explicitly when comparing hosts.

## Roll out and roll back

1. Save the commit, toolchain, CPU model, visible features, affinity, quota,
   memory limit and raw paired results with the change. Keep the previous
   executable and configuration.
2. Verify the same known evidence with both binaries. Compare the pinned
   ledger ID, record, history and policy outcome. Use the
   [recipient exercise](../examples/trust-workflow/README.md) for a small
   positive and negative case.
3. Try one representative node with the standard backup and restore procedure.
   Observe tail latency, throttling and peak memory during the largest replay.
   A faster median need not justify a higher peak or worse tail latency.
4. If the VM masks an instruction, the binary may stop before printing help.
   Switch back to the portable build and the saved configuration. Confirm the
   same ledger and checkpoint. Do not edit ledger files to resolve a CPU
   compatibility problem.

A CPU profile alone changes neither storage nor the protocol. For an upgrade
that also changes the software version, run the [historical release
checks](../tools/compat/README.md) separately.
