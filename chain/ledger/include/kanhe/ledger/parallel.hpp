// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstddef>
#include <functional>

#include <kanhe/core/parallel.hpp>

/// Data parallelism for pure work (signature checks, decoding, hashing).
/// The ledger's state transitions stay sequential and in log order; only
/// work whose results do not depend on order runs here, each piece writing
/// its own slot, so results are the same with one thread or many.
namespace kanhe::ledger {

/// Calls `work(begin, end)` over consecutive ranges covering [0, count), on
/// a process-wide pool of worker threads and the calling thread, and returns
/// when all are done. Counts below `serial_below` run on the calling thread
/// alone. The threshold also limits how many helpers a small job starts.
/// The default suits cheap pieces. Use 2 to spread each expensive piece
/// (a signature check, a contract run) across available threads.
/// If `work` throws, the ranges not yet begun
/// are skipped, and the first exception is thrown here once every range
/// begun has ended. Calls from several threads at once are fine; nested
/// calls run inline.
void parallel_for(std::size_t count,
                  const std::function<void(std::size_t begin, std::size_t end)>& work,
                  std::size_t serial_below = 8);

/// `parallel_for` as the core takes it (kanhe/core/parallel.hpp).
[[nodiscard]] ForRanges on_pool();

/// Initial CPU budget for automatic sizing, always at least one. On Linux
/// include the calling thread's affinity and visible cgroup v2 CPU quota.
/// Independent of KANHE_THREADS and does not start workers.
[[nodiscard]] std::size_t available_cpus() noexcept;

/// Maximum threads for one call, including its caller. A positive KANHE_THREADS
/// overrides available_cpus() up to 256. The first query fixes the budget.
/// Workers start on demand and can be fewer under pressure.
[[nodiscard]] std::size_t parallelism() noexcept;

} // namespace kanhe::ledger
