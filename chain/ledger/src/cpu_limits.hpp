// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

#ifdef __linux__
#include <cerrno>
#include <memory>
#include <sched.h>
#endif

namespace kanhe::ledger::detail {

#ifdef __linux__
/// Linux needs room for every possible CPU ID, even for a thread pinned to
/// a single CPU. Only allocate a larger mask if the kernel requests it.
template <class Query>
[[nodiscard]] std::size_t affinity_count(Query query) noexcept {
    cpu_set_t mask{};
    if (query(0, sizeof(mask), &mask) == 0) {
        return static_cast<std::size_t>(CPU_COUNT(&mask));
    }
#if defined(CPU_ALLOC) && defined(CPU_COUNT_S)
    // Bound retries if EINVAL persists for some other reason.
    constexpr std::size_t max_cpus = 1U << 20;
    if (errno == EINVAL) {
        const auto release = [](cpu_set_t* set) {
            CPU_FREE(set);
        };
        for (std::size_t n = 2 * CPU_SETSIZE; n <= max_cpus; n *= 2) {
            std::unique_ptr<cpu_set_t, decltype(release)> large(CPU_ALLOC(n), release);
            if (!large) {
                break;
            }
            const auto bytes = CPU_ALLOC_SIZE(n);
            if (query(0, bytes, large.get()) == 0) {
                return static_cast<std::size_t>(CPU_COUNT_S(bytes, large.get()));
            }
            if (errno != EINVAL) {
                break;
            }
        }
    }
#endif
    return 0;
}
#endif

/// A failed hardware or affinity query supplies zero. Never assume zero CPUs.
[[nodiscard]] constexpr std::size_t affinity_limit(std::size_t hardware,
                                                   std::size_t allowed) noexcept {
    if (hardware == 0 || allowed == 0) {
        return std::max<std::size_t>({1, hardware, allowed});
    }
    return std::min(hardware, allowed);
}

/// Linux cgroup v2 cpu.max, in microseconds. Ignore an unlimited, missing or
/// malformed limit. Round a partial CPU up without overflowing the numerator.
[[nodiscard]] inline std::size_t quota_limit(std::size_t count, std::string_view line) noexcept {
    const auto space = line.find(' ');
    if (space == std::string_view::npos) {
        return count;
    }
    const auto number = [](std::string_view digits) {
        std::uint64_t n = 0;
        const auto* end = digits.data() + digits.size();
        const auto [ptr, ec] = std::from_chars(digits.data(), end, n);
        return ec == std::errc{} && ptr == end ? n : 0;
    };
    const auto quota = number(line.substr(0, space));
    const auto period = number(line.substr(space + 1));
    if (quota == 0 || period == 0) {
        return count;
    }
    const auto cpus = 1 + (quota - 1) / period;
    return cpus < count ? static_cast<std::size_t>(cpus) : count;
}

} // namespace kanhe::ledger::detail
