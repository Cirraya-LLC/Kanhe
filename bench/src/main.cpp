// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <format>
#include <numeric>
#include <print>
#include <stdexcept>
#include <sys/resource.h>
#include <system_error>
#include <unistd.h>
#include <utility>

#include "bench.hpp"

namespace kanhe::bench {

RunDirectory::RunDirectory(std::filesystem::path parent, bool keep) : keep_(keep) {
    if (parent.empty()) {
        parent = std::filesystem::temp_directory_path();
    } else {
        std::filesystem::create_directories(parent);
    }
    auto pattern = (parent / "kanhe-bench-XXXXXX").string();
    if (::mkdtemp(pattern.data()) == nullptr) {
        throw std::system_error(errno, std::generic_category(), "creating benchmark directory");
    }
    path_ = std::move(pattern);
    if (keep_) {
        std::println(stderr, "Keeping benchmark files in {}", path_.string());
    }
}

RunDirectory::~RunDirectory() {
    if (!keep_) {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
        if (error) {
            std::fprintf(stderr, "Could not remove benchmark directory %s\n", path_.c_str());
        }
    }
}

void Results::add_process_usage() {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        throw std::runtime_error("cannot read process resource usage");
    }
#ifdef __APPLE__
    constexpr double units_per_mib = 1024.0 * 1024.0; // bytes
#else
    constexpr double units_per_mib = 1024.0; // KiB on Linux
#endif
    const auto ms = [](timeval t) {
        return static_cast<double>(t.tv_sec) * 1000 + static_cast<double>(t.tv_usec) / 1000;
    };
    add("peak memory", static_cast<double>(usage.ru_maxrss) / units_per_mib, "MiB");
    add("process CPU", ms(usage.ru_utime) + ms(usage.ru_stime), "ms");
}

void Results::print(bool json) const {
    if (json) {
        std::string out = "{";
        for (std::size_t i = 0; i < rows_.size(); ++i) {
            out +=
                std::format("{}\"{}\": {:.3f}", i == 0 ? "" : ", ", rows_[i].name, rows_[i].value);
        }
        std::println("{}}}", out);
        return;
    }
    for (const Row& r : rows_) {
        std::println("{:<40} {:>14.3f} {}", r.name, r.value, r.unit);
    }
}

double Latencies::total_us() const noexcept {
    return std::accumulate(us_.begin(), us_.end(), 0.0);
}

double Latencies::percentile(double p) {
    if (us_.empty()) {
        return 0;
    }
    if (!sorted_) {
        std::ranges::sort(us_);
        sorted_ = true;
    }
    const auto at = static_cast<std::size_t>(p * static_cast<double>(us_.size() - 1));
    return us_[at];
}

void Latencies::report(Results& results, const std::string& name, const std::string& unit) {
    const double total = total_us();
    sorted_ = false;
    if (!unit.empty()) {
        results.add(name + " throughput",
                    total > 0 ? static_cast<double>(us_.size()) * 1e6 / total : 0.0, unit);
    }
    results.add(name + " mean", us_.empty() ? 0.0 : total / static_cast<double>(us_.size()), "us");
    results.add(name + " p50", percentile(0.50), "us");
    results.add(name + " p99", percentile(0.99), "us");
    results.add(name + " p99.9", percentile(0.999), "us");
}

Options::Options(int argc, char** argv, int first) {
    for (int i = first; i < argc; ++i) {
        std::string name = argv[i];
        if (!name.starts_with("--")) {
            throw std::invalid_argument("expected --option, got " + name);
        }
        name = name.substr(2);
        if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
            values_[name] = argv[++i];
        } else {
            values_[name] = "";
        }
    }
}

std::uint64_t Options::number(const std::string& name, std::uint64_t fallback) const {
    const auto it = values_.find(name);
    return it == values_.end() ? fallback : std::stoull(it->second);
}

std::string Options::text(const std::string& name, std::string fallback) const {
    const auto it = values_.find(name);
    return it == values_.end() ? fallback : it->second;
}

bool Options::flag(const std::string& name) const {
    return values_.contains(name);
}

} // namespace kanhe::bench

int main(int argc, char** argv) {
    using namespace kanhe::bench;
    const std::string usage =
        "usage: kanhe-bench ledger [--entries N] [--checkpoint-every K] [--batch B]\n"
        "                             [--disk DIR] [--json]\n"
        "       kanhe-bench http [--mode read|submit|health] [--connections C]\n"
        "                           [--server-threads T] [--client-threads T] [--seconds S]\n"
        "                           [--requests N] [--prefill N] [--dir DIR] [--keep] [--json]\n"
        "       kanhe-bench http --mode create|call [--instances N] [--calls K]\n"
        "                           [--contract small|heavy] [--connections C]\n"
        "                           [--readers R] ...\n"
        "       kanhe-bench contracts [--contract small,heavy,split] [--instances N]\n"
        "                                [--calls K] [--lines L] [--batch B] [--disk DIR] "
        "[--json]\n"
        "       kanhe-bench evidence [--history H] [--entries N] [--repeat R] [--json]\n"
        "       kanhe-bench keeper [--instances N,N,...] [--record] [--dir DIR] [--keep]\n"
        "                             [--json]\n"
        "       kanhe-bench executor [--requests N] [--concurrency C]\n"
        "                               [--connector command|webhook] [--program PATH]\n"
        "                               [--state DIR] [--dir DIR] [--keep] [--kanhe PATH]\n"
        "                               [--in-process] [--json]\n"
        "       kanhe-bench registrar [--instances N] [--calls K] [--dir DIR] [--keep] [--json]\n"
        "       kanhe-bench bo [--repeat R] [--examples DIR] [--json]\n"
        "       kanhe-bench search [--records N] [--repeat R] [--json]\n"
#ifdef KANHE_BENCH_CONSOLE
        "       kanhe-bench projects [--tasks N] [--repeat R] [--json]\n"
#endif
        "--disk, --dir and --state select parents for fresh runs. --disk keeps its files.\n"
        "--keep retains temporary runs. Retained paths go to standard error.\n"
        "Contracts are Bo builds (examples/lending, a bill, examples/multi-tier-split,\n"
        "examples/idc-hosting). The Bo compiler (a GCC 16 build) is needed by\n"
        "contracts, evidence, keeper, registrar, bo and http (create, call).\n";
    if (argc < 2) {
        std::print(stderr, "{}", usage);
        return 1;
    }
    try {
        const std::string scenario = argv[1];
        const Options options(argc, argv, 2);
        if (scenario == "ledger") {
            return ledger_bench(options);
        }
        if (scenario == "search") {
            return search_bench(options);
        }
#ifdef KANHE_BENCH_CONSOLE
        if (scenario == "projects") {
            return projects_bench(options);
        }
#endif
        if (scenario == "http") {
            return http_bench(options);
        }
        if (scenario == "contracts") {
            return contracts_bench(options);
        }
        if (scenario == "evidence") {
            return evidence_bench(options);
        }
        if (scenario == "keeper") {
            return keeper_bench(options);
        }
        if (scenario == "executor") {
            return executor_bench(options);
        }
        if (scenario == "registrar") {
            return registrar_bench(options);
        }
        if (scenario == "bo") {
            return bo_bench(options);
        }
    } catch (const std::exception& e) {
        std::println(stderr, "error: {}", e.what());
        return 1;
    }
    std::print(stderr, "{}", usage);
    return 1;
}
