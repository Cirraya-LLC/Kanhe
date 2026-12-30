// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Workspace checks shared by the console and backup restore. Keep disk I/O,
// HTTP, fixture construction and the destruction of each copy out of the timings.

#include <cstdint>
#include <format>
#include <stdexcept>
#include <string>
#include <utility>

#include <kanhe/core/bytes.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/parallel.hpp>

#include "bench.hpp"
#include "project_validation.hpp"

namespace kanhe::bench {

namespace {

namespace planning = console::planning;
using planning::Json;

std::string workspace(std::uint64_t count, bool chain) {
    // Both fixtures have the same IDs, dates and assignments. Only the
    // prerequisite lists change. Unstarted tasks allow a full-length chain.
    ledger::SeededEntropy ids(1);
    Json state{{"version", 1}, {"projects", Json::array()}, {"notifications", Json::array()}};
    auto& project = state.at("projects")
                        .emplace_back(Json{{"id", to_hex(ids.bytes<32>())},
                                           {"title", "Open day"},
                                           {"description", ""},
                                           {"start", "2027-07-08"},
                                           {"due", "2027-07-12"},
                                           {"archived", false},
                                           {"revision", count + 1},
                                           {"created", 1},
                                           {"updated", count + 1},
                                           {"author", "1:Owen"},
                                           {"tasks", Json::array()},
                                           {"comments", Json::array()},
                                           {"events", Json::array()}});
    auto& tasks = project.at("tasks");
    for (std::uint64_t i = 0; i < count; ++i) {
        auto depends = Json::array();
        if (chain && !tasks.empty()) {
            depends.push_back(tasks.back().at("id"));
        }
        tasks.push_back(Json{{"id", to_hex(ids.bytes<32>())},
                             {"title", std::format("Prepare room {}", i + 1)},
                             {"description", ""},
                             {"start", "2027-07-08"},
                             {"due", "2027-07-09"},
                             {"owner", "2:Clara"},
                             {"status", "todo"},
                             {"priority", "normal"},
                             {"milestone", false},
                             {"depends", std::move(depends)},
                             {"case_id", ""},
                             {"record_id", ""},
                             {"estimate", 45},
                             {"spent", 0},
                             {"author", "1:Owen"},
                             {"created", i + 2},
                             {"updated", i + 2},
                             {"handoff", nullptr}});
    }
    return state.dump();
}

} // namespace

int projects_bench(const Options& options) {
    const auto count = options.number("tasks", planning::max_tasks);
    const auto repeat = options.number("repeat", 20);
    if (count < 2 || count > planning::max_tasks || repeat == 0) {
        throw std::invalid_argument(std::format(
            "projects needs 2 to {} tasks and a positive repeat count", planning::max_tasks));
    }
    Results results;
    results.add("threads", static_cast<double>(ledger::parallelism()), "");
    results.add("tasks", static_cast<double>(count), "");
    for (const bool chain : {false, true}) {
        const std::string name = chain ? "chain" : "independent";
        const auto encoded = workspace(count, chain);
        const auto bytes = as_bytes(encoded);
        results.add(name + " size", static_cast<double>(bytes.size()), "bytes");
        // Warm both paths once before sampling. Each edit checks the merged
        // state in memory after the initial load already parsed and checked it.
        planning::validate_state(planning::parse_state(bytes));
        Latencies load;
        Latencies check;
        for (std::uint64_t i = 0; i < repeat; ++i) {
            const auto start = Clock::now();
            const auto state = planning::parse_state(bytes);
            load.add(elapsed_us(start));
            const auto loaded = Clock::now();
            planning::validate_state(state);
            check.add(elapsed_us(loaded));
        }
        load.report(results, name + " parse and validate");
        check.report(results, name + " validate");
    }
    results.add_process_usage();
    results.print(options.flag("json"));
    return 0;
}

} // namespace kanhe::bench
