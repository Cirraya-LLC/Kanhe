// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Edits arrive from a browser. A saved workspace can also come from a
// restored backup. Check both shapes without running a server or writing.
#include <cstddef>
#include <cstdint>

#include <nlohmann/json.hpp>

#include "project_validation.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace planning = kanhe::console::planning;
    if (size > planning::max_bytes) {
        return 0;
    }
    const auto validate = [](const nlohmann::json& input) {
        if (input.contains("action")) {
            planning::validate_change(input);
        } else {
            planning::validate_state(input);
        }
    };
    nlohmann::json input;
    try {
        input = planning::parse_input({data, size});
        validate(input);
    } catch (const kanhe::console::ProjectError&) {
        return 0;
    }
    // Any accepted input has a bounded depth, and reading its canonical
    // JSON must preserve all fields, including dates, IDs and revisions.
    const auto again = nlohmann::json::parse(input.dump());
    validate(again);
    if (input != again) {
        __builtin_trap();
    }
    return 0;
}
