// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <nlohmann/json.hpp>

#include <kanhe/console/projects.hpp>
#include <kanhe/core/bytes.hpp>

namespace kanhe::console::planning {

using Json = nlohmann::json;
inline constexpr std::string_view cli = "@cli";
inline constexpr std::size_t max_projects = 128;
inline constexpr std::size_t max_tasks = 2048;
inline constexpr std::size_t max_comments = 4096;
inline constexpr std::size_t max_events = 200;
inline constexpr std::size_t max_notifications = 2048;
inline constexpr std::size_t per_person = 100;
// The whole file must fit in a single item of a console backup.
inline constexpr std::size_t max_bytes = 8 * 1024 * 1024;
inline constexpr std::uint64_t max_minutes = 10'000'000;
inline constexpr std::uint64_t max_integer = (std::uint64_t{1} << 53) - 1;

[[noreturn]] inline void conflict(const char* message) {
    throw ProjectError(409, "conflict", message);
}

[[noreturn]] inline void missing(const char* message) {
    throw ProjectError(404, "not_found", message);
}

/// A required Gregorian date, independent of the machine's time zone.
[[nodiscard]] std::chrono::sys_days project_day(std::string_view value);

/// Check only the supplied fields before copying anything out of an input.
/// The check on the resulting state also sees untouched dates, dependencies,
/// past participants and replies. Neither function performs I/O.
[[nodiscard]] Json parse_input(ByteView bytes);
void validate_change(const Json& command);
void validate_state(const Json& state);

/// The live console, backup checks and restores accept the same workspace.
[[nodiscard]] Json parse_state(ByteView bytes);

} // namespace kanhe::console::planning
