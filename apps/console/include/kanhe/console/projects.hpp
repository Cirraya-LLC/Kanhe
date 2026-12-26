// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

#include <kanhe/ledger/environment.hpp>

namespace kanhe::console {

/// The authenticated session's name and start time. The current role and
/// account creation time come from the console directory on each operation.
/// Only the local CLI passes std::nullopt, recorded separately as @cli.
struct ProjectSession {
    std::string user;
    protocol::Timestamp created;
};

struct ProjectError : std::runtime_error {
    int status;
    std::string code;

    ProjectError(int http_status, std::string reason, const std::string& message)
        : std::runtime_error(message), status(http_status), code(std::move(reason)) {}
};

/// The console's shared planning data plus just this account's notifications.
/// The directory is state_directory(ledger). No ledger operation is performed.
[[nodiscard]] nlohmann::json project_view(const std::filesystem::path& directory,
                                          const std::optional<ProjectSession>& session);

/// Project the remaining work in a project_view over seven calendar days
/// starting at YYYY-MM-DD. Show all minutes, including any above the daily
/// capacity per person. A projection never reschedules or reassigns a task.
[[nodiscard]] nlohmann::json project_schedule(const nlohmann::json& view, std::string_view start,
                                              unsigned capacity);

/// Apply one edit with the same directory lock as changes to console users.
/// A project revision protects work being edited concurrently. A handover is
/// a change in responsibility only and never grants signing authority.
[[nodiscard]] nlohmann::json change_project(const std::filesystem::path& directory,
                                            const std::optional<ProjectSession>& session,
                                            const nlohmann::json& command, ledger::Clock& clock,
                                            ledger::Entropy& entropy);

} // namespace kanhe::console
