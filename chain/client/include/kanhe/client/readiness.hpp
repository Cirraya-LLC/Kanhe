// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>

#include <nlohmann/json.hpp>

#include <kanhe/ledger/ledger.hpp>

namespace kanhe::client {

/// Public metadata only. Pass no directory for a remote ledger. A verified
/// mirror cannot tell us which keys the server uses to store its files.
[[nodiscard]] nlohmann::json
post_quantum_readiness(const ledger::Ledger& ledger,
                       const std::optional<std::filesystem::path>& local_directory);

} // namespace kanhe::client
