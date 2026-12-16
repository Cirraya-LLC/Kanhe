// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>
#include <string_view>

#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/ledger/ledger.hpp>

namespace kanhe::client {

/// A local node recipient. Existing descriptors are the bare X25519 public
/// key in base64url. An ML-KEM-768 key always carries its algorithm tag.
[[nodiscard]] std::optional<Bytes> decode_node_recipient(std::string_view text);

/// Public metadata only. Pass no directory for a remote ledger. A verified
/// mirror cannot tell us which keys the server uses to store its files.
[[nodiscard]] nlohmann::json
post_quantum_readiness(const ledger::Ledger& ledger,
                       const std::optional<std::filesystem::path>& local_directory);

/// Counts in the local ledger. Omit local_directory for a mirror or a user
/// without access to settings. No outbound requests or policy decisions.
[[nodiscard]] nlohmann::json
trust_coverage(const ledger::Ledger& ledger,
               const std::optional<std::filesystem::path>& local_directory);

} // namespace kanhe::client
