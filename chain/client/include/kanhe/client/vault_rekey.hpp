// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <optional>

#include <kanhe/client/session.hpp>
#include <kanhe/crypto/openssl.hpp>

namespace kanhe::client {

struct VaultInventory {
    std::size_t records = 0;
    std::size_t files = 0;
    std::size_t request_keys = 0;
};

struct NewVault {
    /// Absent for a dry run. Exercise the same encryption in memory.
    std::optional<std::filesystem::path> directory;
    ByteView recipient;
    /// Absent for a key kept elsewhere. A local key reopens every new file.
    const crypto::openssl::StorageKey* verify = nullptr;
};

/// Check and re-seal every local record, attachment and request key. A dry
/// run discards each result after checking it.
/// The caller owns the directory swap and the new private key, if any.
[[nodiscard]] VaultInventory
reseal_vault(const Session& session,
             const std::function<const crypto::openssl::StorageKey&()>& current,
             const NewVault& target);

} // namespace kanhe::client
