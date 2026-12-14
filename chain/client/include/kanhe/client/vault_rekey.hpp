// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>

#include <kanhe/client/session.hpp>
#include <kanhe/crypto/openssl.hpp>

namespace kanhe::client {

struct VaultInventory {
    std::size_t records = 0;
    std::size_t files = 0;
    std::size_t request_keys = 0;
};

struct NewVault {
    std::filesystem::path directory;
    ByteView recipient;
    /// Absent for a key kept elsewhere. A local key reopens every new file.
    const crypto::openssl::StorageKey* verify = nullptr;
};

/// Validate a local vault, including the attachments and request keys beside
/// the records. With a target, re-seal each item into a separate directory.
/// The caller owns the directory swap and the new private key, if any.
[[nodiscard]] VaultInventory
reseal_vault(const Session& session,
             const std::function<const crypto::openssl::StorageKey&()>& current,
             const NewVault* target);

} // namespace kanhe::client
