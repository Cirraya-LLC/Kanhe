// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include <kanhe/client/vault_rekey.hpp>
#include <kanhe/ledger/backup.hpp>

namespace kanhe::console {

struct StorageUpgrade {
    ledger::BackupSummary restored;
    client::VaultInventory vault;
    std::size_t signing_keys = 0;
    std::string recovery_code;
};

/// Restore and verify a signed, sealed backup in a private staging directory.
/// Publish a new directory only after all replacement keys and data reopen.
/// The existing ledger, backup and signing identities are left alone.
[[nodiscard]] StorageUpgrade restore_with_new_storage(ByteView file, std::string_view code,
                                                      const std::filesystem::path& destination,
                                                      const std::optional<std::string>& passphrase);

} // namespace kanhe::console
