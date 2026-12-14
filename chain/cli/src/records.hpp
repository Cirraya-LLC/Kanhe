// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <kanhe/client/ranges.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/scripts.hpp>

#include "support.hpp"

/// The vault's keys from options and passphrases.
namespace kanhe::cli {

/// Parse an explicit --vault-kem or keep the caller's default.
[[nodiscard]] crypto::openssl::StorageKem
vault_kem(const Args& args,
          crypto::openssl::StorageKem fallback = crypto::openssl::StorageKem::x25519);
[[nodiscard]] crypto::openssl::StorageKey load_storage_key(const std::filesystem::path& path,
                                                           const Args& args);
/// Loads the vault private key from --vault-key (default <ledger>/vault/vault.key)
/// and checks that it matches the ledger's vault public key.
[[nodiscard]] crypto::openssl::StorageKey load_vault_key(const client::Session& session,
                                                         const Args& args);
/// Load a fixed-suite X25519 key for a peer protocol or connector.
[[nodiscard]] crypto::openssl::HpkeKey load_hpke_key(const std::filesystem::path& path,
                                                     const Args& args);
/// Reads a record's private data, loading the vault key (--vault-key) only if
/// the file is sealed.
[[nodiscard]] Vault read_vault(const client::Session& session, const protocol::Id& record,
                               const Args& args);

/// A source as --source names it (spec v0.18): RECORD on this ledger (a full
/// id or a prefix), or LEDGER:RECORD, both full ids, on another.
[[nodiscard]] protocol::Source parse_source(const client::Session& session,
                                            const std::string& text);

/// A verifier's trust, from verify's options: --ledger-id, --witness,
/// --witness-vkey, --tsa-root, --attachment, --trust-node, --distrust, and
/// --range-context (those a command takes); and this build's range proof
/// verifier (client::range_verifier: empty without Longfellow ZK, so that
/// proofs are reported as not checked).
[[nodiscard]] protocol::VerifyOptions verify_options(const Args& args);

/// The context --range-context HEX requires of every range proof (spec
/// v0.22): 1 to 64 bytes; nullopt without the option. A UsageError for
/// anything else.
[[nodiscard]] std::optional<Bytes> range_context_option(const Args& args);

/// The algorithms --distrust ALG@YYYY-MM-DD names (spec v0.21), each once;
/// a UsageError names the entry that is not one.
[[nodiscard]] std::vector<protocol::Distrust> distrust_options(const Args& args);

/// A script's file below `root`, against its approval (spec v0.18): "same"
/// (that size and hash under `hash`, the ledger's), "changed", or
/// "missing".
[[nodiscard]] std::string script_file_status(const crypto::Provider& provider, crypto::HashAlg hash,
                                             const std::filesystem::path& root,
                                             const protocol::ScriptFile& file);

} // namespace kanhe::cli
