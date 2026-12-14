// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "records.hpp"

#include <algorithm>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace kanhe::cli {

crypto::openssl::StorageKem vault_kem(const Args& args, crypto::openssl::StorageKem fallback) {
    const auto requested = args.get("vault-kem");
    if (!requested) {
        return fallback;
    }
    if (*requested == "ml-kem-768") {
        return crypto::openssl::StorageKem::ml_kem_768;
    }
    if (*requested == "x25519") {
        return crypto::openssl::StorageKem::x25519;
    }
    throw UsageError{"--vault-kem takes ml-kem-768 or x25519"};
}

crypto::openssl::StorageKey load_storage_key(const std::filesystem::path& path, const Args& args) {
    return client::load_storage_key(path, [&] { return passphrase(args, path.string()); });
}

crypto::openssl::HpkeKey load_hpke_key(const std::filesystem::path& path, const Args& args) {
    return unwrap(crypto::openssl::HpkeKey::require_x25519(load_storage_key(path, args)),
                  "loading " + path.string());
}

crypto::openssl::StorageKey load_vault_key(const client::Session& session, const Args& args) {
    const std::filesystem::path path = args.has("vault-key")
                                           ? std::filesystem::path(*args.get("vault-key"))
                                           : default_vault_key_path(session);
    if (!std::filesystem::exists(path)) {
        throw CommandError{"no vault key at " + path.string() + "; pass --vault-key FILE"};
    }
    auto key = load_storage_key(path, args);
    const Bytes expected = vault_public_key(session);
    if (!std::ranges::equal(key.public_key(), expected)) {
        throw CommandError{path.string() + " is not this ledger's vault key"};
    }
    return key;
}

Vault read_vault(const client::Session& session, const protocol::Id& record, const Args& args) {
    return client::read_vault(session, record, [&] { return load_vault_key(session, args); });
}

/// A source as --source names it: RECORD on this ledger (a full id or a
/// prefix), or LEDGER:RECORD, both full ids, on another.
protocol::Source parse_source(const client::Session& session, const std::string& text) {
    const auto colon = text.find(':');
    if (colon == std::string::npos) {
        return {session.state().ledger_id(), session.record_id(text)};
    }
    auto id = [&](std::string_view part) {
        const auto bytes = from_hex(part);
        const auto parsed =
            bytes ? protocol::to_id(*bytes) : Result<protocol::Id>(std::unexpected(bytes.error()));
        if (!parsed) {
            throw UsageError{"--source is RECORD, or LEDGER:RECORD with both full hex ids: " +
                             text};
        }
        return *parsed;
    };
    const protocol::Id ledger = id(std::string_view(text).substr(0, colon));
    if (ledger == session.state().ledger_id()) {
        return {ledger, session.record_id(text.substr(colon + 1))};
    }
    return {ledger, id(std::string_view(text).substr(colon + 1))};
}

protocol::VerifyOptions verify_options(const Args& args) {
    protocol::VerifyOptions options;
    if (const auto ledger_id = args.get("ledger-id")) {
        const auto bytes = from_hex(*ledger_id);
        if (!bytes) {
            throw UsageError{"--ledger-id must be the full hex ledger id"};
        }
        options.expected_ledger = unwrap(protocol::to_id(*bytes), "ledger id");
    }
    for (const std::string& path : args.all("witness")) {
        options.trusted_witnesses.push_back(load_public_key(path));
    }
    options.trusted_timestamp_roots = client::load_certificates(args.all("tsa-root"));
    options.trusted_network_witnesses = client::network_witness_keys(args.all("witness-vkey"));
    for (const std::string& item : args.all("attachment")) {
        auto [name, path] = split_pair(item, "--attachment");
        options.attachment_contents[name] = read_file(path);
    }
    // Trust nodes (spec v0.16): named here, never by the evidence.
    for (const std::string& item : args.all("trust-node")) {
        auto [ledger_text, name] = split_pair(item, "--trust-node");
        const auto bytes = from_hex(ledger_text);
        const auto id =
            bytes ? protocol::to_id(*bytes) : Result<protocol::Id>(std::unexpected(bytes.error()));
        if (!id || name.empty()) {
            throw UsageError{"--trust-node is LEDGER=NAME: the trust node's full hex ledger id, "
                             "and the name to give it"};
        }
        if (std::ranges::any_of(options.trust_nodes,
                                [&](const protocol::TrustNode& n) { return n.ledger == *id; })) {
            throw UsageError{"--trust-node names each trust node once"};
        }
        options.trust_nodes.push_back({*id, name});
    }
    options.distrust = distrust_options(args);
    // Range proofs (spec v0.22): their arithmetic, and a required context.
    options.range_verifier = range_verifier();
    options.range_context = range_context_option(args);
    return options;
}

std::optional<Bytes> range_context_option(const Args& args) {
    const auto text = args.get("range-context");
    if (!text) {
        return std::nullopt;
    }
    const auto bytes = from_hex(*text);
    if (!bytes || bytes->empty() || bytes->size() > protocol::max_range_context) {
        throw UsageError{"--range-context takes 1 to 64 bytes in hex"};
    }
    return *bytes;
}

std::vector<protocol::Distrust> distrust_options(const Args& args) {
    const std::vector<std::string> texts = args.all("distrust");
    // Read again with each entry, so that a refusal names the entry.
    for (std::size_t n = 1; n <= texts.size(); ++n) {
        if (auto parsed = protocol::parse_distrust(std::span(texts).first(n)); !parsed) {
            throw UsageError{std::string(parsed.error().detail) + " ('" + texts[n - 1] + "')"};
        }
    }
    return unwrap(protocol::parse_distrust(texts), "--distrust");
}

std::string script_file_status(const crypto::Provider& provider, crypto::HashAlg hash,
                               const std::filesystem::path& root,
                               const protocol::ScriptFile& file) {
    std::filesystem::path base = root;
    while (base.has_relative_path() && base.filename().empty()) {
        base = base.parent_path();
    }
    std::error_code ec;
    if (std::filesystem::is_symlink(std::filesystem::symlink_status(base, ec))) {
        return "symlink";
    }
    std::filesystem::path current = base;
    for (const std::filesystem::path& part : std::filesystem::path(file.path)) {
        current /= part;
        const auto st = std::filesystem::symlink_status(current, ec);
        if (ec) {
            return "missing";
        }
        if (std::filesystem::is_symlink(st)) {
            return "symlink";
        }
    }
    const auto st = std::filesystem::symlink_status(current, ec);
    if (ec || !std::filesystem::is_regular_file(st)) {
        return "missing";
    }
    const Bytes content = read_file(current);
    const auto digest = unwrap(provider.digest(hash, content), "hashing " + current.string());
    return content.size() == file.size && std::ranges::equal(digest.bytes(), file.digest)
               ? "same"
               : "changed";
}

} // namespace kanhe::cli
