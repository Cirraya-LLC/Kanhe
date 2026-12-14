// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <array>
#include <cstddef>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>

#include <kanhe/client/readiness.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/node/long_term.hpp>

namespace kanhe::client {

namespace {

using json = nlohmann::json;

struct Counts {
    std::size_t classical = 0;
    std::size_t post_quantum = 0;

    void count(crypto::SigAlg algorithm) {
        if (node::post_quantum_algorithm(algorithm)) {
            ++post_quantum;
        } else {
            ++classical;
        }
    }

    [[nodiscard]] json report() const {
        return {{"classical", classical}, {"post_quantum", post_quantum}};
    }
};

/// Inspect only the small public descriptors. A missing, malformed or
/// unreadable descriptor must never prevent a ledger from reporting status.
std::string_view recipient(const std::filesystem::path& dir, bool vault) {
    std::error_code error;
    const auto folder = dir / (vault ? "vault" : "console");
    const auto file = folder / (vault ? "vault.pub" : "node.pub");
    for (const auto& path : {folder, file}) {
        const auto status = std::filesystem::symlink_status(path, error);
        if (status.type() == std::filesystem::file_type::not_found) {
            return "not-configured";
        }
        if (error || (path == folder ? !std::filesystem::is_directory(status)
                                     : !std::filesystem::is_regular_file(status))) {
            return "unknown";
        }
    }
    std::ifstream in(file, std::ios::binary);
    std::array<char, 4097> data{};
    in.read(data.data(), static_cast<std::streamsize>(data.size()));
    if (!in.eof() || in.bad() || in.gcount() <= 0) {
        return "unknown";
    }
    std::string_view text(data.data(), static_cast<std::size_t>(in.gcount()));
    if (vault) {
        const auto key = decode_vault_public_key(as_bytes(text));
        return key ? "X25519" : "unknown";
    }
    if (text.ends_with('\n')) {
        text.remove_suffix(1);
    }
    const auto key = from_base64url(text);
    return key && key->size() == crypto::openssl::hpke_public_key_size ? "X25519" : "unknown";
}

} // namespace

json post_quantum_readiness(const ledger::Ledger& ledger,
                            const std::optional<std::filesystem::path>& local_directory) {
    Counts people;
    Counts machines;
    Counts presence;
    ledger.read_state([&](const protocol::LedgerState& state) {
        for (const auto& [id, actor] : state.actors()) {
            if (actor.revoked || actor.is_organization()) {
                continue;
            }
            auto& group = actor.kind == protocol::ActorKind::person ? people : machines;
            group.count(actor.key.algorithm);
            for (const auto& credential : actor.presence) {
                presence.count(credential.key.algorithm);
            }
        }
    });
    const auto vault = local_directory ? recipient(*local_directory, true) : "not-checked";
    const auto store = local_directory ? recipient(*local_directory, false) : "not-checked";
    // A stored cosignature is not a verifier's trust decision. Likewise a
    // writer's public key says nothing about an old file or the TLS peer.
    return {{"people", people.report()},
            {"machines", machines.report()},
            {"presence", presence.report()},
            {"vault", vault},
            {"console_keys", store},
            {"new_console_backups", store},
            {"existing_backups", "not-checked"},
            {"delivery", "X25519"},
            {"relay", "X25519"},
            {"transport", "not-checked"},
            {"evidence", "verify-separately"}};
}

} // namespace kanhe::client
