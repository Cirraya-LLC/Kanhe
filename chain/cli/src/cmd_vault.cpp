// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <chrono>
#include <print>

#include <kanhe/client/vault_rekey.hpp>

#include "commands.hpp"
#include "output.hpp"
#include "records.hpp"

namespace kanhe::cli {

namespace {

std::string fingerprint(ByteView public_key) {
    const crypto::openssl::Provider provider;
    const auto digest = unwrap(provider.digest(crypto::HashAlg::sha256, public_key), "hashing");
    return to_hex(digest.bytes()).substr(0, 16);
}

} // namespace

int cmd_vault_status(const Args& args) {
    Session session(args);
    const bool has_key = std::filesystem::exists(vault_public_key_path(session));
    const std::optional<Bytes> public_key =
        has_key ? std::optional(vault_public_key(session)) : std::nullopt;
    const auto algorithm =
        public_key ? crypto::openssl::storage_name(
                         unwrap(crypto::openssl::storage_recipient(*public_key), "the vault key"))
                   : std::string_view{};
    const std::filesystem::path private_path = default_vault_key_path(session);
    const bool private_here = std::filesystem::exists(private_path);
    const bool managed = !session.remote() && std::filesystem::is_regular_file(
                                                  session.directory() / "console" / "vault.sealed");
    std::size_t sealed = 0;
    std::size_t plain = 0;
    std::size_t missing = 0;
    for (const auto& [key, record] : session.state().records()) {
        const std::filesystem::path path = session.vault_path(record.id);
        if (!std::filesystem::exists(path)) {
            ++missing;
        } else if (is_sealed_vault(read_file(path))) {
            ++sealed;
        } else {
            ++plain;
        }
    }
    if (args.json()) {
        print_json({{"algorithm", public_key ? Json(algorithm) : Json(nullptr)},
                    {"public_key", public_key ? Json(to_hex(*public_key)) : Json(nullptr)},
                    {"fingerprint", public_key ? Json(fingerprint(*public_key)) : Json(nullptr)},
                    {"private_key", private_here ? Json(private_path.string()) : Json(nullptr)},
                    {"console_sealed_key", managed},
                    {"private_key_encrypted",
                     private_here && crypto::openssl::is_encrypted_pkcs8(read_file(private_path))},
                    {"sealed_records", sealed},
                    {"unsealed_records", plain},
                    {"records_without_private_data", missing}});
        return exit_ok;
    }
    if (!public_key) {
        std::println("vault key:     none (create one with: kanhe vault rekey)");
    } else {
        std::println("vault key:     {} (fingerprint {})", algorithm, fingerprint(*public_key));
        std::println("private key:   {}",
                     private_here
                         ? private_path.string() +
                               (crypto::openssl::is_encrypted_pkcs8(read_file(private_path))
                                    ? " (encrypted)"
                                    : " (NOT encrypted)")
                     : managed ? "sealed in the console"
                               : "no local key file (pass --vault-key to read records)");
    }
    std::println("sealed:        {} records", sealed);
    if (plain > 0) {
        std::println("NOT sealed:    {} records (seal them with: kanhe vault rekey)", plain);
    }
    if (missing > 0) {
        std::println("no data here:  {} records (issued elsewhere)", missing);
    }
    return exit_ok;
}

int cmd_vault_keygen(const Args& args) {
    const std::filesystem::path out = args.need("out");
    const std::filesystem::path public_out = out.string() + ".pub";
    if (std::filesystem::exists(out) || std::filesystem::exists(public_out)) {
        throw CommandError{out.string() + " or " + public_out.string() +
                           " already exists; keys are never overwritten"};
    }
    const auto kem = vault_kem(args);
    const bool encrypt = !args.has("no-passphrase");
    if (!encrypt && args.has("passphrase-file")) {
        throw UsageError{"--no-passphrase and --passphrase-file contradict each other"};
    }
    const std::optional<std::string> secret =
        encrypt ? std::optional(passphrase(args, out.string(), true)) : std::nullopt;
    const auto key = unwrap(crypto::openssl::StorageKey::generate(kem), "generating the vault key");
    save_storage_key(out, key, secret);
    write_file(public_out, encode_vault_public_key(key.public_key()), false);
    if (args.json()) {
        print_json({{"file", out.string()},
                    {"public_file", public_out.string()},
                    {"algorithm", crypto::openssl::storage_name(kem)},
                    {"encrypted", encrypt},
                    {"public_key", to_hex(key.public_key())},
                    {"fingerprint", fingerprint(key.public_key())}});
        return exit_ok;
    }
    std::println("{} vault key written to {}{}", crypto::openssl::storage_name(kem), out.string(),
                 encrypt ? " (encrypted)" : " (NOT encrypted)");
    std::println("public half written to {} (fingerprint {})", public_out.string(),
                 fingerprint(key.public_key()));
    std::println("Use it with: kanhe init --vault-public-key {}   or   kanhe vault rekey "
                 "--new-public-key {}",
                 public_out.string(), public_out.string());
    return exit_ok;
}

int cmd_vault_rekey(const Args& args) {
    Session session(args);
    session.require_primary();
    const std::filesystem::path dir = session.directory();

    using crypto::openssl::StorageKem;
    using crypto::openssl::StorageKey;
    const bool dry_run = args.has("dry-run");
    if (args.has("new-public-key") && args.has("new-passphrase-file")) {
        throw UsageError{"--new-passphrase-file is only for a generated vault key"};
    }
    if (!dry_run && std::filesystem::exists(dir / "console" / "vault.sealed")) {
        throw CommandError{"this console holds the vault key. Upgrade a sealed backup with "
                           "kanhe-console restore --post-quantum into a new directory so the "
                           "console, its backup key and the vault stay together"};
    }

    std::optional<StorageKem> before;
    if (std::filesystem::exists(vault_public_key_path(session))) {
        before = unwrap(crypto::openssl::storage_recipient(vault_public_key(session)),
                        "the current vault key");
    }
    auto kem = vault_kem(args, before.value_or(StorageKem::x25519));
    Bytes new_public;
    if (const auto file = args.get("new-public-key")) {
        auto key = decode_vault_public_key(read_file(*file));
        if (!key) {
            throw CommandError{*file +
                               " is not a vault public key (create one with kanhe vault keygen)"};
        }
        new_public = std::move(*key);
        const auto supplied =
            unwrap(crypto::openssl::storage_recipient(new_public), "the new vault key");
        if (args.has("vault-kem") && supplied != kem) {
            throw UsageError{"--new-public-key does not match --vault-kem"};
        }
        if (kem == StorageKem::ml_kem_768 && supplied == StorageKem::x25519) {
            throw UsageError{"switching back to X25519 requires an explicit --vault-kem x25519"};
        }
        kem = supplied;
    }

    std::optional<StorageKey> current;
    const auto old_key = [&]() -> const StorageKey& {
        if (!current) {
            current.emplace(load_vault_key(session, args));
        }
        return *current;
    };
    const auto attributes = [&](const VaultInventory& count) {
        return Json{{"dry_run", dry_run},
                    {"records", count.records},
                    {"files", count.files},
                    {"request_keys", count.request_keys},
                    {"from_algorithm",
                     before ? Json(crypto::openssl::storage_name(*before)) : Json(nullptr)},
                    {"algorithm", crypto::openssl::storage_name(kem)}};
    };
    if (dry_run) {
        std::optional<StorageKey> trial;
        if (new_public.empty()) {
            trial.emplace(unwrap(StorageKey::generate(kem), "generating a temporary vault key"));
        }
        const NewVault target{std::nullopt, trial ? trial->public_key() : ByteView{new_public},
                              trial ? &*trial : nullptr};
        const auto count = reseal_vault(session, old_key, target);
        if (args.json()) {
            print_json(attributes(count));
        } else {
            std::println("would re-seal {} records, {} kept files and {} request keys with {}. "
                         "Nothing was changed.",
                         count.records, count.files, count.request_keys,
                         crypto::openssl::storage_name(kem));
        }
        return exit_ok;
    }

    // Write the marker only when every item is ready. Session::open can
    // complete either side of an interrupted swap without losing the source.
    const auto next = dir / "vault.next";
    if (!std::filesystem::create_directory(next)) {
        throw CommandError{"another vault change is already in progress"};
    }
    std::optional<StorageKey> generated;
    VaultInventory count;
    try {
        std::filesystem::permissions(next, std::filesystem::perms::owner_all);
        std::filesystem::create_directory(next / "records");
        if (new_public.empty()) {
            const auto secret = passphrase(args, "the new vault key", true, "new-passphrase-file",
                                           "KANHE_NEW_PASSPHRASE");
            const auto key = unwrap(StorageKey::generate(kem), "generating the vault key");
            save_storage_key(next / "vault.key", key, secret);
            generated.emplace(client::load_storage_key(next / "vault.key", [&] { return secret; }));
            if (!std::ranges::equal(generated->public_key(), key.public_key())) {
                throw CommandError{"the saved vault key did not match"};
            }
            new_public.assign(key.public_key().begin(), key.public_key().end());
        }
        const NewVault target{next, new_public, generated ? &*generated : nullptr};
        count = reseal_vault(session, old_key, target);
        write_file(next / "vault.pub", encode_vault_public_key(new_public), false);
        const auto saved = decode_vault_public_key(read_file(next / "vault.pub"));
        if (!saved || *saved != new_public) {
            throw CommandError{"the saved vault public key did not match"};
        }
        write_file(next / "COMPLETE", as_bytes("complete\n"), false);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove_all(next, ignored);
        throw;
    }
    std::optional<std::filesystem::path> previous;
    if (std::filesystem::exists(vault_directory(session))) {
        const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        previous = dir / std::format("vault.old-{:%Y%m%dT%H%M%SZ}", now);
        for (int n = 2; std::filesystem::exists(*previous); ++n) {
            previous = dir / std::format("vault.old-{:%Y%m%dT%H%M%SZ}-{}", now, n);
        }
        std::filesystem::rename(vault_directory(session), *previous);
    }
    std::filesystem::rename(next, vault_directory(session));
    std::filesystem::remove(vault_directory(session) / "COMPLETE");
    if (args.json()) {
        auto out = attributes(count);
        out["public_key"] = to_hex(new_public);
        out["fingerprint"] = fingerprint(new_public);
        out["private_key"] =
            generated ? Json(default_vault_key_path(session).string()) : Json(nullptr);
        out["previous_vault"] = previous ? Json(previous->string()) : Json(nullptr);
        out["reopened"] = generated.has_value();
        print_json(out);
        return exit_ok;
    }
    std::println("re-sealed {} records, {} kept files and {} request keys to {} vault key {}",
                 count.records, count.files, count.request_keys, crypto::openssl::storage_name(kem),
                 fingerprint(new_public));
    if (generated) {
        std::println("new vault key: {} (encrypted)", default_vault_key_path(session).string());
    } else {
        std::println("The private key is held elsewhere. Test it before retiring the old vault.");
    }
    if (previous) {
        std::println("The previous vault and its key remain in {}. Keep them protected until "
                     "you have tested recovery.",
                     previous->string());
    }
    return exit_ok;
}

} // namespace kanhe::cli
