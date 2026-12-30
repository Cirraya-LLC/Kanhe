// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Initialize the console and manage its sealed keys.

#include <algorithm>
#include <exception>
#include <filesystem>
#include <format>
#include <optional>
#include <print>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <kanhe/client/support.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/storage.hpp>
#include <kanhe/core/protocol/keys.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/ledger/environment.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "records.hpp"
#include "serve.hpp"
#include "support.hpp"

namespace kanhe::cli {

/// The first line of an unlock file: a passphrase slot's secret.
std::string unlock_secret(const std::string& file) {
    const Bytes bytes = client::read_file(file);
    std::string text(bytes.begin(), bytes.end());
    text = text.substr(0, text.find('\n'));
    if (text.size() < 8) {
        throw UsageError{"the unlock file " + file + " holds fewer than 8 characters"};
    }
    return text;
}

void unlock_console_keys(console::KeyStore& keys, const Args& args) {
    if (!keys.initialized()) {
        throw CommandError{"the console's keys are not set up (kanhe-console key init)"};
    }
    const std::string secret = args.get("unlock-file")
                                   ? unlock_secret(*args.get("unlock-file"))
                                   : prompt_hidden("The console's passphrase or recovery code: ");
    if (!keys.unlock({console::SlotKind::passphrase, {}}, secret) &&
        !keys.unlock({console::SlotKind::recovery, {}}, secret)) {
        throw UsageError{"that does not unlock the console's keys"};
    }
}

namespace {

Json slot_json(const console::Slot& slot) {
    return {{"kind", console::name_of(slot.kind)},
            {"id", slot.id.empty() ? Json() : Json(slot.id)}};
}

} // namespace

int cmd_console_key_init(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    console::KeyStore store(console::state_directory(dir));
    if (store.initialized()) {
        throw CommandError{"the console's keys are set up already (console key list)"};
    }
    const std::optional<std::string> unlock =
        args.get("unlock-file") ? std::optional(unlock_secret(*args.get("unlock-file")))
                                : std::nullopt;
    ledger::SystemEntropy entropy;
    const auto storage = args.has("post-quantum") ? crypto::openssl::StorageKem::ml_kem_768
                                                  : crypto::openssl::StorageKem::x25519;
    const std::string code = store.initialize(entropy, storage);
    if (unlock) {
        store.add_slot({console::SlotKind::passphrase, {}}, *unlock);
    }
    if (args.json()) {
        Json slots = Json::array();
        for (const auto& slot : store.slots()) {
            slots.push_back(slot_json(slot));
        }
        print_json({{"recovery_code", code},
                    {"storage", crypto::openssl::storage_name(storage)},
                    {"slots", slots}});
        return exit_ok;
    }
    std::println("The console's recovery code (shown once: write it down and keep it safe):");
    std::println("");
    std::println("    {}", code);
    std::println("");
    std::println("It unlocks the console's keys if every passkey and passphrase is lost.");
    if (unlock) {
        std::println("The unlock file opens them too (kanhe-console run --unlock-file).");
    }
    return exit_ok;
}

int cmd_console_setup(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path state = console::state_directory(dir);
    if (console::has_ledger(dir)) {
        throw CommandError{"this directory holds a ledger already (kanhe-console run opens it)"};
    }
    if (const auto pid = running_console(state)) {
        throw CommandError{std::format(
            "the console runs on this directory (process {}): stop it first, or set it up there",
            *pid)};
    }
    const std::string file = args.need("credential");
    const auto passkey =
        unwrap(protocol::decode_presence_credential(read_file(file)), "reading " + file);
    const std::optional<std::string> unlock =
        args.get("unlock-file") ? std::optional(unlock_secret(*args.get("unlock-file")))
                                : std::nullopt;
    std::filesystem::create_directories(state);
    console::KeyStore keys(state);
    ledger::SystemEntropy entropy;
    console::FirstRun run;
    try {
        run = console::set_up(
            {dir, args.need("name"), passkey, std::nullopt, unlock, args.has("long-term")}, keys,
            entropy);
    } catch (const std::invalid_argument& e) {
        throw UsageError{e.what()};
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        print_json({{"ledger", id_json(run.ledger)},
                    {"owner", id_json(run.owner)},
                    {"user", args.need("name")},
                    {"long_term", args.has("long-term")},
                    {"storage", args.has("long-term") ? "ML-KEM-768" : "X25519"},
                    {"recovery_code", run.recovery_code}});
        return exit_ok;
    }
    std::println("made the ledger {} with its owner {}, who signs in with the passkey in {}",
                 hex_id(run.ledger), args.need("name"), file);
    if (args.has("long-term")) {
        std::println("Its root key, log key, and the console's witness key are ML-DSA-65 "
                     "and ML-KEM-768 protects the key store, vault and new sealed backups.");
    }
    std::println("");
    std::println("The console's recovery code (shown once: write it down and keep it safe):");
    std::println("");
    std::println("    {}", run.recovery_code);
    std::println("");
    std::println("It unlocks the console's keys, and registers a new passkey, if every passkey is "
                 "lost.");
    std::println("Start the console with: kanhe-console run{}",
                 unlock ? " --unlock-file FILE" : "");
    return exit_ok;
}

int cmd_console_key_import(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string name = args.positional()[0];
    if (!console::valid_key_name(name)) {
        throw UsageError{"a key's name is 1 to 64 lower-case letters, digits, '.', '_', or '-'"};
    }
    console::KeyStore store(console::state_directory(dir));
    if (!store.initialized()) {
        throw CommandError{"the console's keys are not set up (console key init)"};
    }
    if (name == "vault") {
        // The ledger's vault key: it opens records' private data and kept files.
        auto vault = load_storage_key(args.positional()[1], args);
        const std::filesystem::path pub = dir / "vault" / "vault.pub";
        const auto expected =
            std::filesystem::exists(pub) ? decode_vault_public_key(read_file(pub)) : std::nullopt;
        if (!expected || !std::ranges::equal(*expected, vault.public_key())) {
            throw CommandError{"this is not the ledger's vault key"};
        }
        store.seal_vault_key(vault);
        if (args.json()) {
            print_json(
                {{"imported", "vault"},
                 {"algorithm", vault.kem() == crypto::openssl::StorageKem::ml_kem_768 ? "ml-kem-768"
                                                                                      : "x25519"}});
        } else {
            std::println("sealed the ledger's vault key in the console; the file itself is "
                         "unchanged");
        }
        return exit_ok;
    }
    const auto key = load_key(args.positional()[1], args);
    store.seal(name, key);
    if (args.json()) {
        print_json({{"imported", name}, {"public_key", client::public_key_json(key.public_key())}});
    } else {
        std::println("sealed the key {} in the console ({}); the file itself is unchanged", name,
                     crypto::name(key.algorithm()));
    }
    return exit_ok;
}

int cmd_console_key_list(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    console::KeyStore store(console::state_directory(dir));
    std::vector<console::SealedKeyInfo> keys;
    std::optional<std::string_view> storage;
    std::optional<std::string_view> vault;
    try {
        if (store.initialized()) {
            storage = crypto::openssl::storage_name(unwrap(
                crypto::openssl::storage_recipient(store.recipient()), "reading the storage key"));
        }
        // A console can adopt an existing vault without rekeying it.
        if (const auto key = store.vault_public_key()) {
            vault = crypto::openssl::storage_name(
                unwrap(crypto::openssl::storage_recipient(*key), "reading the vault key"));
        }
        keys = store.keys();
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        Json slots = Json::array();
        for (const auto& slot : store.slots()) {
            slots.push_back(slot_json(slot));
        }
        Json list = Json::array();
        for (const auto& k : keys) {
            list.push_back(
                {{"name", k.name}, {"public_key", client::public_key_json(k.public_key)}});
        }
        print_json({{"set_up", storage.has_value()},
                    {"storage", storage ? Json(*storage) : Json(nullptr)},
                    {"slots", slots},
                    {"keys", list},
                    {"vault_key", vault.has_value()},
                    {"vault_algorithm", vault ? Json(*vault) : Json(nullptr)}});
        return exit_ok;
    }
    if (!storage) {
        std::println("the console's keys are not set up (console key init)");
        return exit_ok;
    }
    std::println("storage: {}", *storage);
    for (const auto& slot : store.slots()) {
        std::println("slot: {}{}", console::name_of(slot.kind),
                     slot.id.empty() ? "" : " " + slot.id.substr(0, 12));
    }
    if (keys.empty() && !vault) {
        std::println("no keys sealed (console key import NAME FILE)");
    }
    for (const auto& k : keys) {
        std::println("key: {:<24} {}", k.name, crypto::name(k.public_key.algorithm));
    }
    if (vault) {
        std::println("key: {:<24} {} (the ledger's vault key)", "vault", *vault);
    }
    return exit_ok;
}

int cmd_console_key_remove(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string name = args.positional().front();
    console::KeyStore store(console::state_directory(dir));
    if (name == "vault" ? !store.remove_vault_key() : !store.remove_key(name)) {
        throw CommandError{"the console holds no key named " + name};
    }
    if (args.json()) {
        print_json({{"removed", name}});
    } else {
        std::println("removed the key {} from the console", name);
    }
    return exit_ok;
}

} // namespace kanhe::cli
