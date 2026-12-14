// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

#include <kanhe/client/records.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/console/storage.hpp>
#include <kanhe/ledger/environment.hpp>

namespace kanhe::console {

namespace {

namespace fs = std::filesystem;
using crypto::openssl::StorageKem;
using crypto::openssl::StorageKey;

struct StagingDirectory {
    fs::path path;

    explicit StagingDirectory(const fs::path& target) {
        if (fs::symlink_status(target).type() != fs::file_type::not_found) {
            throw std::runtime_error("restore --post-quantum needs a new directory");
        }
        fs::create_directories(target.parent_path());
        std::string pattern = (target.parent_path() / ".kanhe-restore-XXXXXX").string();
        if (::mkdtemp(pattern.data()) == nullptr) {
            throw std::system_error(errno, std::generic_category(), "staging the restore");
        }
        path = pattern;
    }

    StagingDirectory(const StagingDirectory&) = delete;
    StagingDirectory& operator=(const StagingDirectory&) = delete;

    void publish(const fs::path& target) {
        // Even an empty directory created by somebody else during the
        // restore must survive. Both supported hosts can enforce this atomically.
#if defined(__linux__)
        if (::renameat2(AT_FDCWD, path.c_str(), AT_FDCWD, target.c_str(), RENAME_NOREPLACE) != 0) {
            throw std::system_error(errno, std::generic_category(), "publishing the restore");
        }
#elif defined(__APPLE__)
        if (::renamex_np(path.c_str(), target.c_str(), RENAME_EXCL) != 0) {
            throw std::system_error(errno, std::generic_category(), "publishing the restore");
        }
#else
        if (fs::symlink_status(target).type() != fs::file_type::not_found) {
            throw std::runtime_error("the restore destination already exists");
        }
        fs::rename(path, target);
#endif
        path.clear();
    }

    ~StagingDirectory() {
        if (!path.empty()) {
            std::error_code ignored;
            fs::remove_all(path, ignored);
        }
    }
};

void replace_storage(const client::Session& session, std::string_view code,
                     const std::optional<std::string>& passphrase, StorageUpgrade& result) {
    const auto& dir = session.directory();
    const auto console = dir / "console";
    const auto vault = dir / "vault";
    KeyStore source(console);
    if (!source.unlock({SlotKind::recovery, {}}, code)) {
        throw std::runtime_error("the restored console cannot be unlocked with this recovery code");
    }
    const auto previous = source.open_vault_key();
    const auto recipient = client::decode_vault_public_key(client::read_file(vault / "vault.pub"));
    if (!recipient || !std::ranges::equal(*recipient, previous.public_key())) {
        throw std::runtime_error("the console and the vault do not have matching keys");
    }
    const auto next = dir / "console.next";
    KeyStore replacement(next);
    ledger::SystemEntropy entropy;
    result.recovery_code = replacement.initialize(entropy, StorageKem::ml_kem_768);
    if (passphrase) {
        replacement.add_slot({SlotKind::passphrase, {}}, *passphrase);
    }

    const auto keys = source.keys();
    for (const auto& key : keys) {
        replacement.seal(key.name, source.open(key.name));
    }
    result.signing_keys = keys.size();
    const auto relay = source.hpke_public_key("relay");
    if (relay) {
        replacement.seal_hpke_key("relay", source.open_hpke_key("relay"));
    }
    const auto generated = client::unwrap(StorageKey::generate(StorageKem::ml_kem_768),
                                          "making the replacement vault key");
    replacement.seal_vault_key(generated);

    // Test the actual slots from disk, then reopen every new key. Use the
    // recovered vault key to verify the re-encrypted data before publishing.
    replacement.lock();
    if (passphrase && !replacement.unlock({SlotKind::passphrase, {}}, *passphrase)) {
        throw std::runtime_error("the new unlock file did not unlock the restored keys");
    }
    replacement.lock();
    if (!replacement.unlock({SlotKind::recovery, {}}, result.recovery_code)) {
        throw std::runtime_error("the new recovery code did not unlock the restored keys");
    }
    for (const auto& key : keys) {
        if (replacement.open(key.name).public_key() != key.public_key) {
            throw std::runtime_error("a signing key changed during the restore");
        }
    }
    if (replacement.open("log").public_key() != session.state().log_key()) {
        throw std::runtime_error("the restored log key does not match the ledger");
    }
    if (relay && !std::ranges::equal(replacement.open_hpke_key("relay").public_key(), *relay)) {
        throw std::runtime_error("the relay key changed during the restore");
    }
    const auto recovered = replacement.open_vault_key();
    if (!std::ranges::equal(generated.public_key(), recovered.public_key())) {
        throw std::runtime_error("the replacement vault key did not reopen");
    }

    const auto destination = dir / "vault.next";
    fs::create_directories(destination / "records");
    fs::permissions(destination, fs::perms::owner_all);
    client::write_file(destination / "vault.pub",
                       client::encode_vault_public_key(recovered.public_key()), false);
    const auto written =
        client::decode_vault_public_key(client::read_file(destination / "vault.pub"));
    if (!written || !std::ranges::equal(*written, recovered.public_key())) {
        throw std::runtime_error("the new vault public key did not read back");
    }
    const client::NewVault target{destination, *written, &recovered};
    result.vault =
        client::reseal_vault(session, [&]() -> const StorageKey& { return previous; }, &target);

    // This tree is private and disposable. Keep users, passkeys, configuration
    // and activity intact. No old slot or externally readable vault.key belongs
    // in the new copy. Do not let it prune the original's automatic backups.
    fs::remove_all(vault);
    fs::rename(destination, vault);
    for (const auto* name : {"keys", "slots", "node.pub", "vault.sealed", "relay.sealed"}) {
        fs::remove_all(console / name);
        if (fs::exists(next / name)) {
            fs::rename(next / name, console / name);
        }
    }
    fs::remove(next);
    auto settings = load_settings(console);
    if (settings.backup_folder) {
        settings.backup_folder.reset();
        save_settings(console, settings);
    }
}

} // namespace

StorageUpgrade restore_with_new_storage(ByteView file, std::string_view code,
                                        const fs::path& destination,
                                        const std::optional<std::string>& passphrase) {
    auto target = fs::absolute(destination).lexically_normal();
    if (!target.has_filename()) {
        target = target.parent_path();
    }
    StagingDirectory stage(target);
    StorageUpgrade result;
    result.restored = client::unwrap(restore_sealed_backup(file, code, stage.path, target),
                                     "restoring the backup");
    if (!result.restored.is_signed || result.restored.skipped_entries != 0 ||
        result.restored.skipped_files != 0) {
        throw std::runtime_error("a storage upgrade needs a complete signed console backup");
    }
    {
        client::Session session(stage.path);
        replace_storage(session, code, passphrase, result);
        const auto audit = client::unwrap(session.ledger().audit(), "auditing the upgraded copy");
        if (session.ledger().id() != result.restored.ledger_id ||
            audit.entries != result.restored.entries ||
            audit.checkpoints != result.restored.checkpoints) {
            throw std::runtime_error("the upgraded copy does not match the backup");
        }
    }
    stage.publish(target);
    return result;
}

} // namespace kanhe::console
