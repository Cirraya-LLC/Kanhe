// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <string>
#include <vector>

#include <kanhe/client/access.hpp>
#include <kanhe/client/backups.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/client/vault_rekey.hpp>
#include <kanhe/node/approvals.hpp>

namespace kanhe::client {

namespace {

namespace fs = std::filesystem;

protocol::Id file_id(const fs::path& name) {
    return unwrap(protocol::to_id(unwrap(from_hex(name.string()), "vault file name")),
                  "vault object id");
}

// Use the backup allow-list. Never discard an unrecognized item or follow a
// link while building the replacement directory.
std::vector<fs::path> inventory(const fs::path& vault) {
    std::vector<fs::path> items;
    if (fs::is_symlink(vault)) {
        throw ActionError{"the vault directory must not be a link"};
    }
    if (!fs::exists(vault)) {
        return items;
    }
    for (const auto& file : fs::recursive_directory_iterator(vault)) {
        const auto path = file.path().lexically_relative(vault);
        const auto status = file.symlink_status();
        if (fs::is_directory(status)) {
            continue;
        }
        if (!fs::is_regular_file(status) ||
            (path != "COMPLETE" && !backup_path_allowed("vault/" + path.generic_string()))) {
            throw ActionError{"unrecognized item in the vault: " + path.string()};
        }
        if (path != "vault.key" && path != "vault.pub" && path != "COMPLETE") {
            items.push_back(path);
        }
    }
    std::ranges::sort(items);
    return items;
}

} // namespace

VaultInventory reseal_vault(const Session& session,
                            const std::function<const crypto::openssl::StorageKey&()>& current,
                            const NewVault& target) {
    if (session.remote()) {
        throw UsageError{"rekey the vault on its own ledger host"};
    }
    if (node::held_count(session.directory()) != 0) {
        throw ActionError{"finish or withdraw pending approvals before rekeying the vault"};
    }
    const auto& ledger = session.state().ledger_id();
    const auto source = vault_directory(session);
    const auto items = inventory(source);
    // An empty vault has no item with which to check a supplied public key.
    if (items.empty() && !target.verify) {
        static_cast<void>(unwrap(crypto::openssl::seal_storage(target.recipient,
                                                               as_bytes("Kanhe vault key check"),
                                                               {}, as_bytes("check")),
                                 "checking the new vault key"));
    }
    VaultInventory count;
    for (const auto& path : items) {
        const auto stage = [&](Bytes sealed) {
            if (target.directory) {
                const auto dest = *target.directory / path;
                fs::create_directories(dest.parent_path());
                write_file(dest, sealed, true);
                if (target.verify) {
                    return read_file(dest);
                }
            }
            return sealed;
        };
        if (path.parent_path() == "records") {
            const auto id = file_id(path.stem());
            const auto bytes = read_file(source / path);
            const auto vault = checked_vault(
                session, id,
                open_vault_file(bytes, ledger, id, is_sealed_vault(bytes) ? &current() : nullptr));
            const auto sealed = stage(seal_vault(ledger, id, vault, target.recipient));
            if (target.verify) {
                static_cast<void>(
                    checked_vault(session, id, open_vault_file(sealed, ledger, id, target.verify)));
            }
            ++count.records;
        } else if (path.parent_path() == "access") {
            const auto request = file_id(path.stem());
            const auto key = open_request_key(read_file(source / path), request, current());
            const auto sealed = stage(seal_request_key(target.recipient, request, key));
            if (target.verify) {
                const auto check = open_request_key(sealed, request, *target.verify);
                if (!std::ranges::equal(check.public_key(), key.public_key())) {
                    throw ActionError{"the re-sealed request key did not match"};
                }
            }
            ++count.request_keys;
        } else if (path.parent_path().parent_path() == "files") {
            const auto id = file_id(path.parent_path().filename());
            const auto name = path.stem().string();
            std::size_t index = 0;
            const auto parsed = std::from_chars(name.data(), name.data() + name.size(), index);
            const auto body = registration_of(session, id);
            if (parsed.ec != std::errc{} || parsed.ptr != name.data() + name.size() ||
                index >= body.attachments.size()) {
                throw ActionError{"unknown attachment in the vault: " + path.string()};
            }
            const auto& attachment = body.attachments[index];
            const auto& key = current();
            const auto vault = load_vault(session, id, &key);
            const SecureBytes plain(
                open_record_file(session, id, {index, attachment, true}, vault, key));
            const auto sealed = stage(
                seal_record_file(ledger, id, attachment.name, plain.view(), target.recipient));
            if (target.verify) {
                const SecureBytes check(
                    open_sealed_file(sealed, ledger, id, attachment.name, *target.verify));
                if (!std::ranges::equal(check.view(), plain.view())) {
                    throw ActionError{"the re-sealed attachment did not match"};
                }
            }
            ++count.files;
        } else {
            throw ActionError{"unexpected vault path: " + path.string()};
        }
    }
    return count;
}

} // namespace kanhe::client
