// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Create, inspect, check and restore sealed console backups.

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <functional>
#include <optional>
#include <print>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

#include <kanhe/console/activity.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/storage.hpp>
#include <kanhe/ledger/backup.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/storage.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "serve.hpp"
#include "support.hpp"

namespace kanhe::cli {

int cmd_console_backup_now(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::filesystem::path state = console::state_directory(dir);
    if (const auto pid = running_console(state)) {
        throw CommandError{std::format(
            "the console runs (process {}): back up from its Settings (Back up now)", *pid)};
    }
    console::KeyStore keys(state);
    if (!keys.initialized()) {
        throw CommandError{"the console's keys are not set up: nothing to seal backups to"};
    }
    const std::string secret = args.get("unlock-file")
                                   ? unlock_secret(*args.get("unlock-file"))
                                   : prompt_hidden("The console's passphrase or recovery code: ");
    if (!keys.unlock({console::SlotKind::passphrase, {}}, secret) &&
        !keys.unlock({console::SlotKind::recovery, {}}, secret)) {
        throw UsageError{"that does not unlock the console's keys"};
    }
    std::optional<std::filesystem::path> folder;
    if (const auto given = args.get("folder")) {
        folder = *given;
    } else {
        folder = console::load_settings(state).backup_folder;
    }
    if (!folder) {
        throw UsageError{"no backup folder: give --folder, or set one (console settings set)"};
    }
    Session session(dir);
    // Settle any next log or root key the ledger rotated to while stopped.
    {
        auto sealed = [&](std::string_view name) -> std::optional<crypto::PublicKey> {
            for (const console::SealedKeyInfo& k : keys.keys()) {
                if (k.name == name) {
                    return k.public_key;
                }
            }
            return std::nullopt;
        };
        auto settle = [&](std::string_view current, std::string_view next, std::string_view retired,
                          const crypto::PublicKey& in_effect) {
            const auto made = sealed(next);
            if (!made || *made != in_effect) {
                return;
            }
            const auto kept = sealed(current);
            if (kept && *kept != *made) {
                keys.seal(retired, keys.open(current));
            }
            if (!kept || *kept != *made) {
                keys.seal(current, keys.open(next));
            }
            static_cast<void>(keys.remove_key(next));
        };
        settle(console::log_key_name, console::next_log_key_name, console::retired_log_key_name,
               session.state().log_key());
        settle(console::root_key_name, console::next_root_key_name, console::retired_root_key_name,
               session.state().root_key());
    }
    ledger::SystemClock clock;
    std::filesystem::path written;
    try {
        written = console::write_sealed_backup(session.ledger(), shared_provider(), dir, keys,
                                               keys.open("log"), *folder, clock.now());
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
    console::BackupStatus status = console::load_backup_status(state);
    status.at = clock.now();
    status.file = written.string();
    status.size = std::filesystem::file_size(written);
    status.failed_at = 0;
    status.problem.clear();
    console::save_backup_status(state, status);
    console::record_activity(
        state, {clock.now(), "cli", "backups.write", {{"file", written.filename().string()}}});
    if (args.json()) {
        print_json({{"file", written.string()}, {"size", status.size}});
    } else {
        std::println("backed up to {} ({} bytes), sealed: the recovery code opens it",
                     written.string(), status.size);
    }
    return exit_ok;
}

int cmd_console_backup_list(const Args& args) {
    std::optional<std::filesystem::path> folder;
    if (const auto given = args.get("folder")) {
        folder = *given;
    } else {
        folder =
            console::load_settings(console::state_directory(args.console_ledger())).backup_folder;
    }
    if (!folder) {
        throw UsageError{"no backup folder: give --folder"};
    }
    std::vector<std::filesystem::path> files;
    std::error_code ec;
    for (auto it = std::filesystem::directory_iterator(*folder, ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
        if (it->is_regular_file() && console::backup_extension(it->path().filename().string())) {
            files.push_back(it->path());
        }
    }
    std::ranges::sort(files, std::greater{});
    Json list = Json::array();
    for (const auto& f : files) {
        Json item = {{"file", f.string()}, {"size", std::filesystem::file_size(f)}};
        try {
            const auto info = console::sealed_backup_info(read_file(f));
            item["ledger_id"] = hex_id(info.ledger);
            item["created"] = format_time(info.created);
            item["algorithm"] = crypto::openssl::storage_name(info.storage);
        } catch (const std::runtime_error& e) {
            item["error"] = e.what();
        }
        list.push_back(std::move(item));
    }
    if (args.json()) {
        print_json(list);
        return exit_ok;
    }
    if (list.empty()) {
        std::println("no sealed backups in {}", folder->string());
    }
    for (const auto& item : list) {
        std::println("{}  {}  {}  {}", item.value("created", "?"), item.value("algorithm", "?"),
                     item.value("ledger_id", std::string("?")).substr(0, 12),
                     item["file"].get<std::string>());
    }
    return exit_ok;
}

namespace {

/// Keep both input size and file type bounded, even in a shared backup folder.
Bytes drill_file(const std::filesystem::path& path) {
    constexpr std::size_t limit = 256U * 1024U * 1024U;
    struct Input {
        int fd;
        ~Input() {
            if (fd >= 0) {
                ::close(fd);
            }
        }
    };
    const Input file{::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (file.fd < 0 || ::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        static_cast<std::uintmax_t>(st.st_size) > limit) {
        throw CommandError{"give a regular sealed backup file up to 256 MiB"};
    }
    Bytes data(static_cast<std::size_t>(st.st_size));
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto n = ::read(file.fd, data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            throw CommandError{"the sealed backup could not be read in full"};
        }
        offset += static_cast<std::size_t>(n);
    }
    std::uint8_t extra = 0;
    if (::read(file.fd, &extra, 1) != 0) {
        throw CommandError{"the sealed backup changed while reading it"};
    }
    return data;
}

std::string backup_code(const Args& args) {
    if (const auto from = args.get("recovery-code-file")) {
        const Bytes bytes = read_file(*from);
        const std::string code(bytes.begin(), bytes.end());
        return code.substr(0, code.find('\n'));
    }
    return prompt_hidden("The console's recovery code: ");
}

} // namespace

int cmd_console_backup_check(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const auto state = console::state_directory(dir);
    if (running_console(state)) {
        throw CommandError{"stop the console before checking the backup"};
    }
    const auto file = drill_file(args.positional().front());
    const auto code = backup_code(args);
    const auto lock = unwrap(ledger::DirectoryLock::acquire_existing(dir), "locking the ledger");
    console::BackupCheck check;
    try {
        check = unwrap(console::check_sealed_backup(file, code, shared_provider(), dir),
                       "checking the sealed backup");
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
    const auto& checked = check.restored;
    const auto id = hex_id(checked.ledger_id);
    const auto at = ledger::SystemClock{}.now();
    auto status = console::load_backup_status(state);
    status.drill = console::RestoreDrill{id, at, checked.created, checked.size};
    console::save_backup_status(state, status);
    const nlohmann::json result{{"ledger_id", id},
                                {"at", at},
                                {"created", checked.created},
                                {"entries", checked.size},
                                {"files", checked.files},
                                {"local_entries", check.local_entries},
                                {"in_memory", true}};
    console::record_activity(state, {at, "cli", "backups.check", result});
    if (args.json()) {
        print_json(result);
    } else {
        std::println("in-memory restore passed for ledger {} through entry {} of {} ({} files)", id,
                     checked.size, check.local_entries, checked.files);
    }
    return exit_ok;
}

int cmd_console_restore(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path file = args.positional().front();
    if (args.has("unlock-file") && !args.has("post-quantum")) {
        throw UsageError{"--unlock-file sets a new slot and requires --post-quantum"};
    }
    if (args.has("post-quantum") && !args.has("ledger")) {
        throw UsageError{"give --ledger NEW_DIRECTORY to keep the current ledger intact"};
    }
    if (std::filesystem::exists(dir / "statements")) {
        throw CommandError{"a ledger already exists at " + dir.string() +
                           "; restore into a new directory"};
    }
    const auto code = backup_code(args);
    if (args.has("post-quantum")) {
        const auto passphrase = args.get("unlock-file")
                                    ? std::optional(unlock_secret(*args.get("unlock-file")))
                                    : std::nullopt;
        console::StorageUpgrade upgraded;
        try {
            upgraded = console::restore_with_new_storage(read_file(file), code, dir, passphrase);
        } catch (const std::exception& e) {
            throw CommandError{e.what()};
        }
        const auto& result = upgraded.restored;
        if (args.json()) {
            print_json({{"ledger_id", hex_id(result.ledger_id)},
                        {"directory", dir.string()},
                        {"entries", result.entries},
                        {"checkpoints", result.checkpoints},
                        {"files", result.files},
                        {"storage", "ML-KEM-768"},
                        {"signing_keys", upgraded.signing_keys},
                        {"records", upgraded.vault.records},
                        {"attachments", upgraded.vault.files},
                        {"request_keys", upgraded.vault.request_keys},
                        {"unlock_slots_reset", true},
                        {"unlock_file_set", passphrase.has_value()},
                        {"backup_folder_reset", true},
                        {"recovery_code", upgraded.recovery_code}});
            return exit_ok;
        }
        std::println("Restored ledger {} to {}. Audit passed.", hex_id(result.ledger_id),
                     dir.string());
        std::println("ML-KEM-768 storage verified for {} signing keys, {} records, "
                     "{} attachments and {} request keys.",
                     upgraded.signing_keys, upgraded.vault.records, upgraded.vault.files,
                     upgraded.vault.request_keys);
        std::println("Save this new recovery code now (shown once):\n\n    {}\n",
                     upgraded.recovery_code);
        std::println("Keep the original code for old backups. Signing keys and passkey identities "
                     "are unchanged. Old unlock slots were reset.");
        std::println("Unlock with the new code{} and sign in again with each owner's or admin's "
                     "PRF passkey to enable automatic unlock. Choose a new backup folder.",
                     passphrase ? " or the new unlock file" : "");
        return exit_ok;
    }
    Result<ledger::BackupSummary> restored = fail(Errc::unavailable, "not restored");
    try {
        restored = console::restore_sealed_backup(read_file(file), code, dir);
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
    if (!restored) {
        throw CommandError{"restoring: " + std::string(restored.error().detail)};
    }
    Session session(dir);
    const auto audit = session.ledger().audit();
    if (!audit) {
        throw CommandError{"the restored ledger does not audit: " +
                           std::string(audit.error().detail)};
    }
    if (args.json()) {
        print_json({{"ledger_id", hex_id(session.ledger().id())},
                    {"directory", dir.string()},
                    {"entries", audit->entries},
                    {"checkpoints", audit->checkpoints},
                    {"files", restored->files}});
        return exit_ok;
    }
    std::println("restored ledger {} with its console to {}: {} entries, audit passed",
                 hex_id(session.ledger().id()), dir.string(), audit->entries);
    std::println("start it with: kanhe-console run --ledger {} (it starts locked: the recovery "
                 "code or the owner's passkey unlocks it)",
                 dir.string());
    return exit_ok;
}

} // namespace kanhe::cli
