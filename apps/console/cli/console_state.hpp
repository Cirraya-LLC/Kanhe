// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <sys/types.h>

namespace kanhe::console {
struct Invitation;
class KeyStore;
struct People;
} // namespace kanhe::console

namespace kanhe::cli {

class Args;

/// The live process recorded in the console state directory, if any.
[[nodiscard]] std::optional<pid_t> running_console(const std::filesystem::path& state);

/// Read the first line of the file passed to --unlock-file.
[[nodiscard]] std::string unlock_secret(const std::string& file);

/// Unlocks the console's sealed keys with --unlock-file, else a passphrase
/// or recovery code typed on the terminal.
void unlock_console_keys(console::KeyStore& keys, const Args& args);

[[nodiscard]] console::People read_people(const std::filesystem::path& state);

/// Replace the pending first-run invitation under the people directory lock.
void save_startup_invitation(const std::filesystem::path& state,
                             const console::Invitation& invitation);

} // namespace kanhe::cli
