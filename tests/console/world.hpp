// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include <kanhe/client/session.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/crypto.hpp>
#include <kanhe/core/protocol/common.hpp>
#include <kanhe/ledger/environment.hpp>

#include "requests.hpp"
#include "support/authenticator.hpp"

namespace console_tests {

namespace console = kanhe::console;
namespace protocol = kanhe::protocol;

inline constexpr kanhe::protocol::Timestamp minute = 60'000;

const kanhe::crypto::Provider& provider();
/// The path to this build's Bo compiler, if available.
std::string compiler();
kanhe::test::SoftPasskey passkey(std::uint8_t id);
std::string session_of(const http::Response& r);

/// A fresh directory, removed at the end of the test.
struct TempDirectory {
    std::filesystem::path path;
    TempDirectory();
    ~TempDirectory();
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
};

/// A console on localhost:7470 with a ledger marker by default. Set first_run
/// to start with an empty directory and enroll the first owner.
struct ConsoleWorld {
    TempDirectory dir;
    std::filesystem::path state = console::state_directory(dir.path);
    kanhe::ledger::ManualClock clock{1'800'000'000'000};
    kanhe::ledger::SeededEntropy entropy{11};
    console::Sessions sessions{state, provider(), clock, entropy};
    console::KeyStore keys{state};
    console::Console web{
        console::Services{state, &provider(), &clock, &entropy, &sessions, &keys, compiler()}};
    std::string origin = "http://localhost:7470";

    explicit ConsoleWorld(bool first_run = false);
    ~ConsoleWorld();

    http::Response post_as(const std::string& path, const nlohmann::json& body,
                           const std::string& token);
    http::Response post(const std::string& path, const nlohmann::json& body);
    http::Response get(const std::string& path, const std::string& token);

    std::string invite(std::string user, console::Role role);
    /// A session for a user of the console, made without a passkey.
    std::string session_for(const std::string& name, console::Role role);

    /// Registers a passkey using an invitation code. On first run, long_term
    /// selects the key storage option.
    http::Response enroll(const kanhe::test::SoftPasskey& passkey, const std::string& code,
                          const std::string& name = {}, const std::string& prf = {},
                          std::optional<bool> long_term = std::nullopt);
    /// Signs in with a passkey and its PRF output, if any.
    http::Response sign_in(const kanhe::test::SoftPasskey& passkey, const std::string& prf = {});
};

/// The console's first run, done by registering the setup link's passkey.
struct FirstRunWorld {
    ConsoleWorld w{true};
    kanhe::test::SoftPasskey alice = passkey(1);
    bool ready = false;
    nlohmann::json made;

    /// Supply the PRF output and key storage choice for first run, if any.
    explicit FirstRunWorld(const std::string& prf = {},
                           std::optional<bool> long_term = std::nullopt);
    ~FirstRunWorld();
};

/// The ledger the first run made, served to the console as the node would.
struct Served {
    kanhe::client::Session session;

    explicit Served(FirstRunWorld& f);
    ~Served();
};

} // namespace console_tests
