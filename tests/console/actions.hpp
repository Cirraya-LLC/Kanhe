// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <utility>

#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/common.hpp>

#include "world.hpp"

namespace console_tests {

/// Approve a prepared action with a passkey.
http::Response approve(ConsoleWorld& w, const std::string& token, const nlohmann::json& prepared,
                       const kanhe::test::SoftPasskey& passkey);

/// Upload a file and register a photo with the owner's passkey.
http::Response upload(ConsoleWorld& w, const std::string& token, const std::string& name,
                      std::string_view content);
const nlohmann::json& photo_kind();
kanhe::protocol::Id register_photo(FirstRunWorld& f, const std::string& token,
                                   const std::string& photo);

/// Use the callback API for a route that finishes on the calling thread.
http::Response post_async(ConsoleWorld& w, const std::string& path, const std::string& token,
                          const nlohmann::json& body);
http::Response proof(ConsoleWorld& w, const std::string& token, const nlohmann::json& body);

#if defined(BO_PROGRAM)

std::string lending_source();
/// Deploy rules and return the contract ID.
std::string deploy(FirstRunWorld& f, const std::string& token, const std::string& source);
/// Prepare and approve an intent and return its statement ID.
std::string act(FirstRunWorld& f, const std::string& token, nlohmann::json intent);

/// Writes a file as a node or a poll would, its folder made first.
void put(const std::filesystem::path& path, const kanhe::Bytes& content);

/// The actor a console user acts as, in hex.
std::string actor_of(FirstRunWorld& f, const std::string& token, const std::string& name);
/// A person the owner approves in three taps (their actor, their passkey,
/// what they may do): their session and their actor's id.
std::pair<std::string, std::string> add_person(FirstRunWorld& f, const std::string& owner,
                                               const std::string& name,
                                               const kanhe::test::SoftPasskey& key,
                                               const nlohmann::json& may);

#endif

} // namespace console_tests
