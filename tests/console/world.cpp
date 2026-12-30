// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "world.hpp"

#include <algorithm>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/node/contracts.hpp>
#include <kanhe/node/record_files.hpp>

namespace console_tests {

const kanhe::crypto::Provider& provider() {
    static const kanhe::crypto::openssl::Provider instance;
    return instance;
}

std::string compiler() {
#if defined(BO_PROGRAM)
    return BO_PROGRAM;
#else
    return {};
#endif
}

kanhe::test::SoftPasskey passkey(std::uint8_t id) {
    auto key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::esp256);
    REQUIRE(key);
    auto shared = std::make_shared<const kanhe::crypto::openssl::KeyPair>(std::move(*key));
    kanhe::test::SoftPasskey p;
    p.public_key = shared->public_key();
    p.key = shared;
    p.credential_id = kanhe::Bytes(16, id);
    return p;
}

std::string session_of(const http::Response& r) {
    return json_of(r)["session"].get<std::string>();
}

TempDirectory::TempDirectory() {
    static int counter = 0;
    path = std::filesystem::temp_directory_path() /
           ("kanhe-console-test-" + std::to_string(::getpid()) + "-" + std::to_string(++counter));
    std::filesystem::remove_all(path);
}

TempDirectory::~TempDirectory() {
    std::filesystem::remove_all(path);
}

ConsoleWorld::ConsoleWorld(bool first_run) {
    web.set_origins(console::loopback_origins(7470));
    if (!first_run) {
        std::filesystem::create_directories(dir.path / "statements");
    }
}

ConsoleWorld::~ConsoleWorld() = default;

http::Response ConsoleWorld::post_as(const std::string& path, const nlohmann::json& body,
                                     const std::string& token) {
    return web.handle(json_request("POST", path, body, token, origin));
}

http::Response ConsoleWorld::post(const std::string& path, const nlohmann::json& body) {
    return web.handle(json_request("POST", path, body, std::nullopt, origin));
}

http::Response ConsoleWorld::get(const std::string& path, const std::string& token) {
    auto r = request("GET", path, "localhost:7470");
    r.headers.emplace_back("authorization", "Bearer " + token);
    return web.handle(r);
}

std::string ConsoleWorld::invite(std::string user, console::Role role) {
    auto people = console::load_people(state);
    auto [code, invitation] =
        console::make_invitation(provider(), entropy, std::move(user), role, clock.now());
    people.invitations.push_back(invitation);
    console::save_people(state, people);
    return code;
}

std::string ConsoleWorld::session_for(const std::string& name, console::Role role) {
    auto people = console::load_people(state);
    people.users.push_back({name, role, clock.now(), {}, {}, {}});
    console::save_people(state, people);
    return sessions.create(name);
}

http::Response ConsoleWorld::enroll(const kanhe::test::SoftPasskey& passkey,
                                    const std::string& code, const std::string& name,
                                    const std::string& prf, std::optional<bool> long_term) {
    const auto begun = post("/console/api/enroll/begin", {{"code", code}, {"name", name}});
    if (begun.status != 200) {
        return begun;
    }
    const auto options = json_of(begun);
    const auto challenge =
        *kanhe::from_base64url(options["public_key"]["challenge"].get<std::string>());
    nlohmann::json finish{
        {"ceremony", options["ceremony"]},
        {"attestation_object", kanhe::to_base64url(passkey.attestation(provider()))},
        {"client_data_json",
         kanhe::to_base64url(passkey.client_data("webauthn.create", challenge))},
        {"label", "laptop"},
        {"prf", prf}};
    if (long_term) {
        finish["long_term"] = *long_term;
    }
    return post("/console/api/enroll/finish", finish);
}

http::Response ConsoleWorld::sign_in(const kanhe::test::SoftPasskey& passkey,
                                     const std::string& prf) {
    const auto begun = post("/console/api/sign-in/begin", nlohmann::json::object());
    REQUIRE(begun.status == 200);
    const auto options = json_of(begun);
    const auto challenge =
        *kanhe::from_base64url(options["public_key"]["challenge"].get<std::string>());
    const auto proof = passkey.sign(provider(), challenge);
    return post("/console/api/sign-in/finish",
                {{"ceremony", options["ceremony"]},
                 {"credential_id", kanhe::to_base64url(proof.credential_id)},
                 {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                 {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                 {"signature", kanhe::to_base64url(proof.signature)},
                 {"prf", prf}});
}

FirstRunWorld::FirstRunWorld(const std::string& prf, std::optional<bool> long_term) {
    // The ledger checks statements' times against the system's clock.
    w.clock.set(kanhe::ledger::SystemClock{}.now());
    w.web.set_on_ready([this] { ready = true; });
    const auto begun = w.post("/console/api/enroll/begin",
                              {{"code", w.invite("", console::Role::owner)}, {"name", "Alice"}});
    REQUIRE(begun.status == 200);
    // The first run asks for the PRF output at once, with the console's salt.
    CHECK(json_of(begun)["public_key"]["extensions"]["prf"]["eval"]["first"].is_string());
    const auto answer =
        w.enroll(alice, w.invite("", console::Role::owner), "Alice", prf, long_term);
    REQUIRE(answer.status == 200);
    made = json_of(answer);
}

FirstRunWorld::~FirstRunWorld() = default;

Served::Served(FirstRunWorld& f) : session(kanhe::client::Location{f.w.dir.path}) {
    f.w.web.set_ledger(&session.ledger());
    // As LedgerApi::record_evidence: a checkpoint by the sealed log key
    // first, unless the latest covers the record, then the bundle.
    f.w.web.set_evidence([this, &f](const kanhe::protocol::Id& record, auto done) {
        const auto log = f.w.keys.open("log");
        std::uint64_t last = 0;
        session.ledger().read_state([&](const kanhe::protocol::LedgerState& state) {
            if (const auto* r = state.record(record)) {
                for (const std::uint64_t index : r->history) {
                    last = std::max(last, index);
                }
            }
        });
        const auto latest = session.ledger().latest_checkpoint();
        if (!latest || latest->checkpoint.tree_size <= last) {
            REQUIRE(session.ledger().checkpoint(log));
        }
        auto bundle = session.ledger().export_evidence(log, record);
        done(bundle ? kanhe::protocol::encode_bundle(*bundle)
                    : kanhe::Result<kanhe::Bytes>(std::unexpected(bundle.error())));
    });
    // As LedgerApi::instance_evidence.
    f.w.web.set_instance_evidence(
        [this, &f, dir = f.w.dir.path](const kanhe::protocol::Id& instance, auto done) {
            const auto log = f.w.keys.open("log");
            REQUIRE(session.ledger().checkpoint(log));
            auto bundle = session.ledger().export_evidence(log, instance);
            REQUIRE(bundle);
            done(kanhe::node::contract_evidence(provider(), dir, *bundle));
        });
    f.w.web.set_submitter([this, dir = f.w.dir.path](kanhe::Bytes body, bool submission,
                                                     auto respond) {
        // As POST /v1/statements answers; a submission's private data
        // and files kept as the node keeps them.
        std::optional<kanhe::cbor::Value> parts;
        kanhe::Bytes statement = body;
        if (submission) {
            parts = *kanhe::cbor::decode(body);
            statement = *parts->find(1)->as_bytes();
        }
        const auto registered = session.ledger().submit(statement);
        // A registration's private data (key 2); a call's consent
        // bundles (key 3) the node keeps, which this stand-in drops.
        if (registered && parts && parts->find(2) != nullptr) {
            const auto id = registered->statement_id;
            kanhe::client::write_file(dir / "vault" / "records" /
                                          (kanhe::to_hex(id.bytes()) + ".cbor"),
                                      *parts->find(2)->as_bytes(), true);
            if (const auto* files = parts->find(4)) {
                for (const auto& file : *kanhe::node::decode_sealed_files(*files)) {
                    REQUIRE(kanhe::node::store_record_file(dir, id, file));
                }
            }
        }
        http::Response r;
        r.status = registered ? 201 : 422;
        const std::string text =
            (registered
                 ? nlohmann::json{{"statement_id", kanhe::to_hex(registered->statement_id.bytes())},
                                  {"index", registered->index}}
                 : nlohmann::json{{"error", {{"message", registered.error().detail}}}})
                .dump();
        r.body.assign(text.begin(), text.end());
        respond(std::move(r));
    });
}

Served::~Served() = default;

} // namespace console_tests
