// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The web console's server side: its page, its headers, and the Host and
// Origin checks every request passes first.

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/access.hpp>
#include <kanhe/client/backups.hpp>
#include <kanhe/client/long_term.hpp>
#include <kanhe/client/peers.hpp>
#include <kanhe/client/public_witness.hpp>
#include <kanhe/client/public_witnesses.hpp>
#include <kanhe/client/ranges.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/client/relay.hpp>
#include <kanhe/client/relay_server.hpp>
#include <kanhe/client/session.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/client/witness.hpp>
#include <kanhe/console/activity.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/kinds.hpp>
#include <kanhe/console/people.hpp>
#include <kanhe/console/projects.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/storage.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/approval_file.hpp>
#include <kanhe/core/protocol/approvals.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/exchange.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/ranges.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/witness.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/verify.hpp>
#include <kanhe/node/approvals.hpp>
#include <kanhe/node/contracts.hpp>
#include <kanhe/node/executor.hpp>
#include <kanhe/node/keeper.hpp>
#include <kanhe/node/peers.hpp>
#include <kanhe/node/published.hpp>
#include <kanhe/node/record_files.hpp>
#include <kanhe/node/server.hpp>
#include <kanhe/node/sources.hpp>
#include <kanhe/node/trust.hpp>
#include <kanhe/search/index.hpp>

#include "support/authenticator.hpp"
#include "support/ledger_world.hpp"

namespace console = kanhe::console;
namespace http = kanhe::node::http;

namespace {

http::Request request(std::string method, std::string path, std::string host,
                      std::string origin = {}) {
    http::Request r;
    r.method = std::move(method);
    r.target = path;
    // As the server parses a target: its path, and its query (here without
    // percent-encoding).
    if (const std::size_t question = path.find('?'); question != std::string::npos) {
        std::string_view query = std::string_view(path).substr(question + 1);
        while (!query.empty()) {
            const std::string_view pair = query.substr(0, query.find('&'));
            const std::size_t equals = pair.find('=');
            r.query.emplace(std::string(pair.substr(0, equals)),
                            equals == std::string_view::npos
                                ? std::string()
                                : std::string(pair.substr(equals + 1)));
            query.remove_prefix(std::min(query.size(), pair.size() + 1));
        }
        path.resize(question);
    }
    r.path = std::move(path);
    r.headers.emplace_back("host", std::move(host));
    if (!origin.empty()) {
        r.headers.emplace_back("origin", std::move(origin));
    }
    return r;
}

std::string header(const http::Response& r, std::string_view name) {
    for (const auto& [key, value] : r.headers) {
        if (key == name) {
            return value;
        }
    }
    return {};
}

std::string body(const http::Response& r) {
    return {r.body.begin(), r.body.end()};
}

const kanhe::crypto::Provider& provider() {
    static const kanhe::crypto::openssl::Provider instance;
    return instance;
}

/// A fresh directory, removed at the end of the test.
struct TempDirectory {
    std::filesystem::path path;
    TempDirectory() {
        static int counter = 0;
        path =
            std::filesystem::temp_directory_path() /
            ("kanhe-console-test-" + std::to_string(::getpid()) + "-" + std::to_string(++counter));
        std::filesystem::remove_all(path);
    }
    ~TempDirectory() { std::filesystem::remove_all(path); }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
};

constexpr kanhe::protocol::Timestamp minute = 60'000;

/// The compiler the console runs: this build's bo, where it has one.
std::string compiler() {
#if defined(BO_PROGRAM)
    return BO_PROGRAM;
#else
    return {};
#endif
}

} // namespace

TEST_CASE("the console serves its page with its security headers", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const auto page = c.handle(request("GET", "/console/", "localhost:7470"));
    CHECK(page.status == 200);
    CHECK(page.content_type == "text/html; charset=utf-8");
    CHECK(body(page).starts_with("<!doctype html>"));
    CHECK(header(page, "Content-Security-Policy") == console::content_security_policy);
    CHECK(header(page, "X-Content-Type-Options") == "nosniff");
    CHECK(header(page, "X-Frame-Options") == "DENY");
    CHECK(header(page, "Cache-Control") == "no-store");
    for (const std::string host : {"127.0.0.1:7470", "[::1]:7470", "LOCALHOST:7470"}) {
        INFO(host);
        CHECK(c.handle(request("GET", "/console/console.js", host)).status == 200);
        CHECK(c.handle(request("GET", "/console/work.js", host)).status == 200);
    }
    const auto script = c.handle(request("GET", "/console/console.js", "localhost:7470"));
    CHECK(script.content_type == "text/javascript; charset=utf-8");
    const auto moved = c.handle(request("GET", "/console", "localhost:7470"));
    CHECK(moved.status == 308);
    CHECK(header(moved, "Location") == "/console/");
    const auto missing = c.handle(request("GET", "/console/nothing", "localhost:7470"));
    CHECK(missing.status == 404);
    CHECK(header(missing, "Content-Security-Policy") == console::content_security_policy);
    const auto api = c.handle(request("GET", "/console/api/nothing", "localhost:7470"));
    CHECK(api.status == 404);
    CHECK(api.content_type == "application/json");
}

TEST_CASE("the desktop shortcut opens the console root on the same server", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const auto manifest =
        c.handle(request("GET", "/console/console.webmanifest", "localhost:7470"));
    REQUIRE(manifest.status == 200);
    CHECK(manifest.content_type == "application/manifest+json");
    CHECK(header(manifest, "Cache-Control") == "no-store");
    const auto app = nlohmann::json::parse(body(manifest));
    CHECK(app.at("id") == "/console/");
    CHECK(app.at("start_url") == "./");
    CHECK(app.at("scope") == "./");
    CHECK(app.at("display") == "standalone");
    CHECK(app.at("icons").at(0).at("src") == "kanhe.svg");
    const auto icon = c.handle(request("GET", "/console/kanhe.svg", "localhost:7470"));
    CHECK(icon.status == 200);
    CHECK(icon.content_type == "image/svg+xml");
    CHECK(header(icon, "Content-Security-Policy") == console::content_security_policy);
}

TEST_CASE("the console answers only for its own names (DNS rebinding)", "[console]") {
    console::Console c;
    CHECK(c.handle(request("GET", "/console/", "localhost:7470")).status == 503);
    c.set_origins(console::loopback_origins(7470));
    for (const std::string host : {"attacker.example:7470", "localhost:7471", "localhost",
                                   "localhost:0", "localhost:x", "local host:7470", ""}) {
        INFO(host);
        CHECK(c.handle(request("GET", "/console/", host)).status != 200);
    }
    http::Request no_host;
    no_host.method = "GET";
    no_host.path = "/console/";
    CHECK(c.handle(no_host).status == 400);
}

TEST_CASE("the console refuses other sites' pages", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    const std::string host = "localhost:7470";
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:7470")).status == 200);
    CHECK(c.handle(request("GET", "/console/", host, "https://attacker.example")).status == 403);
    CHECK(c.handle(request("GET", "/console/", host, "http://localhost:7471")).status == 403);
    CHECK(c.handle(request("GET", "/console/", host, "null")).status == 403);
    // A request that changes something must say it comes from the console.
    CHECK(c.handle(request("POST", "/console/api/session", host)).status == 403);
    CHECK(c.handle(request("POST", "/console/api/nothing", host, "http://localhost:7470")).status ==
          404);
    CHECK(c.handle(request("POST", "/console/", host, "http://localhost:7470")).status == 405);
}

TEST_CASE("a request whose JSON nests too deep is refused before anything reads it", "[console]") {
    console::Console c;
    c.set_origins(console::loopback_origins(7470));
    auto sent = [&](const std::string& path, const std::string& text) {
        auto r = request("POST", path, "localhost:7470", "http://localhost:7470");
        r.body.assign(text.begin(), text.end());
        return c.handle(r);
    };
    // Copying or writing such JSON out would recurse 100,000 deep.
    const std::string deep =
        R"({"sheet": )" + std::string(100'000, '[') + std::string(100'000, ']') + "}";
    const auto refused = sent("/console/api/rules/form", deep);
    CHECK(refused.status == 400);
    CHECK(body(refused).contains("nests deeper than 64"));
    // Brackets in a string are text; 64 levels pass this check.
    const std::string in_text = R"({"sheet": ")" + std::string(1000, '[') + R"("})";
    CHECK(sent("/console/api/nothing", in_text).status == 404);
    CHECK(sent("/console/api/nothing", std::string(64, '[') + std::string(64, ']')).status == 404);
    CHECK(sent("/console/api/nothing", std::string(65, '[') + std::string(65, ']')).status == 400);
}

TEST_CASE("a public URL is the console's only name", "[console]") {
    const auto origin = console::parse_origin("https://Ledger.Example.com/");
    REQUIRE(origin);
    CHECK(origin->text() == "https://ledger.example.com");
    CHECK(origin->authority() == "ledger.example.com");
    CHECK(console::parse_origin("https://ledger.example.com:8443")->text() ==
          "https://ledger.example.com:8443");
    CHECK(console::parse_origin("http://ledger.example.com:80")->port == 0);
    for (const std::string_view bad :
         {"ftp://ledger.example.com", "https://", "https://ledger.example.com/path",
          "https://user@ledger.example.com", "https://ledger.example.com:99999",
          "https://ledger.example.com?x", "ledger.example.com"}) {
        INFO(bad);
        CHECK_FALSE(console::parse_origin(bad));
    }
    console::Console c;
    c.set_origins({*origin});
    CHECK(c.handle(request("GET", "/console/", "ledger.example.com")).status == 200);
    CHECK(c.handle(request("GET", "/console/", "ledger.example.com:443")).status == 200);
    CHECK(c.handle(request("GET", "/console/", "localhost:7470")).status == 421);
}

TEST_CASE("a session's bearer token", "[console][sessions]") {
    const std::string token = "khs_" + std::string(43, 'A');
    CHECK(console::bearer_token("Bearer " + token) == token);
    CHECK(console::bearer_token("bearer " + token) == token);
    for (const std::string& bad :
         {"Bearer " + token + "A", "Bearer " + token.substr(0, 46), "Basic " + token,
          "Bearer  " + token.substr(1), "Bearer kht_" + std::string(43, 'A'),
          "Bearer khs_" + std::string(42, 'A') + "=", "Bearer khs_" + std::string(42, 'A') + " ",
          std::string("Bearer"), std::string()}) {
        INFO(bad);
        CHECK_FALSE(console::bearer_token(bad));
    }
}

TEST_CASE("sessions end when idle, at their lifetime, on sign-out, and when revoked",
          "[console][sessions]") {
    const TempDirectory dir;
    kanhe::ledger::ManualClock clock(1'800'000'000'000);
    kanhe::ledger::SeededEntropy entropy(7);
    console::Sessions sessions(dir.path, provider(), clock, entropy);

    const std::string token = sessions.create("alice");
    CHECK(console::bearer_token("Bearer " + token) == token);
    const auto session = sessions.use(token);
    REQUIRE(session);
    CHECK(session->user == "alice");
    CHECK(session->id.size() == 16);
    CHECK_FALSE(sessions.use("khs_" + std::string(43, 'A')));

    // Idle: 30 minutes without a request.
    clock.advance(29 * minute);
    REQUIRE(sessions.use(token));
    clock.advance(30 * minute);
    CHECK_FALSE(sessions.use(token));

    // Used every 20 minutes, it still ends 12 hours after it began.
    const std::string busy = sessions.create("bob");
    for (int i = 0; i < 35; ++i) {
        clock.advance(20 * minute);
        REQUIRE(sessions.use(busy));
    }
    clock.advance(20 * minute);
    CHECK_FALSE(sessions.use(busy));

    // Signing out.
    const std::string out = sessions.create("carol");
    CHECK(sessions.end(out));
    CHECK_FALSE(sessions.end(out));
    CHECK_FALSE(sessions.use(out));

    // Revoked from the command line, by the id it lists.
    const std::string revoked = sessions.create("dave");
    const std::string kept = sessions.create("erin");
    const auto listed = console::published_sessions(dir.path);
    REQUIRE(listed.size() == 2);
    const std::string dave_id = sessions.use(revoked)->id;
    console::request_revocation(dir.path, dave_id);
    CHECK_FALSE(sessions.use(revoked));
    CHECK(sessions.use(kept));
    REQUIRE(sessions.list().size() == 1);
    CHECK(console::published_sessions(dir.path).size() == 1);
    CHECK_THROWS(console::request_revocation(dir.path, "not-an-id"));

    // What is published names sessions, never their tokens or hashes.
    const auto text = kanhe::client::read_file(dir.path / "sessions.json");
    const std::string published(text.begin(), text.end());
    CHECK(published.find(kept) == std::string::npos);
    CHECK(published.find("erin") != std::string::npos);
    CHECK(published.find("khs_") == std::string::npos);
}

TEST_CASE("the console's session route", "[console][sessions]") {
    const TempDirectory dir;
    kanhe::ledger::ManualClock clock(1'800'000'000'000);
    kanhe::ledger::SeededEntropy entropy(8);
    console::Sessions sessions(dir.path, provider(), clock, entropy);
    console::Console c(console::Services{dir.path, &provider(), &clock, &entropy, &sessions});
    c.set_origins(console::loopback_origins(7470));
    const std::string host = "localhost:7470";
    const std::string origin = "http://localhost:7470";

    auto none = c.handle(request("GET", "/console/api/session", host));
    CHECK(none.status == 401);
    CHECK(header(none, "WWW-Authenticate") == "Bearer");
    CHECK(header(none, "Cache-Control") == "no-store");

    // Sessions belong to the console's users.
    console::People people;
    people.users.push_back({"alice", console::Role::viewer, clock.now(), {}, {}, {}});
    console::save_people(dir.path, people);
    const std::string token = sessions.create("alice");
    auto mine = request("GET", "/console/api/session", host);
    mine.headers.emplace_back("authorization", "Bearer " + token);
    const auto who = c.handle(mine);
    CHECK(who.status == 200);
    CHECK(body(who).find("\"user\":\"alice\"") != std::string::npos);
    CHECK(body(who).find(token) == std::string::npos);

    auto forged = request("GET", "/console/api/session", host);
    forged.headers.emplace_back("authorization", "Bearer khs_" + std::string(43, 'B'));
    CHECK(c.handle(forged).status == 401);

    // Signing out is a change: from the console's page only.
    auto sign_out = request("DELETE", "/console/api/session", host);
    sign_out.headers.emplace_back("authorization", "Bearer " + token);
    CHECK(c.handle(sign_out).status == 403);
    sign_out.headers.emplace_back("origin", origin);
    CHECK(c.handle(sign_out).status == 200);
    CHECK(c.handle(mine).status == 401);

    console::Console without;
    without.set_origins(console::loopback_origins(7470));
    CHECK(without.handle(mine).status == 503);
}

namespace {

/// A console with its services, on localhost:7470.
/// A console in a ledger directory's console/ folder. By default a ledger is
/// there (only its marker: the console serves none), so registering is not
/// the first run; `first_run` leaves the directory empty.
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

    explicit ConsoleWorld(bool first_run = false) {
        web.set_origins(console::loopback_origins(7470));
        if (!first_run) {
            std::filesystem::create_directories(dir.path / "statements");
        }
    }

    http::Response post_as(const std::string& path, const nlohmann::json& body,
                           const std::string& token) {
        auto r = request("POST", path, "localhost:7470", origin);
        r.headers.emplace_back("authorization", "Bearer " + token);
        const std::string text = body.dump();
        r.body.assign(text.begin(), text.end());
        return web.handle(r);
    }

    http::Response post(const std::string& path, const nlohmann::json& body) {
        auto r = request("POST", path, "localhost:7470", origin);
        const std::string text = body.dump();
        r.body.assign(text.begin(), text.end());
        return web.handle(r);
    }

    std::string invite(std::string user, console::Role role) {
        auto people = console::load_people(state);
        auto [code, invitation] =
            console::make_invitation(provider(), entropy, std::move(user), role, clock.now());
        people.invitations.push_back(invitation);
        console::save_people(state, people);
        return code;
    }

    /// A session for a user of the console, made without a passkey.
    std::string session_for(const std::string& name, console::Role role) {
        auto people = console::load_people(state);
        people.users.push_back({name, role, clock.now(), {}, {}, {}});
        console::save_people(state, people);
        return sessions.create(name);
    }

    http::Response get(const std::string& path, const std::string& token) {
        auto r = request("GET", path, "localhost:7470");
        r.headers.emplace_back("authorization", "Bearer " + token);
        return web.handle(r);
    }

    /// Registers `passkey` with an invitation code; returns the answer. At
    /// the first run, `long_term` answers its question.
    http::Response enroll(const kanhe::test::SoftPasskey& passkey, const std::string& code,
                          const std::string& name = {}, const std::string& prf = {},
                          std::optional<bool> long_term = std::nullopt) {
        const auto begun = post("/console/api/enroll/begin", {{"code", code}, {"name", name}});
        if (begun.status != 200) {
            return begun;
        }
        const auto options = nlohmann::json::parse(body(begun));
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

    /// Signs in with `passkey` (and its PRF output, if any); returns the answer.
    http::Response sign_in(const kanhe::test::SoftPasskey& passkey, const std::string& prf = {}) {
        const auto begun = post("/console/api/sign-in/begin", nlohmann::json::object());
        REQUIRE(begun.status == 200);
        const auto options = nlohmann::json::parse(body(begun));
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
};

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
    return nlohmann::json::parse(body(r))["session"].get<std::string>();
}

} // namespace

TEST_CASE("the first owner sets the console up with a passkey, then signs in",
          "[console][passkeys]") {
    ConsoleWorld w;
    const auto alice = passkey(1);
    const std::string setup = w.invite("", console::Role::owner);

    const auto made = w.enroll(alice, setup, "Alice");
    REQUIRE(made.status == 200);
    auto who = request("GET", "/console/api/session", "localhost:7470");
    who.headers.emplace_back("authorization", "Bearer " + session_of(made));
    const auto me = nlohmann::json::parse(body(w.web.handle(who)));
    CHECK(me["user"] == "Alice");
    CHECK(me["role"] == "owner");
    const auto people = console::load_people(w.state);
    REQUIRE(people.users.size() == 1);
    CHECK(people.users[0].passkeys.size() == 1);
    CHECK(people.users[0].passkeys[0].label == "laptop");
    CHECK(people.invitations.empty());

    // The setup code is used up, and a second setup finds an owner.
    CHECK(w.enroll(passkey(2), setup, "Mallory").status == 404);
    CHECK(w.enroll(passkey(2), w.invite("", console::Role::owner), "Mallory").status == 409);

    const auto signed_in = w.sign_in(alice);
    REQUIRE(signed_in.status == 200);
    CHECK(nlohmann::json::parse(body(signed_in))["user"] == "Alice");
}

TEST_CASE("failed sign-ins are limited to a few a minute", "[console][passkeys]") {
    ConsoleWorld w;
    auto alice = passkey(1);
    REQUIRE(w.enroll(alice, w.invite("", console::Role::owner), "Alice").status == 200);
    for (int i = 0; i < 20; ++i) {
        REQUIRE(w.sign_in(passkey(9)).status == 401);
    }
    // Even the right passkey waits, a minute.
    const auto busy = w.sign_in(alice);
    CHECK(busy.status == 429);
    CHECK(std::ranges::find(busy.headers, std::pair<std::string, std::string>{
                                              "Retry-After", "60"}) != busy.headers.end());
    w.clock.advance(61'000);
    CHECK(w.sign_in(alice).status == 200);
}

TEST_CASE("signing in refuses what a passkey did not sign for this console",
          "[console][passkeys]") {
    ConsoleWorld w;
    auto alice = passkey(1);
    REQUIRE(w.enroll(alice, w.invite("", console::Role::owner), "Alice").status == 200);

    // A passkey not registered here.
    CHECK(w.sign_in(passkey(9)).status == 401);
    // Present but not verified (no PIN or biometric).
    alice.flags = 0x01;
    CHECK(w.sign_in(alice).status == 401);
    alice.flags = 0x05;
    // Signed on another page.
    alice.origin = "http://localhost:7471";
    CHECK(w.sign_in(alice).status == 401);
    alice.origin = "http://localhost:7470";
    CHECK(w.sign_in(alice).status == 200);

    // A challenge is used once, and expires.
    const auto begun = w.post("/console/api/sign-in/begin", nlohmann::json::object());
    const auto options = nlohmann::json::parse(body(begun));
    const auto challenge =
        *kanhe::from_base64url(options["public_key"]["challenge"].get<std::string>());
    const auto proof = alice.sign(provider(), challenge);
    const nlohmann::json finish{
        {"ceremony", options["ceremony"]},
        {"credential_id", kanhe::to_base64url(proof.credential_id)},
        {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
        {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
        {"signature", kanhe::to_base64url(proof.signature)}};
    CHECK(w.post("/console/api/sign-in/finish", finish).status == 200);
    CHECK(w.post("/console/api/sign-in/finish", finish).status == 404);
    const auto late = w.post("/console/api/sign-in/begin", nlohmann::json::object());
    w.clock.advance(console::ceremony_lifetime);
    nlohmann::json expired = finish;
    expired["ceremony"] = nlohmann::json::parse(body(late))["ceremony"];
    CHECK(w.post("/console/api/sign-in/finish", expired).status == 404);

    // Passkeys need a name: not an address.
    w.origin = "http://127.0.0.1:7470";
    CHECK(w.post("/console/api/sign-in/begin", nlohmann::json::object()).status == 400);
    // Only POST, and only from the console's page.
    CHECK(w.web.handle(request("GET", "/console/api/sign-in/begin", "localhost:7470")).status ==
          405);
    CHECK(w.web.handle(request("POST", "/console/api/sign-in/begin", "localhost:7470")).status ==
          403);
}

TEST_CASE("invitations name their user and role; a removed user is signed out",
          "[console][passkeys]") {
    ConsoleWorld w;
    REQUIRE(w.enroll(passkey(1), w.invite("", console::Role::owner), "Alice").status == 200);
    const auto bob = passkey(2);
    const auto made = w.enroll(bob, w.invite("Bob", console::Role::member));
    REQUIRE(made.status == 200);
    CHECK(nlohmann::json::parse(body(made))["role"] == "member");
    // The same passkey twice, a bad code, a bad name.
    CHECK(w.enroll(bob, w.invite("Bob", console::Role::member)).status == 409);
    CHECK(w.enroll(passkey(3), "khi_nothing").status == 400);
    CHECK(w.enroll(passkey(3), w.invite("", console::Role::owner), " ").status == 400);
    // A second passkey for Bob, from his own invitation.
    REQUIRE(w.enroll(passkey(4), w.invite("Bob", console::Role::member)).status == 200);
    CHECK(console::load_people(w.state).find("Bob")->passkeys.size() == 2);

    const std::string token = session_of(w.sign_in(bob));
    auto who = request("GET", "/console/api/session", "localhost:7470");
    who.headers.emplace_back("authorization", "Bearer " + token);
    CHECK(w.web.handle(who).status == 200);
    auto people = console::load_people(w.state);
    std::erase_if(people.users, [](const console::User& u) { return u.name == "Bob"; });
    console::save_people(w.state, people);
    CHECK(w.web.handle(who).status == 401);
    CHECK(w.sign_in(bob).status == 401);
}

TEST_CASE("the console's home and things views read the node's ledger", "[console][views]") {
    kanhe::test::World ledger;
    const kanhe::Bytes root(32, 7);
    for (int i = 0; i < 3; ++i) {
        ledger.ok(
            ledger.org(),
            ledger.statement(ledger.org_id(), std::nullopt,
                             kanhe::protocol::RecordRegisterBody{
                                 "example.thing/1", root, 1, {}, std::nullopt, std::nullopt, {}}));
    }
    ConsoleWorld w;
    const std::string token = w.session_for("Vera", console::Role::viewer);
    CHECK(w.get("/console/api/home", token).status == 503);
    w.web.set_ledger(&ledger.ledger());

    const auto home = nlohmann::json::parse(body(w.get("/console/api/home", token)));
    CHECK(home["counts"]["records"] == 3);
    CHECK(home["ledger"]["organization"] == ledger.ledger().state().organization());
    CHECK(home["you"]["role"] == "viewer");

    const auto things = nlohmann::json::parse(body(w.get("/console/api/things", token)));
    REQUIRE(things["records"].size() == 3);
    CHECK(things["records"][0]["type"] == "example.thing/1");
    CHECK(things["records"][0]["index"] > things["records"][1]["index"]);
    CHECK(things["more"] == false);
    CHECK(things["instances"].empty());

    CHECK(w.get("/console/api/things", "khs_" + std::string(43, 'Z')).status == 401);
    CHECK(w.web.handle(request("GET", "/console/api/home", "localhost:7470")).status == 401);
}

TEST_CASE("node status separates unavailable and restricted data", "[console][views]") {
    using Json = nlohmann::json;
    ConsoleWorld w;
    kanhe::test::World ledger;
    const auto viewer = w.session_for("Vera", console::Role::viewer);
    const auto admin = w.session_for("Lee", console::Role::admin);
    const std::string path = "/console/api/node";
    CHECK(w.web.handle(request("GET", path, "localhost:7470")).status == 401);
    CHECK(w.post_as(path, Json::object(), admin).status == 405);
    CHECK(w.get(path, viewer).status == 503);
    w.web.set_ledger(&ledger.ledger());
    const auto limited = Json::parse(body(w.get(path, viewer)));
    CHECK(limited.at("node").is_null());
    CHECK(limited.at("readiness").is_null());
    CHECK(limited.at("trust").at("peers").is_null());
    CHECK(limited.at("trust").at("cosignatures") == 0);
    CHECK(limited.at("trust").at("checkpoint").is_null());
    CHECK(limited.at("last_restore_drill").is_null());
    CHECK(limited.at("build_provenance") == "not-checked");
    console::BackupStatus status{w.clock.now(), "secret/file", 1, w.clock.now(), "path"};
    status.drill = console::RestoreDrill{"other", 501, 401, 3};
    console::save_backup_status(w.state, status);
    CHECK(Json::parse(body(w.get(path, admin))).at("last_restore_drill").is_null());
    status.drill->ledger_id = limited.at("ledger_id").get<std::string>();
    console::save_backup_status(w.state, status);
    const auto full = Json::parse(body(w.get(path, admin)));
    CHECK(full.at("readiness").is_object());
    CHECK(full.at("trust").at("peers").at("count") == 0);
    CHECK(full.at("trust").at("public_witnesses") == 0);
    CHECK(full.at("trust").at("trust_nodes") == 0);
    CHECK(full.at("backup").at("problem") == true);
    CHECK_FALSE(full.at("backup").contains("file"));
    CHECK(full.at("last_restore_drill") == Json{{"at", 501}, {"created", 401}, {"entries", 3}});
    w.web.set_ledger(&ledger.ledger(), [] {
        return Json{{"available", false}, {"validation", {{"state", "failed"}}}};
    });
    const auto failed = Json::parse(body(w.get(path, admin)));
    CHECK(failed.at("node").at("validation").at("state") == "failed");
    CHECK_FALSE(failed.contains("trust"));
    CHECK_FALSE(failed.contains("readiness"));
}

TEST_CASE("a document's page and the list show its versions", "[console][views]") {
    kanhe::test::World ledger;
    const kanhe::Bytes root(32, 7);
    auto version = [&](std::optional<kanhe::protocol::Id> old) {
        return ledger.ok(
            ledger.org(),
            ledger.statement(ledger.org_id(), std::nullopt,
                             kanhe::protocol::RecordRegisterBody{
                                 "example.form/1", root, 1, {}, std::nullopt, old, {}}));
    };
    const auto v1 = version(std::nullopt);
    const auto v2 = version(v1);
    ConsoleWorld w;
    const std::string token = w.session_for("Vera", console::Role::viewer);
    w.web.set_ledger(&ledger.ledger());

    const auto things = nlohmann::json::parse(body(w.get("/console/api/things", token)));
    REQUIRE(things["records"].size() == 2);
    CHECK(things["records"][0]["superseded"] == false); // newest first: v2
    CHECK(things["records"][1]["superseded"] == true);

    const std::string hex1 = kanhe::to_hex(v1.bytes());
    const std::string hex2 = kanhe::to_hex(v2.bytes());
    const auto old = nlohmann::json::parse(body(w.get("/console/api/records/" + hex1, token)));
    CHECK(old["superseded_by"] == hex2);
    CHECK(old["supersedes"].is_null());
    CHECK(old["superseded_index"] == 2);
    REQUIRE(old["versions"].size() == 2);
    CHECK(old["versions"][0]["current"] == true);
    CHECK(old["versions"][1]["id"] == hex2);
    const auto latest = nlohmann::json::parse(body(w.get("/console/api/records/" + hex2, token)));
    CHECK(latest["supersedes"] == hex1);
    CHECK(latest["superseded_by"].is_null());
    CHECK(latest["versions"][1]["current"] == true);
}

TEST_CASE("recovery codes", "[console][keys]") {
    kanhe::ledger::SeededEntropy entropy(21);
    const std::string code = console::make_recovery_code(entropy);
    CHECK(code.size() == 26 + 6);
    CHECK(code[4] == '-');
    const auto canonical = console::canonical_recovery_code(code);
    REQUIRE(canonical);
    CHECK(canonical->size() == 26);
    std::string typed = code;
    std::ranges::transform(typed, typed.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    CHECK(console::canonical_recovery_code(typed) == canonical);
    CHECK_FALSE(console::canonical_recovery_code(code.substr(1)));
    CHECK_FALSE(console::canonical_recovery_code(code + "A"));
    CHECK_FALSE(console::canonical_recovery_code("ABCD-EFGH-IJKL-MNOP-QRST-UVWX-Y1"));
    CHECK(console::make_recovery_code(entropy) != code);
    const auto long_code =
        console::make_recovery_code(entropy, kanhe::crypto::openssl::StorageKem::ml_kem_768);
    CHECK(long_code.size() == 52 + 12);
    REQUIRE(console::canonical_recovery_code(long_code));
    CHECK(console::canonical_recovery_code(long_code)->size() == 52);
    CHECK_FALSE(console::canonical_recovery_code(long_code.substr(1)));
}

TEST_CASE("ML-KEM storage checks key labels, backup headers and the actual recipient",
          "[console][keys][backups]") {
    using namespace kanhe;
    using crypto::openssl::StorageKem;
    const TempDirectory dir;
    ledger::SeededEntropy entropy(42);
    console::KeyStore store(dir.path);
    const auto code = store.initialize(entropy, StorageKem::ml_kem_768);
    const auto key = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    REQUIRE(key);
    store.seal("test", *key);
    const auto path = dir.path / "keys" / "test.sealed";
    auto file = nlohmann::json::parse(client::read_file(path));
    CHECK(file["storage"] == "ML-KEM-768/AES-256-GCM");
    CHECK(store.open("test").public_key() == key->public_key());
    for (const auto* field : {"name", "storage", "algorithm", "public_key"}) {
        auto changed = file;
        changed.erase(field);
        const auto text = changed.dump();
        client::write_file(path, as_bytes(text), true);
        CHECK_THROWS(store.open("test"));
    }
    const auto recovery = client::read_file(dir.path / "slots" / "recovery.p8");
    const Bytes plain{1, 2, 3};
    const auto id = *protocol::to_id(entropy.bytes<32>());
    const auto sealed = console::seal_backup(plain, id, 42, store.recipient(), recovery);
    CHECK(console::sealed_backup_info(sealed).storage == StorageKem::ml_kem_768);
    CHECK(console::open_sealed_backup(sealed, code) == plain);
    const auto header = cbor::decode(sealed);
    REQUIRE(header);
    for (const auto label : {2, 3, 4, 5, 6, 7, 8}) {
        auto map = *header->as_map();
        if (label == 8) {
            map.emplace_back(cbor::Value::integer(8), cbor::Value::integer(1));
        } else {
            for (auto& [k, v] : map) {
                if (k.as_int64() == label) {
                    if (v.as_bytes()) {
                        auto bytes = *v.as_bytes();
                        bytes.back() ^= 1;
                        v = cbor::Value::bytes(bytes);
                    } else {
                        v = cbor::Value::integer(1);
                    }
                }
            }
        }
        const auto damaged = *cbor::encode(cbor::Value::map(std::move(map)));
        CHECK_THROWS(console::open_sealed_backup(damaged, code));
    }

    const auto pub = dir.path / "node.pub";
    const std::string untagged = to_base64url(store.recipient());
    client::write_file(pub, as_bytes(untagged), true);
    CHECK_THROWS(store.recipient());
    const auto other = crypto::openssl::HpkeKey::generate();
    REQUIRE(other);
    const auto different = to_base64url(other->public_key());
    client::write_file(pub, as_bytes(different), true);
    CHECK_THROWS(store.seal("other", *key));
    store.lock();
    CHECK_FALSE(store.unlock({console::SlotKind::recovery, {}}, code));
}

TEST_CASE("the console's keys are sealed to its node key", "[console][keys]") {
    const TempDirectory dir;
    kanhe::ledger::SeededEntropy entropy(22);
    console::KeyStore store(dir.path);
    CHECK_FALSE(store.initialized());
    const std::string code = store.initialize(entropy);
    CHECK(store.initialized());
    CHECK(store.unlocked());
    CHECK_THROWS(store.initialize(entropy));

    auto key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::esp256);
    REQUIRE(key);
    store.seal("alice", *key);
    REQUIRE(store.keys().size() == 1);
    CHECK(store.keys()[0].public_key == key->public_key());
    CHECK(store.open("alice").public_key() == key->public_key());
    CHECK_THROWS(store.seal("Alice", *key));

    // Locked, nothing opens; the recovery code unlocks it, a wrong one does not.
    store.lock();
    CHECK_FALSE(store.unlocked());
    CHECK_THROWS(store.open("alice"));
    const console::Slot recovery{console::SlotKind::recovery, {}};
    CHECK_FALSE(store.unlock(recovery, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA"));
    CHECK_FALSE(store.unlock(recovery, "not a code"));
    REQUIRE(store.unlock(recovery, code));
    CHECK(store.open("alice").public_key() == key->public_key());

    // A passphrase slot and a passkey's slot, added while unlocked.
    const console::Slot passphrase{console::SlotKind::passphrase, {}};
    const console::Slot passkey{console::SlotKind::prf, "AAECAwQFBgcICQoLDA0ODw"};
    CHECK_THROWS(store.add_slot(passphrase, "short"));
    store.add_slot(passphrase, "a long enough passphrase");
    store.add_slot(passkey, "prf output as base64url, 43 characters long");
    CHECK(store.slots().size() == 3);
    store.lock();
    CHECK_THROWS(store.add_slot(passphrase, "while locked, nothing"));
    CHECK_FALSE(store.unlock(passphrase, "the wrong passphrase"));
    REQUIRE(store.unlock(passphrase, "a long enough passphrase"));
    store.lock();
    REQUIRE(store.unlock(passkey, "prf output as base64url, 43 characters long"));
    CHECK(store.remove_slot(passphrase));
    CHECK_FALSE(store.unlock(passphrase, "a long enough passphrase"));
    CHECK_THROWS(store.remove_slot(recovery));
    CHECK_THROWS(store.add_slot({console::SlotKind::prf, "../escape"}, "a long enough secret"));

    // The name is part of what is sealed: a file renamed does not open.
    auto other = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519);
    REQUIRE(other);
    store.seal("bob", *other);
    std::filesystem::copy_file(dir.path / "keys" / "bob.sealed",
                               dir.path / "keys" / "mallory.sealed");
    CHECK_THROWS(store.open("mallory"));
    CHECK(store.remove_key("mallory"));
    CHECK(store.open("bob").public_key() == other->public_key());
    CHECK(store.keys().size() == 2);

    // Another console's store, from the files alone, starts locked.
    console::KeyStore reopened(dir.path);
    CHECK(reopened.initialized());
    CHECK_FALSE(reopened.unlocked());
    REQUIRE(reopened.unlock(recovery, code));
    CHECK(reopened.open("alice").public_key() == key->public_key());
}

TEST_CASE("the console's keys unlock with a passphrase, then with the owner's passkey",
          "[console][keys]") {
    ConsoleWorld w;
    const auto alice = passkey(1);
    REQUIRE(w.enroll(alice, w.invite("", console::Role::owner), "Alice").status == 200);
    const std::string token = session_of(w.sign_in(alice));
    auto unlock = [&](const std::string& session, const nlohmann::json& body) {
        auto r = request("POST", "/console/api/unlock", "localhost:7470", w.origin);
        r.headers.emplace_back("authorization", "Bearer " + session);
        const std::string text = body.dump();
        r.body.assign(text.begin(), text.end());
        return w.web.handle(r);
    };
    // Before setup there is nothing to unlock, and no PRF is asked for.
    CHECK(unlock(token, {{"secret", "anything at all"}}).status == 409);
    const auto plain = w.post("/console/api/sign-in/begin", nlohmann::json::object());
    CHECK_FALSE(nlohmann::json::parse(body(plain))["public_key"].contains("extensions"));

    const std::string code = w.keys.initialize(w.entropy);
    w.keys.add_slot({console::SlotKind::passphrase, {}}, "the owner's passphrase");
    w.keys.lock();
    const auto begun = w.post("/console/api/sign-in/begin", nlohmann::json::object());
    const auto salt =
        nlohmann::json::parse(body(begun))["public_key"]["extensions"]["prf"]["eval"]["first"];
    CHECK(salt.get<std::string>().size() == 43);

    // Locked: a PRF the console has no slot for does not unlock it.
    const std::string prf = kanhe::to_base64url(kanhe::Bytes(32, 0x42));
    const auto first = w.sign_in(alice, prf);
    REQUIRE(first.status == 200);
    CHECK(nlohmann::json::parse(body(first))["keys"] == "locked");
    CHECK(unlock(token, {{"secret", "not the passphrase"}}).status == 403);
    const auto opened = unlock(token, {{"secret", "the owner's passphrase"}});
    REQUIRE(opened.status == 200);
    CHECK(nlohmann::json::parse(body(opened))["keys"] == "unlocked");

    // Unlocked, the owner's next sign-in gives her passkey a slot of its own...
    REQUIRE(w.sign_in(alice, prf).status == 200);
    CHECK(w.keys.slots().size() == 3);
    CHECK(nlohmann::json::parse(body(unlock(token, {{"lock", true}})))["keys"] == "locked");
    // ...so that the next one unlocks the console.
    const auto again = w.sign_in(alice, prf);
    CHECK(nlohmann::json::parse(body(again))["keys"] == "unlocked");

    // A member's passkey gets no slot, and a viewer cannot unlock.
    const auto bob = passkey(2);
    REQUIRE(w.enroll(bob, w.invite("Bob", console::Role::member)).status == 200);
    REQUIRE(w.sign_in(bob, kanhe::to_base64url(kanhe::Bytes(32, 0x43))).status == 200);
    CHECK(w.keys.slots().size() == 3);
    const std::string viewer = w.session_for("Vera", console::Role::viewer);
    CHECK(unlock(viewer, {{"secret", "the owner's passphrase"}}).status == 403);
    // The recovery code unlocks it too.
    w.keys.lock();
    CHECK(unlock(token, {{"secret", code}}).status == 200);

    // An admin's passkey gets a slot; made a viewer, she loses it, and a slot
    // left from before unlocks nothing either.
    const auto ada = passkey(3);
    const std::string ada_prf = kanhe::to_base64url(kanhe::Bytes(32, 0x44));
    REQUIRE(w.enroll(ada, w.invite("Ada", console::Role::admin)).status == 200);
    REQUIRE(w.sign_in(ada, ada_prf).status == 200);
    CHECK(w.keys.slots().size() == 4);
    REQUIRE(w.post_as("/console/api/people", {{"role", "Ada"}, {"to", "viewer"}}, token).status ==
            200);
    CHECK(w.keys.slots().size() == 3);
    w.keys.add_slot({console::SlotKind::prf, kanhe::to_base64url(ada.credential_id)}, ada_prf);
    w.keys.lock();
    const auto demoted = w.sign_in(ada, ada_prf);
    REQUIRE(demoted.status == 200);
    CHECK(nlohmann::json::parse(body(demoted))["keys"] == "locked");
}

namespace {

namespace protocol = kanhe::protocol;

/// A ledger with Alice, a person whose delegation requires presence and
/// whose passkey the organization registered, and a console that holds her
/// key and knows her as its user Alice.
struct ApprovalWorld {
    kanhe::test::World ledger;
    kanhe::crypto::openssl::KeyPair alice_key = kanhe::test::key("alice");
    protocol::Id alice;
    kanhe::test::SoftPasskey alice_passkey = passkey(5);
    protocol::Id record;
    TempDirectory dir;
    kanhe::ledger::SeededEntropy entropy{31};
    console::Sessions sessions{dir.path, provider(), ledger.clock(), entropy};
    console::KeyStore keys{dir.path};
    console::Console web{
        console::Services{dir.path, &provider(), &ledger.clock(), &entropy, &sessions, &keys}};
    std::string token;

    ApprovalWorld() {
        web.set_origins(console::loopback_origins(7470));
        web.set_ledger(&ledger.ledger());
        // As POST /v1/statements answers.
        web.set_submitter([this](kanhe::Bytes statement, bool, auto respond) {
            const auto registered = ledger.ledger().submit(statement);
            const nlohmann::json value =
                registered ? nlohmann::json{{"statement_id",
                                             kanhe::to_hex(registered->statement_id.bytes())},
                                            {"index", registered->index}}
                           : nlohmann::json{{"error", {{"message", registered.error().detail}}}};
            http::Response r;
            r.status = registered ? 200 : 422;
            const std::string text = value.dump();
            r.body.assign(text.begin(), text.end());
            respond(std::move(r));
        });
        alice = ledger.register_actor(ledger.org(), ledger.org_id(), std::nullopt,
                                      protocol::ActorKind::person, alice_key);
        const protocol::PresenceCredential credential{
            alice_passkey.rp_id, alice_passkey.credential_id, alice_passkey.public_key, "laptop"};
        ledger.ok(ledger.org(),
                  ledger.statement(ledger.org_id(), std::nullopt,
                                   protocol::ActorSetPresenceBody{alice, {credential}}));
        protocol::Scope scope;
        scope.statement_types = {protocol::StatementType::record_endorse,
                                 protocol::StatementType::record_revoke};
        scope.require_presence = true;
        ledger.grant(ledger.org(), ledger.org_id(), std::nullopt, alice, scope);
        record = ledger.ok(ledger.org(),
                           ledger.statement(ledger.org_id(), std::nullopt,
                                            ledger.record_body(kanhe::test::document_type)));
        static_cast<void>(keys.initialize(entropy));
        keys.seal("alice", alice_key);
        console::People people;
        people.users.push_back({"Alice",
                                console::Role::member,
                                ledger.clock().now(),
                                {credential},
                                kanhe::to_hex(alice.bytes()),
                                "alice"});
        people.users.push_back({"Bob", console::Role::member, ledger.clock().now(), {}, {}, {}});
        people.users.push_back({"Vera", console::Role::viewer, ledger.clock().now(), {}, {}, {}});
        console::save_people(dir.path, people);
        token = sessions.create("Alice");
    }

    http::Response post(const std::string& path, const nlohmann::json& body,
                        const std::string& session) {
        auto r = request("POST", path, "localhost:7470", "http://localhost:7470");
        r.headers.emplace_back("authorization", "Bearer " + session);
        const std::string text = body.dump();
        r.body.assign(text.begin(), text.end());
        return web.handle(r);
    }

    nlohmann::json endorse(const std::string& role, const std::string& session) {
        const auto r = post("/console/api/prepare",
                            {{"action", "record.endorse"},
                             {"record", kanhe::to_hex(record.bytes())},
                             {"role", role}},
                            session);
        auto answer = nlohmann::json::parse(body(r));
        answer["status"] = r.status;
        return answer;
    }

    /// Approves what `prepared` holds, with `with` signing `challenge`.
    http::Response approve(const nlohmann::json& prepared, const kanhe::test::SoftPasskey& with,
                           const kanhe::Bytes& challenge, const std::string& session) {
        const auto proof = with.sign(provider(), challenge);
        return post("/console/api/approve",
                    {{"prepared", prepared["prepared"]},
                     {"credential_id", kanhe::to_base64url(proof.credential_id)},
                     {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                     {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                     {"signature", kanhe::to_base64url(proof.signature)}},
                    session);
    }

    static kanhe::Bytes challenge_of(const nlohmann::json& prepared) {
        return *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
    }
};

} // namespace

TEST_CASE("a person approves a statement with one passkey tap", "[console][approve]") {
    ApprovalWorld w;
    const auto prepared = w.endorse("inspector", w.token);
    REQUIRE(prepared["status"] == 200);
    CHECK(prepared["summary"]["type"] == "record-endorse");
    CHECK(prepared["summary"]["role"] == "inspector");
    CHECK(prepared["public_key"]["allowCredentials"].size() == 1);

    const auto approved = w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), w.token);
    REQUIRE(approved.status == 200);
    const auto registered = nlohmann::json::parse(body(approved));
    const auto id =
        *protocol::to_id(*kanhe::from_hex(registered["statement_id"].get<std::string>()));
    // On the ledger: Alice's endorsement, with her proof of presence.
    const auto index = w.ledger.ledger().state().statement_index(id);
    REQUIRE(index);
    const protocol::RecordState* r = w.ledger.ledger().state().record(w.record);
    REQUIRE(r->endorsements.size() == 1);
    CHECK(r->endorsements[0].role == "inspector");
    CHECK(r->endorsements[0].actor == w.alice);

    // Approved once: the same approval again finds nothing.
    CHECK(w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), w.token).status == 404);
}

TEST_CASE("certificates: who may check, issue, and withdraw them", "[console][certificates]") {
    ApprovalWorld w;
    console::Kind kind;
    kind.type = "example.org.diploma/1";
    kind.name = "Diploma";
    kind.fields = {{"name", "Name", console::FieldType::text, true, true}};
    kind.printed = {"name"};
    console::save_kinds(w.dir.path, {kind});
    auto get = [&](const std::string& path) {
        auto r = request("GET", path, "localhost:7470", "http://localhost:7470");
        r.headers.emplace_back("authorization", "Bearer " + w.token);
        return w.web.handle(r);
    };
    // A member sees the kind, not yet issued by the console, and issues none.
    auto listed = get("/console/api/certificates");
    REQUIRE(listed.status == 200);
    auto view = nlohmann::json::parse(body(listed));
    REQUIRE(view["kinds"].size() == 1);
    CHECK(view["kinds"][0]["granted"] == false);
    CHECK(view["certificates"].empty());
    CHECK(view["may_issue"] == false);
    CHECK(view["reachable"] == false);
    const nlohmann::json table{{"type", kind.type}, {"table", "Name\nChan Tai Man\nWong\n"}};
    CHECK(w.post("/console/api/certificates/check", table, w.token).status == 403);

    // An admin checks a table; a wrong one names its line.
    console::People people = console::load_people(w.dir.path);
    people.find("Alice")->role = console::Role::admin;
    console::save_people(w.dir.path, people);
    const auto checked = w.post("/console/api/certificates/check", table, w.token);
    REQUIRE(checked.status == 200);
    CHECK(nlohmann::json::parse(body(checked))["to_issue"] == 2);
    const auto wrong = w.post("/console/api/certificates/check",
                              {{"type", kind.type}, {"table", "Name\n\"open\n"}}, w.token);
    CHECK(wrong.status == 400);
    CHECK(body(wrong).find("line 2") != std::string::npos);
    CHECK(w.post("/console/api/certificates/check", {{"type", "other/1"}, {"table", "Name\nA\n"}},
                 w.token)
              .status == 404);
    // The console's machine may not issue them until an owner lets it.
    CHECK(w.post("/console/api/certificates/batch", table, w.token).status == 409);
    // Nothing waits under an unknown batch; nothing is published there.
    CHECK(w.post("/console/api/certificates/start",
                 {{"batch", "00"},
                  {"credential_id", "AA"},
                  {"authenticator_data", "AA"},
                  {"client_data_json", "AA"},
                  {"signature", "AA"}},
                 w.token)
              .status == 404);
    CHECK(get("/console/api/certificates/AAAAAAAAAAAAAAAAAAAAAA/qr").status == 404);
    // Only an owner prepares the machine's grant.
    CHECK(w.post("/console/api/prepare", {{"action", "machine.certify"}, {"type", kind.type}},
                 w.token)
              .status == 403);
}

TEST_CASE("approvals refuse a wrong tap, a late one, another's, and the locked or unlinked",
          "[console][approve]") {
    ApprovalWorld w;
    // A tap over other bytes, or with a passkey not registered on the ledger.
    auto prepared = w.endorse("first", w.token);
    CHECK(w.approve(prepared, w.alice_passkey, kanhe::Bytes(32, 9), w.token).status == 403);
    prepared = w.endorse("second", w.token);
    CHECK(w.approve(prepared, passkey(6), w.challenge_of(prepared), w.token).status == 403);
    // Late: after two minutes the prepared statement is gone.
    prepared = w.endorse("third", w.token);
    w.ledger.clock().advance(console::approval_lifetime);
    CHECK(w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), w.token).status == 404);
    // Another user cannot approve Alice's.
    prepared = w.endorse("fourth", w.token);
    const std::string bob = w.sessions.create("Bob");
    CHECK(w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), bob).status == 404);
    CHECK(w.endorse("bob's", bob)["status"] == 409);
    // A viewer acts on nothing; locked, the console prepares nothing.
    CHECK(w.endorse("vera's", w.sessions.create("Vera"))["status"] == 403);
    w.keys.lock();
    CHECK(w.endorse("locked", w.token)["status"] == 423);
    CHECK(w.ledger.ledger().state().record(w.record)->endorsements.empty());
    // An action the console does not know, or a record that does not exist.
    CHECK(w.post("/console/api/prepare", {{"action", "anything"}}, w.token).status != 200);
}

TEST_CASE("a person revokes a record with a passkey tap", "[console][approve]") {
    ApprovalWorld w;
    const auto r = w.post("/console/api/prepare",
                          {{"action", "record.revoke"},
                           {"record", kanhe::to_hex(w.record.bytes())},
                           {"reason", "issued by mistake"}},
                          w.token);
    REQUIRE(r.status == 200);
    const auto prepared = nlohmann::json::parse(body(r));
    CHECK(prepared["summary"]["reason"] == "issued by mistake");
    REQUIRE(w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), w.token).status == 200);
    CHECK(w.ledger.ledger().state().record(w.record)->revoked);
}

namespace {

/// The console's first run, done by registering the setup link's passkey.
struct FirstRunWorld {
    ConsoleWorld w{true};
    kanhe::test::SoftPasskey alice = passkey(1);
    bool ready = false;
    nlohmann::json made;

    /// With `prf`, the passkey gives its PRF output when it is made; with
    /// `long_term`, the first run's question is answered.
    explicit FirstRunWorld(const std::string& prf = {},
                           std::optional<bool> long_term = std::nullopt) {
        // The ledger checks statements' times against the system's clock.
        w.clock.set(kanhe::ledger::SystemClock{}.now());
        w.web.set_on_ready([this] { ready = true; });
        const auto begun =
            w.post("/console/api/enroll/begin",
                   {{"code", w.invite("", console::Role::owner)}, {"name", "Alice"}});
        REQUIRE(begun.status == 200);
        // The first run asks for the PRF output at once, with the console's salt.
        CHECK(nlohmann::json::parse(body(begun))["public_key"]["extensions"]["prf"]["eval"]["first"]
                  .is_string());
        const auto answer =
            w.enroll(alice, w.invite("", console::Role::owner), "Alice", prf, long_term);
        REQUIRE(answer.status == 200);
        made = nlohmann::json::parse(body(answer));
    }
};

/// The ledger the first run made, served to the console as the node would.
struct Served {
    kanhe::client::Session session;

    explicit Served(FirstRunWorld& f) : session(kanhe::client::Location{f.w.dir.path}) {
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
                (registered ? nlohmann::json{{"statement_id",
                                              kanhe::to_hex(registered->statement_id.bytes())},
                                             {"index", registered->index}}
                            : nlohmann::json{{"error", {{"message", registered.error().detail}}}})
                    .dump();
            r.body.assign(text.begin(), text.end());
            respond(std::move(r));
        });
    }
};

} // namespace

TEST_CASE("the first run makes the ledger, its keys, and its owner", "[console][setup]") {
    FirstRunWorld f;
    CHECK(f.made["first_run"] == true);
    CHECK(f.made["user"] == "Alice");
    CHECK(f.made["role"] == "owner");
    CHECK(f.made["keys"] == "unlocked");
    CHECK(f.made["key_slot"] == false);
    CHECK(f.made["ledger"].get<std::string>().size() == 64);
    const std::string code = f.made["recovery_code"].get<std::string>();
    CHECK(console::canonical_recovery_code(code));
    CHECK(f.ready);
    CHECK(console::has_ledger(f.w.dir.path));

    // The ledger: the owner acts in person, with the passkey, under a
    // delegation that requires presence.
    kanhe::client::Session session(kanhe::client::Location{f.w.dir.path});
    const auto& state = session.state();
    CHECK(state.organization() == "Alice");
    CHECK(kanhe::to_hex(state.ledger_id().bytes()) == f.made["ledger"].get<std::string>());
    const auto people = console::load_people(f.w.state);
    REQUIRE(people.users.size() == 1);
    const console::User& owner = people.users[0];
    CHECK(owner.role == console::Role::owner);
    CHECK(owner.key == "owner");
    CHECK(people.invitations.empty());
    const auto actor_id = *kanhe::protocol::to_id(*kanhe::from_hex(owner.actor));
    const auto* actor = state.actor(actor_id);
    REQUIRE(actor != nullptr);
    CHECK(actor->kind == kanhe::protocol::ActorKind::person);
    CHECK(actor->display_name == "Alice");
    REQUIRE(actor->presence.size() == 1);
    CHECK(actor->presence[0].credential_id == f.alice.credential_id);
    CHECK(f.w.keys.open("owner").public_key() == actor->key);
    std::size_t delegations = 0;
    for (const auto& [id, d] : state.delegations()) {
        if (d.grantee == actor_id) {
            ++delegations;
            CHECK(d.scope.require_presence);
            CHECK(d.scope.may_delegate);
            CHECK(d.scope.statement_types == console::owner_scope().statement_types);
        }
    }
    CHECK(delegations == 1);
    std::vector<std::string> sealed;
    for (const auto& k : f.w.keys.keys()) {
        sealed.push_back(k.name);
    }
    std::ranges::sort(sealed);
    CHECK(sealed == std::vector<std::string>{"log", "machine", "owner", "root", "witness"});
    // The console's machine: a device with a delegation for contract calls
    // only, which the node runs as the registrar and keeper.
    std::optional<kanhe::protocol::Id> machine_id;
    for (const auto& [key, a] : state.actors()) {
        if (a.display_name == "console") {
            machine_id = kanhe::protocol::Id(a.id);
            CHECK(a.kind == kanhe::protocol::ActorKind::device);
            CHECK(a.key == f.w.keys.open("machine").public_key());
        }
    }
    REQUIRE(machine_id);
    std::size_t machine_delegations = 0;
    for (const auto& [id, d] : state.delegations()) {
        if (d.grantee == *machine_id) {
            ++machine_delegations;
            CHECK_FALSE(d.scope.require_presence);
            CHECK_FALSE(d.scope.may_delegate);
            CHECK(d.scope.statement_types == console::machine_scope().statement_types);
        }
    }
    CHECK(machine_delegations == 1);
    // The vault: its public key on disk, its private key sealed in the console.
    const auto vault_public = kanhe::client::decode_vault_public_key(
        kanhe::client::read_file(f.w.dir.path / "vault" / "vault.pub"));
    REQUIRE(vault_public);
    CHECK(f.w.keys.vault_public_key() == vault_public);
    CHECK(std::ranges::equal(f.w.keys.open_vault_key().public_key(), *vault_public));
    CHECK_FALSE(std::filesystem::exists(f.w.dir.path / "vault" / "vault.key"));

    // The code unlocks the keys; nothing sets the console up twice.
    f.w.keys.lock();
    CHECK(f.w.keys.unlock({console::SlotKind::recovery, {}}, code));
    CHECK(f.w.enroll(passkey(2), f.w.invite("", console::Role::owner), "Mallory").status == 409);
    CHECK_THROWS(
        console::set_up({f.w.dir.path, "Again", actor->presence[0], std::nullopt, std::nullopt},
                        f.w.keys, f.w.entropy));
}

TEST_CASE("setting up refuses set-up keys, a bad name, and a hardware key", "[console][setup]") {
    ConsoleWorld w{true};
    const auto alice = passkey(1);
    kanhe::protocol::PresenceCredential credential{alice.rp_id, alice.credential_id,
                                                   alice.public_key, std::nullopt};
    CHECK_THROWS_AS(
        console::set_up({w.dir.path, "Bad Name!", credential, std::nullopt, std::nullopt}, w.keys,
                        w.entropy),
        std::invalid_argument);
    auto hardware = credential;
    hardware.rp_id.clear();
    hardware.method = kanhe::protocol::PresenceMethod::hardware_key;
    CHECK_THROWS_AS(console::set_up({w.dir.path, "Alice", hardware, std::nullopt, std::nullopt},
                                    w.keys, w.entropy),
                    std::invalid_argument);
    CHECK_FALSE(console::has_ledger(w.dir.path));
    // Keys set up by hand (console key init) are not overwritten.
    static_cast<void>(w.keys.initialize(w.entropy));
    CHECK_THROWS(console::set_up({w.dir.path, "Alice", credential, std::nullopt, std::nullopt},
                                 w.keys, w.entropy));
    CHECK_FALSE(console::has_ledger(w.dir.path));

    // For scripts: a passphrase slot, and the console unlocks with it.
    ConsoleWorld s{true};
    const auto run =
        console::set_up({s.dir.path, "Alice", credential, std::nullopt, "a passphrase for scripts"},
                        s.keys, s.entropy);
    s.keys.lock();
    CHECK(s.keys.unlock({console::SlotKind::passphrase, {}}, "a passphrase for scripts"));
    CHECK(s.keys.unlock({console::SlotKind::recovery, {}}, run.recovery_code));
}

TEST_CASE("a lost passkey is replaced with the recovery code", "[console][recover]") {
    FirstRunWorld f;
    Served served(f);
    const std::string code = f.made["recovery_code"].get<std::string>();
    const std::string lost_session = f.made["session"].get<std::string>();
    // A restart: locked.
    f.w.keys.lock();

    CHECK(f.w.post("/console/api/recover/begin", {{"recovery_code", "AAAA-BBBB"}}).status == 403);
    CHECK_FALSE(f.w.keys.unlocked());
    // A few wrong codes a minute, then none, not even the right one.
    for (std::size_t i = 1; i < console::max_recovery_failures; ++i) {
        CHECK(f.w.post("/console/api/recover/begin", {{"recovery_code", "wrong"}}).status == 403);
    }
    CHECK(f.w.post("/console/api/recover/begin", {{"recovery_code", code}}).status == 429);
    f.w.clock.advance(console::recovery_failure_window);
    auto begin = [&] {
        const auto r = f.w.post("/console/api/recover/begin", {{"recovery_code", code}});
        REQUIRE(r.status == 200);
        return nlohmann::json::parse(body(r));
    };
    auto finish = [&](const nlohmann::json& begun, const kanhe::test::SoftPasskey& with,
                      const std::string& path) {
        const auto challenge =
            *kanhe::from_base64url(begun["public_key"]["challenge"].get<std::string>());
        return f.w.post(path,
                        {{"ceremony", begun["ceremony"]},
                         {"attestation_object", kanhe::to_base64url(with.attestation(provider()))},
                         {"client_data_json",
                          kanhe::to_base64url(with.client_data("webauthn.create", challenge))}});
    };
    // A recovery is finished only by its own route.
    auto begun = begin();
    CHECK(begun["user"] == "Alice");
    // Without guardians, nobody else approves it.
    CHECK(begun["approvals"]["needed"] == false);
    CHECK(f.w.keys.unlocked());
    const auto phone = passkey(7);
    CHECK(finish(begun, phone, "/console/api/enroll/finish").status == 404);

    begun = begin();
    const auto recovered = finish(begun, phone, "/console/api/recover/finish");
    REQUIRE(recovered.status == 200);
    const auto answer = nlohmann::json::parse(body(recovered));
    CHECK(answer["user"] == "Alice");
    CHECK(answer["keys"] == "unlocked");

    // On the ledger, and in the console: the new passkey is the only one.
    const auto people = console::load_people(f.w.state);
    REQUIRE(people.users[0].passkeys.size() == 1);
    CHECK(people.users[0].passkeys[0].credential_id == phone.credential_id);
    const auto actor_id = *kanhe::protocol::to_id(*kanhe::from_hex(people.users[0].actor));
    const auto* actor = served.session.ledger().state().actor(actor_id);
    REQUIRE(actor->presence.size() == 1);
    CHECK(actor->presence[0].credential_id == phone.credential_id);
    // The lost passkey signs in no more; its session ended; the new one signs in.
    CHECK(f.w.sign_in(f.alice).status == 401);
    CHECK(f.w.get("/console/api/session", lost_session).status == 401);
    CHECK(f.w.get("/console/api/session", answer["session"].get<std::string>()).status == 200);
    CHECK(f.w.sign_in(phone).status == 200);
    // A ceremony is used once.
    CHECK(finish(begun, passkey(8), "/console/api/recover/finish").status == 404);
}

TEST_CASE("an invitation's registration does not recover anyone", "[console][recover]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const auto invited = f.w.post("/console/api/enroll/begin",
                                  {{"code", f.w.invite("Alice", console::Role::owner)}});
    REQUIRE(invited.status == 200);
    const auto begun = nlohmann::json::parse(body(invited));
    const auto challenge =
        *kanhe::from_base64url(begun["public_key"]["challenge"].get<std::string>());
    const auto other = passkey(9);
    const auto r =
        f.w.post("/console/api/recover/finish",
                 {{"ceremony", begun["ceremony"]},
                  {"attestation_object", kanhe::to_base64url(other.attestation(provider()))},
                  {"client_data_json",
                   kanhe::to_base64url(other.client_data("webauthn.create", challenge))}});
    CHECK(r.status == 404);
    CHECK(f.w.get("/console/api/session", owner).status == 200);
}

TEST_CASE("the console's settings: language and backup folder", "[console][settings]") {
    ConsoleWorld w;
    const std::string owner = w.session_for("Olive", console::Role::owner);
    const std::string viewer = w.session_for("Vera", console::Role::viewer);
    auto start = [&] {
        return nlohmann::json::parse(
            body(w.web.handle(request("GET", "/console/api/start", "localhost:7470"))));
    };
    CHECK(start()["first_run"] == false);
    CHECK(start()["language"].is_null());

    const auto seen = nlohmann::json::parse(body(w.get("/console/api/settings", viewer)));
    CHECK(seen["may_change"] == false);
    CHECK(seen["ledger"].is_null());
    CHECK(seen["languages"].size() == 3);
    CHECK(w.post_as("/console/api/settings", {{"language", "en"}}, viewer).status == 403);
    CHECK(w.web.handle(request("GET", "/console/api/settings", "localhost:7470")).status == 401);

    const auto folder = w.dir.path / "backups" / "here";
    const auto changed =
        w.post_as("/console/api/settings",
                  {{"language", "zh-Hant-HK"}, {"backup_folder", folder.string()}}, owner);
    REQUIRE(changed.status == 200);
    CHECK(nlohmann::json::parse(body(changed))["may_change"] == true);
    CHECK(std::filesystem::is_directory(folder));
    const auto saved = console::load_settings(w.state);
    CHECK(saved.language == "zh-Hant-HK");
    CHECK(saved.backup_folder == folder);
    CHECK(start()["language"] == "zh-Hant-HK");

    CHECK(w.post_as("/console/api/settings", {{"language", "fr"}}, owner).status == 400);
    CHECK(w.post_as("/console/api/settings", {{"backup_folder", "relative/path"}}, owner).status ==
          400);
    CHECK(w.post_as("/console/api/settings", {{"backup_folder", 7}}, owner).status == 400);
    REQUIRE(w.post_as("/console/api/settings", {{"language", nullptr}, {"backup_folder", nullptr}},
                      owner)
                .status == 200);
    CHECK_FALSE(console::load_settings(w.state).language);
    CHECK_FALSE(console::load_settings(w.state).backup_folder);

    // A damaged file is refused, never half read.
    kanhe::client::write_file(w.state / "settings.json", kanhe::as_bytes("[1]"), true);
    CHECK_THROWS(console::load_settings(w.state));
}

TEST_CASE("a first-run passkey that gives its PRF output unlocks the console",
          "[console][setup][keys]") {
    const std::string prf = kanhe::to_base64url(kanhe::Bytes(32, 0x51));
    FirstRunWorld f(prf);
    CHECK(f.made["key_slot"] == true);
    f.w.keys.lock();
    const auto signed_in = f.w.sign_in(f.alice, prf);
    REQUIRE(signed_in.status == 200);
    CHECK(nlohmann::json::parse(body(signed_in))["keys"] == "unlocked");
}

TEST_CASE("after the first run, the owner approves with the passkey", "[console][setup]") {
    FirstRunWorld f;
    Served served(f);
    // A record, which the organization registers with its root key.
    const auto record = served.session.submit(
        f.w.keys.open("root"),
        kanhe::protocol::RecordRegisterBody{
            "example.thing/1", kanhe::Bytes(32, 7), 1, {}, std::nullopt, std::nullopt, {}},
        std::nullopt);
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string token = f.made["session"].get<std::string>();
    const auto prepared_answer = f.w.post_as("/console/api/prepare",
                                             {{"action", "record.endorse"},
                                              {"record", kanhe::to_hex(record.bytes())},
                                              {"role", "reviewed"}},
                                             token);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = nlohmann::json::parse(body(prepared_answer));
    const auto challenge =
        *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
    const auto proof = f.alice.sign(provider(), challenge);
    const auto approved =
        f.w.post_as("/console/api/approve",
                    {{"prepared", prepared["prepared"]},
                     {"credential_id", kanhe::to_base64url(proof.credential_id)},
                     {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                     {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                     {"signature", kanhe::to_base64url(proof.signature)}},
                    token);
    // The ledger's answer, as POST /v1/statements gives it.
    REQUIRE(approved.status == 201);
    const auto* r = served.session.ledger().state().record(record);
    REQUIRE(r->endorsements.size() == 1);
    CHECK(r->endorsements[0].role == "reviewed");
}

TEST_CASE("a document kind's sheet", "[console][kinds]") {
    const nlohmann::json photo{{"sheet", 1},
                               {"kind", "document"},
                               {"type", "example.org.photo/1"},
                               {"name", "Photo"},
                               {"fields",
                                {{{"name", "place"}, {"type", "text"}, {"required", true}},
                                 {{"name", "taken"}, {"type", "date"}},
                                 {{"name", "caption"}, {"private", false}}}},
                               {"files", "required"}};
    const console::Kind kind = console::parse_kind(photo);
    CHECK(kind.type == "example.org.photo/1");
    REQUIRE(kind.fields.size() == 3);
    CHECK(kind.fields[0].is_private);
    CHECK(kind.fields[0].required);
    CHECK(kind.fields[1].type == console::FieldType::date);
    CHECK_FALSE(kind.fields[2].is_private);
    CHECK(kind.files == console::KindFiles::required);
    CHECK(kind.keep_files);
    CHECK(console::parse_kind(console::kind_json(kind)).fields.size() == 3);

    auto with = [&](const std::string& key, nlohmann::json value) {
        nlohmann::json sheet = photo;
        sheet[key] = std::move(value);
        return sheet;
    };
    CHECK_THROWS_AS(console::parse_kind(with("sheet", 2)), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("kind", "thing")), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("type", "kanhe.access-request/1")),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("type", "a\nb")), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", nlohmann::json::array())),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}}, {{"name", "a"}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}, {"private", false}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}, {"type", "colour"}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("files", "many")), std::invalid_argument);

    const console::KindField date{"taken", "", console::FieldType::date, true, false};
    CHECK_FALSE(console::check_value(date, "2026-10-16"));
    CHECK(console::check_value(date, "16/10/2026"));
    CHECK(console::check_value(date, "2026-13-01"));
    const console::KindField number{"n", "", console::FieldType::number, true, false};
    CHECK_FALSE(console::check_value(number, "-3.5"));
    CHECK(console::check_value(number, "3."));
    CHECK(console::check_value(number, "1e9"));
    const console::KindField yes{"y", "", console::FieldType::yes_no, true, false};
    CHECK_FALSE(console::check_value(yes, "no"));
    CHECK(console::check_value(yes, "maybe"));
}

TEST_CASE("the console's kinds route", "[console][kinds]") {
    ConsoleWorld w;
    const std::string owner = w.session_for("Olive", console::Role::owner);
    const std::string member = w.session_for("Mia", console::Role::member);
    const nlohmann::json sheet{{"sheet", 1},
                               {"kind", "document"},
                               {"type", "example.org.photo/1"},
                               {"name", "Photo"},
                               {"fields", {{{"name", "place"}}}}};
    CHECK(w.post_as("/console/api/kinds", sheet, member).status == 403);
    REQUIRE(w.post_as("/console/api/kinds", sheet, owner).status == 200);
    nlohmann::json renamed = sheet;
    renamed["name"] = "Picture";
    REQUIRE(w.post_as("/console/api/kinds", renamed, owner).status == 200);
    const auto listed = nlohmann::json::parse(body(w.get("/console/api/kinds", member)));
    REQUIRE(listed["kinds"].size() == 1);
    CHECK(listed["kinds"][0]["name"] == "Picture");
    CHECK(listed["may_change"] == false);
    nlohmann::json broken = sheet;
    broken["files"] = "many";
    CHECK(w.post_as("/console/api/kinds", broken, owner).status == 400);
    CHECK(w.post_as("/console/api/kinds", {{"remove", "nothing/1"}}, owner).status == 404);
    REQUIRE(w.post_as("/console/api/kinds", {{"remove", "example.org.photo/1"}}, owner).status ==
            200);
    CHECK(console::load_kinds(w.state).empty());
}

namespace {

/// Uploads `content` as `name` for the session's user.
http::Response upload(ConsoleWorld& w, const std::string& token, const std::string& name,
                      std::string_view content) {
    auto r = request("POST", "/console/api/uploads?name=" + name, "localhost:7470", w.origin);
    r.path = "/console/api/uploads";
    r.query["name"] = name;
    r.headers.emplace_back("authorization", "Bearer " + token);
    r.body.assign(content.begin(), content.end());
    return w.web.handle(r);
}

/// Approves what `prepared` holds with `passkey`.
http::Response approve(ConsoleWorld& w, const std::string& token, const nlohmann::json& prepared,
                       const kanhe::test::SoftPasskey& passkey) {
    const auto challenge =
        *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
    const auto proof = passkey.sign(provider(), challenge);
    return w.post_as("/console/api/approve",
                     {{"prepared", prepared["prepared"]},
                      {"credential_id", kanhe::to_base64url(proof.credential_id)},
                      {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                      {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                      {"signature", kanhe::to_base64url(proof.signature)}},
                     token);
}

const nlohmann::json photo_kind{{"sheet", 1},
                                {"kind", "document"},
                                {"type", "example.org.photo/1"},
                                {"name", "Photo"},
                                {"fields",
                                 {{{"name", "place"}, {"required", true}},
                                  {{"name", "taken"}, {"type", "date"}},
                                  {{"name", "caption"}, {"private", false}}}},
                                {"files", "required"}};

} // namespace

TEST_CASE("the owner registers a document with fields and a file, kept with it",
          "[console][documents]") {
    FirstRunWorld f;
    Served served(f);
    const std::string token = f.made["session"].get<std::string>();
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind, token).status == 200);
    const std::string photo = "the photo itself";
    const auto uploaded = upload(f.w, token, "photo.jpg", photo);
    REQUIRE(uploaded.status == 200);
    const auto file = nlohmann::json::parse(body(uploaded));
    CHECK(file["media_type"] == "image/jpeg");
    CHECK(file["size"] == photo.size());

    auto prepare = [&](nlohmann::json fields, nlohmann::json files) {
        return f.w.post_as("/console/api/prepare",
                           {{"action", "record.register"},
                            {"kind", "example.org.photo/1"},
                            {"fields", std::move(fields)},
                            {"files", std::move(files)}},
                           token);
    };
    const nlohmann::json one{file["upload"]};
    CHECK(prepare({{"taken", "2026-10-16"}}, one).status == 400); // place is required
    CHECK(prepare({{"place", "Harbour"}, {"taken", "16/10"}}, one).status == 400); // a date
    CHECK(prepare({{"place", "Harbour"}, {"colour", "red"}}, one).status == 400);  // no such field
    CHECK(prepare({{"place", "Harbour"}}, nlohmann::json::array()).status == 400); // a file
    CHECK(prepare({{"place", "Harbour"}}, {"nope"}).status == 400);

    const auto prepared_answer = prepare(
        {{"place", "Victoria Harbour"}, {"taken", "2026-10-16"}, {"caption", "sunset"}}, one);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = nlohmann::json::parse(body(prepared_answer));
    const auto& summary = prepared["summary"];
    CHECK(summary["type"] == "record-register");
    CHECK(summary["record_type"] == "example.org.photo/1");
    CHECK(summary["field_count"] == 2);
    CHECK(summary["fields"].size() == 2);
    CHECK(summary["metadata"]["caption"] == "sunset");
    REQUIRE(summary["files"].size() == 1);
    // A 32-byte salt (spec v0.21), in base64url.
    CHECK(summary["files"][0]["salt"].get<std::string>().size() == 43);

    const auto approved = approve(f.w, token, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const auto id = *kanhe::protocol::to_id(
        *kanhe::from_hex(nlohmann::json::parse(body(approved))["statement_id"].get<std::string>()));
    // On the ledger: the commitments; in the vault and the file store: the
    // private data and the photo, sealed, and both open to the vault key.
    const auto* record = served.session.ledger().state().record(id);
    REQUIRE(record != nullptr);
    CHECK(record->record_type == "example.org.photo/1");
    CHECK(record->field_count == 2);
    const auto key = f.w.keys.open_vault_key();
    const auto vault = kanhe::client::read_vault(served.session, id, key);
    CHECK(vault.fields.size() == 2);
    const auto files = kanhe::client::record_files(served.session, id);
    REQUIRE(files.size() == 1);
    CHECK(files[0].kept);
    const auto content = kanhe::client::open_record_file(served.session, id, files[0], vault, key);
    CHECK(std::string(content.begin(), content.end()) == photo);
    // The upload is gone; a prepared registration is approved once.
    CHECK(prepare({{"place", "Again"}}, one).status == 400);
    CHECK(approve(f.w, token, prepared, f.alice).status == 404);
}

TEST_CASE("uploads are for people who register, and for themselves only", "[console][documents]") {
    FirstRunWorld f;
    Served served(f);
    const std::string token = f.made["session"].get<std::string>();
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind, token).status == 200);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(upload(f.w, viewer, "photo.jpg", "x").status == 403);
    CHECK(upload(f.w, token, "../photo.jpg", "x").status == 400);
    CHECK(upload(f.w, token, "", "x").status == 400);
    // Another user's upload is not this one's to attach.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    const auto theirs = nlohmann::json::parse(body(upload(f.w, member, "photo.jpg", "theirs")));
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "record.register"},
                       {"kind", "example.org.photo/1"},
                       {"fields", {{"place", "Harbour"}}},
                       {"files", {theirs["upload"]}}},
                      token)
              .status == 400);
}

namespace {

/// Answers a request through the console's asynchronous handle.
http::Response handle_async(ConsoleWorld& w, const http::Request& r) {
    std::optional<http::Response> answer;
    w.web.handle(r, [&](http::Response response) { answer = std::move(response); });
    REQUIRE(answer);
    return std::move(*answer);
}

http::Response proof(ConsoleWorld& w, const std::string& token, const nlohmann::json& body) {
    auto r = request("POST", "/console/api/proof", "localhost:7470", w.origin);
    r.headers.emplace_back("authorization", "Bearer " + token);
    const std::string text = body.dump();
    r.body.assign(text.begin(), text.end());
    return handle_async(w, r);
}

/// The photo story's record, registered by the owner from the console.
kanhe::protocol::Id register_photo(FirstRunWorld& f, const std::string& token,
                                   const std::string& photo) {
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind, token).status == 200);
    const auto file = nlohmann::json::parse(body(upload(f.w, token, "photo.jpg", photo)));
    const auto prepared = f.w.post_as(
        "/console/api/prepare",
        {{"action", "record.register"},
         {"kind", "example.org.photo/1"},
         {"fields",
          {{"place", "Victoria Harbour"}, {"taken", "2026-10-16"}, {"caption", "sunset"}}},
         {"files", {file["upload"]}}},
        token);
    REQUIRE(prepared.status == 200);
    const auto approved = approve(f.w, token, nlohmann::json::parse(body(prepared)), f.alice);
    REQUIRE(approved.status == 201);
    return *kanhe::protocol::to_id(
        *kanhe::from_hex(nlohmann::json::parse(body(approved))["statement_id"].get<std::string>()));
}

} // namespace

TEST_CASE("a thing's page shows private data to those allowed", "[console][things]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string photo = "the photo itself";
    const auto id = register_photo(f, owner, photo);
    const std::string path = "/console/api/records/" + kanhe::to_hex(id.bytes());

    const auto page = nlohmann::json::parse(body(f.w.get(path, owner)));
    CHECK(page["type"] == "example.org.photo/1");
    CHECK(page["kind"] == "Photo");
    CHECK(page["metadata"]["caption"] == "sunset");
    CHECK(page["registrant"]["name"] == "Alice");
    REQUIRE(page["files"].size() == 1);
    CHECK(page["files"][0]["kept"] == true);
    CHECK(page["private"]["allowed"] == true);
    REQUIRE(page["private"]["fields"].size() == 2);
    const auto file = f.w.get(path + "/files/0", owner);
    REQUIRE(file.status == 200);
    CHECK(std::string(file.body.begin(), file.body.end()) == photo);
    CHECK(header(file, "Content-Disposition") == "attachment; filename*=UTF-8''photo.jpg");

    // A viewer sees what the ledger holds, never the private data.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto seen = nlohmann::json::parse(body(f.w.get(path, viewer)));
    CHECK(seen["private"]["allowed"] == false);
    CHECK(seen["private"]["fields"].is_null());
    CHECK(f.w.get(path + "/files/0", viewer).status == 403);
    // A member whose delegations do not cover the type is not allowed either.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(nlohmann::json::parse(body(f.w.get(path, member)))["private"]["allowed"] == false);
    // Locked: the owner is told so.
    f.w.keys.lock();
    CHECK(nlohmann::json::parse(body(f.w.get(path, owner)))["private"]["locked"] == true);
    CHECK(f.w.get(path + "/files/0", owner).status == 423);
    CHECK(f.w.get(path + "/files/9", owner).status == 404);
    CHECK(f.w.get("/console/api/records/" + std::string(64, '0'), owner).status == 404);
}

TEST_CASE("a claim confirms a condition on a document's fields, checked against them",
          "[console][claims]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const auto id = register_photo(f, owner, "the photo itself");
    const std::string record = kanhe::to_hex(id.bytes());
    CHECK(nlohmann::json::parse(
              body(f.w.get("/console/api/records/" + record, owner)))["may_claim"] == true);
    auto prepare = [&](nlohmann::json conditions, bool allow_no, const std::string& as) {
        return f.w.post_as("/console/api/prepare",
                           {{"action", "claim.issue"},
                            {"record", record},
                            {"conditions", std::move(conditions)},
                            {"subject", "the harbour photo"},
                            {"allow_no", allow_no}},
                           as);
    };
    const nlohmann::json before{{{"field", "taken"}, {"op", "<"}, {"value", "2026-12-01"}},
                                {{"field", "place"}, {"op", "exists"}, {"value", ""}}};
    const auto prepared_answer = prepare(before, false, owner);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = nlohmann::json::parse(body(prepared_answer));
    CHECK(prepared["summary"]["record_type"] == "kanhe.claim/1");
    CHECK(prepared["summary"]["claim"]["text"] == "taken is below 2026-12-01 and place is given");
    CHECK(prepared["summary"]["claim"]["holds"] == true);
    // The claim's own fields are the values it checked, never shown publicly.
    CHECK(prepared["summary"]["metadata"].empty());
    const auto approved = approve(f.w, owner, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const std::string claim =
        nlohmann::json::parse(body(approved))["statement_id"].get<std::string>();
    const auto page = nlohmann::json::parse(body(f.w.get("/console/api/records/" + claim, owner)));
    CHECK(page["claim"]["text"] == "taken is below 2026-12-01 and place is given");
    CHECK(page["claim"]["status"] == "standing");
    CHECK(page["claim"]["source"] == record);
    CHECK(page["claim"]["subject"] == "the harbour photo");
    CHECK(page["may_claim"] == false); // a claim is no source

    // Not holding: no claim, unless asked for one that says so.
    const nlohmann::json after{{{"field", "taken"}, {"op", ">"}, {"value", "2027-01-01"}}};
    CHECK(prepare(after, false, owner).status == 422);
    const auto no = prepare(after, true, owner);
    REQUIRE(no.status == 200);
    CHECK(nlohmann::json::parse(body(no))["summary"]["claim"]["holds"] == false);
    // Conditions of the wrong shape, and people who may not read the fields.
    CHECK(prepare({{{"field", "place"}, {"op", ">"}, {"value", "\"A\""}}}, false, owner).status ==
          400);
    CHECK(prepare({{{"field", "place"}, {"op", "~"}, {"value", "A"}}}, false, owner).status == 400);
    CHECK(prepare(nlohmann::json::array(), false, owner).status == 400);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(prepare(before, false, viewer).status == 403);
    CHECK(nlohmann::json::parse(
              body(f.w.get("/console/api/records/" + record, viewer)))["may_claim"] == false);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "claim.issue"}, {"record", claim}, {"conditions", before}}, owner)
              .status == 409);
}

TEST_CASE("a proof discloses the fields and files chosen, and verifies", "[console][things]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string photo = "the photo itself";
    const auto id = register_photo(f, owner, photo);
    const auto record = kanhe::to_hex(id.bytes());

    const auto made =
        proof(f.w, owner, {{"record", record}, {"disclose", {"taken"}}, {"files", true}});
    REQUIRE(made.status == 200);
    CHECK(header(made, "Content-Disposition").starts_with("attachment;"));
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    options.attachment_contents["photo.jpg"] = kanhe::Bytes(photo.begin(), photo.end());
    const auto report = kanhe::ledger::verify_bundle(provider(), made.body, options);
    REQUIRE(report);
    REQUIRE(report->disclosed_fields.size() == 1);
    CHECK(report->disclosed_fields[0].name == "taken");
    REQUIRE(report->attachments.size() == 1);
    CHECK(report->attachments[0].status == kanhe::protocol::AttachmentStatus::verified);
    // A forged photo is caught.
    options.attachment_contents["photo.jpg"] =
        kanhe::as_bytes("a forged photo") | std::ranges::to<kanhe::Bytes>();
    const auto forged = kanhe::ledger::verify_bundle(provider(), made.body, options);
    REQUIRE(forged);
    CHECK(forged->attachments[0].status == kanhe::protocol::AttachmentStatus::mismatch);

    // A viewer may prove what the ledger holds, and disclose nothing.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(proof(f.w, viewer, {{"record", record}}).status == 200);
    CHECK(proof(f.w, viewer, {{"record", record}, {"disclose", {"taken"}}}).status == 403);
    CHECK(proof(f.w, owner, {{"record", record}, {"disclose", {"colour"}}}).status == 400);
    CHECK(proof(f.w, owner, {{"record", std::string(64, '0')}}).status == 404);
}

namespace {

/// A file's digest under SHA-256, as the console's page computes it (the
/// first run's ledger hashes with SHA-256).
std::string sha256_hex(std::string_view content) {
    const auto digest = provider().digest(kanhe::crypto::HashAlg::sha256, kanhe::as_bytes(content));
    REQUIRE(digest);
    return kanhe::to_hex(digest->bytes());
}

/// Approves a script of one file as `token`'s user, with a tap; its id.
std::string approve_script(FirstRunWorld& f, const std::string& token) {
    const auto prepared = f.w.post_as(
        "/console/api/prepare",
        {{"action", "script.approve"},
         {"name", "monthly-report"},
         {"version", "1.0"},
         {"files", nlohmann::json::array({nlohmann::json{
                       {"path", "main.py"}, {"size", 5}, {"digest", sha256_hex("print")}}})}},
        token);
    REQUIRE(prepared.status == 200);
    const auto approved = approve(f.w, token, nlohmann::json::parse(body(prepared)), f.alice);
    REQUIRE(approved.status == 201);
    return nlohmann::json::parse(body(approved))["statement_id"].get<std::string>();
}

nlohmann::json local_source(const std::string& record) {
    return nlohmann::json{{"record", record}};
}

} // namespace

TEST_CASE("scripts: approved in person by an owner, listed, and withdrawn with a tap",
          "[console][scripts]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string main_py = "print('a report')\n";
    const std::string total_py = "def total(rows): return sum(rows)\n";
    // As the page sends them: the files' paths, sizes, and digests, never
    // the files, in any order.
    const nlohmann::json files = nlohmann::json::array(
        {nlohmann::json{
             {"path", "src/main.py"}, {"size", main_py.size()}, {"digest", sha256_hex(main_py)}},
         nlohmann::json{{"path", "lib/total.py"},
                        {"size", total_py.size()},
                        {"digest", sha256_hex(total_py)}}});
    const nlohmann::json intent{{"action", "script.approve"},
                                {"name", "monthly-report"},
                                {"version", "1.0"},
                                {"files", files},
                                {"deterministic", true},
                                {"runtime", "python 3.12"},
                                {"note", "read by two people"}};
    auto prepare = [&](const nlohmann::json& with, const std::string& as) {
        return f.w.post_as("/console/api/prepare", with, as);
    };
    auto changed = [&](const std::string& key, nlohmann::json value) {
        nlohmann::json with = intent;
        with[key] = std::move(value);
        return prepare(with, owner).status;
    };
    // Only owners and admins approve scripts.
    CHECK(prepare(intent, f.w.session_for("Mia", console::Role::member)).status == 403);
    CHECK(prepare(intent, f.w.session_for("Vera", console::Role::viewer)).status == 403);
    // What the ledger would refuse is refused first, in words.
    CHECK(changed("name", "") == 400);
    CHECK(changed("version", std::string(65, 'v')) == 400);
    CHECK(changed("files", nlohmann::json::array()) == 400);
    CHECK(changed("files",
                  nlohmann::json::array({nlohmann::json{
                      {"path", "../escape.py"}, {"size", 1}, {"digest", sha256_hex("x")}}})) ==
          400);
    CHECK(changed("files", nlohmann::json::array({nlohmann::json{
                               {"path", "a.py"}, {"size", 1}, {"digest", "abcd"}}})) == 400);
    CHECK(changed("files", nlohmann::json::array({nlohmann::json{
                               {"path", "a.py"}, {"size", -1}, {"digest", sha256_hex("x")}}})) ==
          400);
    CHECK(changed("files", nlohmann::json::array({files[0], files[0]})) == 400);
    CHECK(changed("deterministic", "yes") == 400);

    const auto answer = prepare(intent, owner);
    REQUIRE(answer.status == 200);
    const auto prepared = nlohmann::json::parse(body(answer));
    const auto& summary = prepared["summary"];
    CHECK(summary["record_type"] == "kanhe.script/1");
    CHECK(summary["script"].is_null());
    CHECK(summary["sources"].empty());
    // Its terms, which the page compares with the files it fingerprinted;
    // ascending by path, as the ledger takes them; its note its one field.
    const auto& terms = summary["script_approval"];
    CHECK(terms["name"] == "monthly-report");
    CHECK(terms["version"] == "1.0");
    CHECK(terms["deterministic"] == true);
    CHECK(terms["runtime"] == "python 3.12");
    REQUIRE(terms["files"].size() == 2);
    CHECK(terms["files"][0]["path"] == "lib/total.py");
    CHECK(terms["files"][1]["path"] == "src/main.py");
    CHECK(terms["files"][1]["size"] == main_py.size());
    CHECK(terms["files"][1]["digest"] == sha256_hex(main_py));
    CHECK(summary["metadata"].empty());
    REQUIRE(summary["fields"].size() == 1);
    CHECK(summary["fields"][0]["value"] == "read by two people");
    const auto approved = approve(f.w, owner, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const std::string id = nlohmann::json::parse(body(approved))["statement_id"].get<std::string>();

    // On the ledger: a script, approved by Alice in person.
    const auto script = *kanhe::protocol::to_id(*kanhe::from_hex(id));
    const auto* record = served.session.ledger().state().record(script);
    REQUIRE(record != nullptr);
    CHECK(record->record_type == "kanhe.script/1");
    const auto index = *served.session.ledger().state().statement_index(script);
    CHECK(served.session.statement(index).statement.presence.has_value());

    // Listed, with the ledger's hash the page computes digests under.
    const auto listed = nlohmann::json::parse(body(f.w.get("/console/api/scripts", owner)));
    CHECK(listed["may_approve"] == true);
    CHECK(listed["hash"]["name"] == "SHA-256");
    CHECK(listed["hash"]["cose"] == -16);
    REQUIRE(listed["scripts"].size() == 1);
    const auto& shown = listed["scripts"][0];
    CHECK(shown["id"] == id);
    CHECK(shown["status"] == "approved");
    CHECK(shown["approved_by"]["name"] == "Alice");
    CHECK(shown["in_person"] == "passkey");
    CHECK(shown["withdrawn_at"].is_null());
    CHECK(shown["files"].size() == 2);
    const std::string viewer = f.w.session_for("Vic", console::Role::viewer);
    CHECK(nlohmann::json::parse(body(f.w.get("/console/api/scripts", viewer)))["may_approve"] ==
          false);
    const auto one = nlohmann::json::parse(body(f.w.get("/console/api/scripts/" + id, owner)));
    CHECK(one["name"] == "monthly-report");
    CHECK(one["may_withdraw"] == true);
    CHECK(one["hash"]["cose"] == -16);
    CHECK(f.w.get("/console/api/scripts/" + std::string(64, '0'), owner).status == 404);
    CHECK(f.w.get("/console/api/scripts/xyz", owner).status == 400);
    CHECK(f.w.post_as("/console/api/scripts", nlohmann::json::object(), owner).status == 405);
    // Offered to the document form; a script is no document to name as a
    // source.
    const auto offered = nlohmann::json::parse(body(f.w.get("/console/api/sources", owner)));
    REQUIRE(offered["scripts"].size() == 1);
    CHECK(offered["scripts"][0]["name"] == "monthly-report");
    CHECK(offered["records"].empty());

    // Withdrawn by an owner or an admin only, its record's revocation too.
    const std::string member = f.w.session_for("Max", console::Role::member);
    CHECK(prepare({{"action", "script.withdraw"}, {"script", id}}, member).status == 403);
    CHECK(
        prepare({{"action", "script.withdraw"}, {"script", std::string(64, '0')}}, owner).status ==
        404);
    const auto withdrawal = prepare(
        {{"action", "script.withdraw"}, {"script", id}, {"reason", "replaced by 1.1"}}, owner);
    REQUIRE(withdrawal.status == 200);
    const auto withdrawing = nlohmann::json::parse(body(withdrawal));
    CHECK(withdrawing["summary"]["type"] == "record-revoke");
    CHECK(withdrawing["summary"]["record"] == id);
    CHECK(withdrawing["summary"]["withdraws"]["name"] == "monthly-report");
    CHECK(withdrawing["summary"]["withdraws"]["version"] == "1.0");
    REQUIRE(approve(f.w, owner, withdrawing, f.alice).status == 201);
    CHECK(served.session.ledger().state().record(script)->revoked);
    const auto after = nlohmann::json::parse(body(f.w.get("/console/api/scripts/" + id, owner)));
    CHECK(after["status"] == "withdrawn");
    CHECK(after["withdraw_reason"] == "replaced by 1.1");
    CHECK(after["withdrawn_at"].is_number());
    CHECK(after["may_withdraw"] == false);
    // Once: and records can no longer name it.
    CHECK(prepare({{"action", "script.withdraw"}, {"script", id}}, owner).status == 409);
    CHECK(nlohmann::json::parse(body(f.w.get("/console/api/sources", owner)))["scripts"].empty());
}

TEST_CASE("a document names its sources and its script; its page shows where it came from",
          "[console][sources]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string source = kanhe::to_hex(register_photo(f, owner, "the first photo").bytes());
    const std::string script = approve_script(f, owner);
    // The form's choices: this ledger's live documents, the approved scripts.
    const auto offered = nlohmann::json::parse(body(f.w.get("/console/api/sources", owner)));
    REQUIRE(offered["records"].size() == 1);
    CHECK(offered["records"][0]["id"] == source);
    CHECK(offered["records"][0]["kind"] == "Photo");
    CHECK(
        nlohmann::json::parse(body(f.w.get("/console/api/sources?type=other/1", owner)))["records"]
            .empty());
    REQUIRE(offered["scripts"].size() == 1);
    CHECK(offered["scripts"][0]["id"] == script);

    auto prepare = [&](const nlohmann::json& more) {
        const auto file = nlohmann::json::parse(body(upload(f.w, owner, "photo.jpg", "derived")));
        nlohmann::json intent{{"action", "record.register"},
                              {"kind", "example.org.photo/1"},
                              {"fields", {{"place", "Kowloon Bay"}}},
                              {"files", nlohmann::json::array({file["upload"]})}};
        intent.update(more);
        return f.w.post_as("/console/api/prepare", intent, owner);
    };
    // What the ledger refuses, said first: no such record, a record that is
    // no document, a source named twice, a document that is no script.
    CHECK(prepare({{"sources", nlohmann::json::array({local_source(std::string(64, 'a'))})}})
              .status == 400);
    CHECK(prepare({{"sources", nlohmann::json::array({local_source(script)})}}).status == 400);
    CHECK(
        prepare({{"sources", nlohmann::json::array({local_source(source), local_source(source)})}})
            .status == 400);
    CHECK(prepare({{"script", source}}).status == 400);
    CHECK(prepare({{"sources", "a list"}}).status == 400);

    // Made from the photo, by the script: in the registration and its
    // provenance, and shown before the tap.
    const auto made_answer =
        prepare({{"sources", nlohmann::json::array({local_source(source)})}, {"script", script}});
    REQUIRE(made_answer.status == 200);
    const auto prepared = nlohmann::json::parse(body(made_answer));
    CHECK(prepared["summary"]["script"] == script);
    CHECK(prepared["summary"]["script_name"] == "monthly-report 1.0");
    REQUIRE(prepared["summary"]["sources"].size() == 1);
    CHECK(prepared["summary"]["sources"][0]["record"] == source);
    CHECK(prepared["summary"]["sources"][0]["local"] == true);
    CHECK(prepared["summary"]["sources"][0]["kind"] == "Photo");
    const auto approved = approve(f.w, owner, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const std::string derived =
        nlohmann::json::parse(body(approved))["statement_id"].get<std::string>();
    const auto derived_id = *kanhe::protocol::to_id(*kanhe::from_hex(derived));
    const auto statement =
        served.session.statement(*served.session.ledger().state().statement_index(derived_id))
            .statement;
    REQUIRE(statement.provenance);
    REQUIRE(statement.provenance->script);
    CHECK(kanhe::to_hex(statement.provenance->script->bytes()) == script);
    const auto& registration = std::get<kanhe::protocol::RecordRegisterBody>(statement.body);
    REQUIRE(registration.sources.size() == 1);
    CHECK(registration.sources[0].ledger == served.session.state().ledger_id());
    CHECK(kanhe::to_hex(registration.sources[0].record.bytes()) == source);

    // Its page: the photo live when it was made and now; the script approved.
    auto made_from = [&] {
        return nlohmann::json::parse(
            body(f.w.get("/console/api/records/" + derived, owner)))["made_from"];
    };
    auto made = made_from();
    REQUIRE(made["sources"].size() == 1);
    CHECK(made["sources"][0]["kind"] == "Photo");
    CHECK(made["sources"][0]["at_record"] == "live");
    CHECK(made["sources"][0]["now"] == "live");
    CHECK(made["stale"] == false);
    CHECK(made["script"]["name"] == "monthly-report");
    CHECK(made["script"]["status"] == "approved");
    // The photo's own page names nothing.
    const auto plain =
        nlohmann::json::parse(body(f.w.get("/console/api/records/" + source, owner)));
    CHECK(plain["made_from"]["sources"].empty());
    CHECK(plain["made_from"]["script"].is_null());

    // The photo revoked since: a warning on the record, which stays as it is.
    const auto revoke = f.w.post_as(
        "/console/api/prepare",
        {{"action", "record.revoke"}, {"record", source}, {"reason", "taken again"}}, owner);
    REQUIRE(revoke.status == 200);
    REQUIRE(approve(f.w, owner, nlohmann::json::parse(body(revoke)), f.alice).status == 201);
    made = made_from();
    CHECK(made["sources"][0]["at_record"] == "live");
    CHECK(made["sources"][0]["now"] == "revoked");
    CHECK(made["sources"][0]["changed_at"].is_number());
    CHECK(made["stale"] == true);
    // A revoked record is no source now; a withdrawn script names nothing.
    CHECK(prepare({{"sources", nlohmann::json::array({local_source(source)})}}).status == 400);
    const auto withdrawal = f.w.post_as("/console/api/prepare",
                                        {{"action", "script.withdraw"}, {"script", script}}, owner);
    REQUIRE(withdrawal.status == 200);
    REQUIRE(approve(f.w, owner, nlohmann::json::parse(body(withdrawal)), f.alice).status == 201);
    CHECK(prepare({{"script", script}}).status == 400);
    CHECK(made_from()["script"]["status"] == "withdrawn");

    // Its proof says the same, wherever it is checked.
    const auto evidence = proof(f.w, owner, {{"record", derived}});
    REQUIRE(evidence.status == 200);
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    const auto report = kanhe::ledger::verify_bundle(provider(), evidence.body, options);
    REQUIRE(report);
    REQUIRE(report->sources.size() == 1);
    CHECK(report->sources[0].at_record == kanhe::protocol::SourceStatus::live);
    CHECK(report->sources[0].at_checkpoint == kanhe::protocol::SourceStatus::revoked);
    REQUIRE(report->scripts.size() == 1);
    CHECK(report->scripts[0].script.name == "monthly-report");
    CHECK(report->scripts[0].withdrawn_at.has_value());
}

TEST_CASE("a source on another ledger: named by its ids, its proof checked and kept",
          "[console][sources]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();
    // Bob's ledger's photo, and its evidence as his console gives it.
    const std::string theirs = kanhe::to_hex(register_photo(fb, b, "bob's photo").bytes());
    const std::string their_ledger = kanhe::to_hex(bob.session.state().ledger_id().bytes());
    const auto evidence = proof(fb.w, b, {{"record", theirs}});
    REQUIRE(evidence.status == 200);
    const std::string evidence_bytes(evidence.body.begin(), evidence.body.end());

    REQUIRE(fa.w.post_as("/console/api/kinds", photo_kind, a).status == 200);
    auto prepare = [&](const nlohmann::json& more) {
        const auto file = nlohmann::json::parse(body(upload(fa.w, a, "photo.jpg", "derived")));
        nlohmann::json intent{{"action", "record.register"},
                              {"kind", "example.org.photo/1"},
                              {"fields", {{"place", "Kowloon Bay"}}},
                              {"files", nlohmann::json::array({file["upload"]})}};
        intent.update(more);
        return fa.w.post_as("/console/api/prepare", intent, a);
    };
    auto uploaded = [&](const std::string& content) {
        return nlohmann::json::parse(body(upload(fa.w, a, "proof.cbor", content)))["upload"];
    };
    const nlohmann::json remote{{"ledger", their_ledger}, {"record", theirs}};
    const nlohmann::json named{{"sources", nlohmann::json::array({remote})}};
    // A proof of a source not named, or a file that is no proof, is refused.
    CHECK(prepare({{"source_proofs", nlohmann::json::array({uploaded(evidence_bytes)})}}).status ==
          400);
    CHECK(prepare({{"sources", nlohmann::json::array({remote})},
                   {"source_proofs", nlohmann::json::array({uploaded("not a proof")})}})
              .status == 400);
    CHECK(prepare({{"sources", nlohmann::json::array({remote})},
                   {"source_proofs", nlohmann::json::array({"no-such-upload"})}})
              .status == 400);

    // Named with its proof: checked now, kept once the record is registered.
    const auto with_proof =
        prepare({{"sources", nlohmann::json::array({remote})},
                 {"source_proofs", nlohmann::json::array({uploaded(evidence_bytes)})}});
    REQUIRE(with_proof.status == 200);
    const auto prepared = nlohmann::json::parse(body(with_proof));
    REQUIRE(prepared["summary"]["sources"].size() == 1);
    CHECK(prepared["summary"]["sources"][0]["local"] == false);
    CHECK(prepared["summary"]["sources"][0]["ledger"] == their_ledger);
    const auto approved = approve(fa.w, a, prepared, fa.alice);
    REQUIRE(approved.status == 201);
    const std::string derived =
        nlohmann::json::parse(body(approved))["statement_id"].get<std::string>();
    const auto derived_id = *kanhe::protocol::to_id(*kanhe::from_hex(derived));
    CHECK(alice.session.state().record(derived_id) != nullptr);
    CHECK(kanhe::node::kept_source_proofs(fa.w.dir.path, derived_id).size() == 1);
    auto source_of = [&](const std::string& record) {
        return nlohmann::json::parse(
            body(fa.w.get("/console/api/records/" + record, a)))["made_from"]["sources"][0];
    };
    auto shown = source_of(derived);
    CHECK(shown["local"] == false);
    CHECK(shown["proof_kept"] == true);
    CHECK(shown["organization"] == bob.session.state().organization());
    CHECK(shown["type"] == "example.org.photo/1");
    CHECK(shown["at_record"] == "live");
    CHECK(shown["now"] == "live");
    CHECK(shown["as_of"].is_number());

    // Named without one: shown without its standing, until a proof is kept
    // from its page (by those who may act on it).
    const auto bare = prepare(named);
    REQUIRE(bare.status == 200);
    const auto registered = approve(fa.w, a, nlohmann::json::parse(body(bare)), fa.alice);
    REQUIRE(registered.status == 201);
    const std::string second =
        nlohmann::json::parse(body(registered))["statement_id"].get<std::string>();
    shown = source_of(second);
    CHECK(shown["proof_kept"] == false);
    CHECK(shown["type"].is_null());
    const std::string keep = "/console/api/records/" + second + "/source-proofs";
    const nlohmann::json later{{"upload", uploaded(evidence_bytes)}};
    CHECK(fa.w.post_as(keep, later, fa.w.session_for("Vera", console::Role::viewer)).status == 403);
    CHECK(fa.w.get(keep, a).status == 405);
    CHECK(fa.w.post_as(keep, {{"upload", uploaded("not a proof")}}, a).status == 422);
    CHECK(fa.w.post_as(keep, {{"upload", "no-such-upload"}}, a).status == 404);
    CHECK(fa.w.post_as("/console/api/records/" + std::string(64, '0') + "/source-proofs", later, a)
              .status == 404);
    const auto kept = fa.w.post_as(keep, later, a);
    REQUIRE(kept.status == 200);
    CHECK(nlohmann::json::parse(body(kept))["kept"]["record"] == theirs);
    shown = source_of(second);
    CHECK(shown["proof_kept"] == true);
    CHECK(shown["now"] == "live");
}

TEST_CASE("the console's tasks are all waited for, those they start too", "[console]") {
    std::atomic<int> ended{0};
    {
        kanhe::console::Tasks tasks;
        for (int i = 0; i < 8; ++i) {
            tasks.run([&] {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                // A delivery tried again starts another.
                tasks.run([&] {
                    std::this_thread::sleep_for(std::chrono::milliseconds(20));
                    ++ended;
                });
                ++ended;
            });
        }
        tasks.wait();
        CHECK(ended.load() == 16);
        // Usable again, and waited for when it goes.
        tasks.run([&] { ++ended; });
    }
    CHECK(ended.load() == 17);
}

namespace {

nlohmann::json json_of(const http::Response& r) {
    return nlohmann::json::parse(body(r));
}

/// The node's held statements (spec v0.20) as the console's approval hooks
/// reach them: an ApprovalDesk on the ledger, its files in the ledger's
/// folder; a statement whose rules are met is registered with its
/// approvals, as POST /v1/approvals and /v1/approvals/ID answer.
struct HeldAtNode {
    kanhe::ledger::Ledger& ledger;
    kanhe::ledger::Clock& clock;
    std::filesystem::path dir;
    kanhe::node::ApprovalDesk desk;

    HeldAtNode(kanhe::ledger::Ledger& on, kanhe::ledger::Clock& at, std::filesystem::path in)
        : ledger(on), clock(at), dir(std::move(in)), desk(dir) {}

    static http::Response answer(int status, const nlohmann::json& value) {
        http::Response r;
        r.status = status;
        const std::string text = value.dump();
        r.body.assign(text.begin(), text.end());
        return r;
    }

    http::Response progress_answer(kanhe::Result<kanhe::node::HeldProgress> progress) {
        if (!progress) {
            return answer(409, {{"error", {{"message", progress.error().detail}}}});
        }
        REQUIRE(kanhe::node::apply_held_changes(dir, progress->changes));
        if (progress->verdict == kanhe::node::HeldProgress::Verdict::ready) {
            const auto registered = ledger.submit(progress->held.statement, progress->approvals);
            if (!registered) {
                return answer(409, {{"error", {{"message", registered.error().detail}}}});
            }
            REQUIRE(kanhe::node::apply_held_changes(
                dir, desk.registered(progress->id, registered->index, clock.now())));
            return answer(201, {{"statement_id", kanhe::to_hex(registered->statement_id.bytes())},
                                {"index", registered->index}});
        }
        nlohmann::json held;
        ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
            held = kanhe::node::held_json(provider(), s, progress->id, progress->held);
        });
        held["status"] = "waiting";
        return answer(202, held);
    }

    void serve(console::Console& web) {
        web.set_approvals(console::ApprovalHooks{
            [this](kanhe::Bytes hold_request, auto respond) {
                auto candidate = kanhe::node::decode_hold_request(hold_request);
                REQUIRE(candidate);
                candidate->preparer = "console";
                kanhe::Result<kanhe::node::HeldProgress> progress =
                    kanhe::fail(kanhe::Errc::unavailable, "no state");
                ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                    progress = desk.hold(provider(), s, std::move(*candidate), clock.now());
                });
                respond(progress_answer(std::move(progress)));
            },
            [this](const kanhe::protocol::Id& statement, kanhe::Bytes approval, auto respond) {
                kanhe::Result<kanhe::node::HeldProgress> progress =
                    kanhe::fail(kanhe::Errc::unavailable, "no state");
                ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                    progress = desk.approve(provider(), s, statement, approval, clock.now());
                });
                respond(progress_answer(std::move(progress)));
            },
            [this](const kanhe::protocol::Id& statement, auto respond) {
                auto changes = desk.withdraw(statement, clock.now());
                if (!changes) {
                    respond(answer(404, {{"error", {{"message", changes.error().detail}}}}));
                    return;
                }
                REQUIRE(kanhe::node::apply_held_changes(dir, *changes));
                http::Response gone;
                gone.status = 204;
                respond(std::move(gone));
            },
            [this](const kanhe::protocol::Id& statement, const kanhe::protocol::Id& approver,
                   auto respond) {
                kanhe::Result<std::vector<kanhe::node::HeldChange>> changes =
                    kanhe::fail(kanhe::Errc::unavailable, "no state");
                ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                    changes = desk.decline(provider(), s, statement, approver, clock.now());
                });
                if (!changes) {
                    respond(answer(409, {{"error", {{"message", changes.error().detail}}}}));
                    return;
                }
                REQUIRE(kanhe::node::apply_held_changes(dir, *changes));
                respond(answer(200, {{"declined", true}}));
            }});
    }
};

/// A ledger whose owner Alice endorses records under a delegation that needs
/// 2 of Chan, Lee, and Ho to approve within 7 days (spec v0.20); each a user
/// of the console, with a passkey on the ledger and a key the console keeps;
/// the node's held statements as HeldAtNode keeps them.
struct ApprovalsWorld {
    struct Person {
        std::string name;
        kanhe::crypto::openssl::KeyPair key;
        kanhe::test::SoftPasskey passkey;
        protocol::Id id{};
        std::string token{};
    };

    kanhe::test::World ledger;
    TempDirectory dir;
    std::filesystem::path state = dir.path / "console";
    kanhe::ledger::SeededEntropy entropy{41};
    console::Sessions sessions{state, provider(), ledger.clock(), entropy};
    console::KeyStore keys{state};
    console::Console web{
        console::Services{state, &provider(), &ledger.clock(), &entropy, &sessions, &keys}};
    HeldAtNode held_at{ledger.ledger(), ledger.clock(), dir.path};
    Person alice{"Alice", kanhe::test::key("alice"), passkey(21), {}, {}};
    Person chan{"Chan Tai Man", kanhe::test::key("chan"), passkey(22), {}, {}};
    Person lee{"Lee Ka Yan", kanhe::test::key("lee"), passkey(23), {}, {}};
    Person ho{"Ho Wing", kanhe::test::key("ho"), passkey(24), {}, {}};
    protocol::Id record;
    protocol::Id delegation;
    std::string bob;
    std::string vera;

    ApprovalsWorld() {
        std::filesystem::create_directories(state);
        web.set_origins(console::loopback_origins(7470));
        web.set_ledger(&ledger.ledger());
        // As POST /v1/statements answers.
        web.set_submitter([this](kanhe::Bytes statement, bool, auto respond) {
            const auto registered = ledger.ledger().submit(statement);
            respond(registered
                        ? answer(201, {{"statement_id", hex(registered->statement_id)},
                                       {"index", registered->index}})
                        : answer(422, {{"error", {{"message", registered.error().detail}}}}));
        });
        held_at.serve(web);
        static_cast<void>(keys.initialize(entropy));
        keys.seal(std::string(console::root_key_name), ledger.org());
        console::People people;
        for (Person* p : {&alice, &chan, &lee, &ho}) {
            p->id = ledger.ok(ledger.org(), ledger.statement(ledger.org_id(), std::nullopt,
                                                             protocol::ActorRegisterBody{
                                                                 protocol::ActorKind::person,
                                                                 p->name, p->key.public_key(),
                                                                 std::nullopt, std::nullopt}));
            const protocol::PresenceCredential credential{
                p->passkey.rp_id, p->passkey.credential_id, p->passkey.public_key, "laptop"};
            ledger.ok(ledger.org(),
                      ledger.statement(ledger.org_id(), std::nullopt,
                                       protocol::ActorSetPresenceBody{p->id, {credential}}));
            std::string key_name = "person-" + p->name.substr(0, p->name.find(' '));
            std::ranges::transform(key_name, key_name.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            keys.seal(key_name, p->key);
            people.users.push_back({p->name,
                                    p == &alice ? console::Role::owner : console::Role::member,
                                    ledger.clock().now(),
                                    {credential},
                                    hex(p->id),
                                    key_name});
        }
        people.users.push_back({"Bob", console::Role::member, ledger.clock().now(), {}, {}, {}});
        people.users.push_back({"Vera", console::Role::viewer, ledger.clock().now(), {}, {}, {}});
        console::save_people(state, people);
        // Alice endorses and revokes in person, with 2 of the 3 approving.
        protocol::Scope scope;
        scope.statement_types = {protocol::StatementType::record_endorse,
                                 protocol::StatementType::record_revoke};
        scope.require_presence = true;
        protocol::ApprovalRule rule;
        rule.needed = 2;
        rule.approvers = {chan.id, lee.id, ho.id};
        std::ranges::sort(rule.approvers, {}, [](const protocol::Id& id) { return hex(id); });
        rule.within = 7 * 86'400'000;
        scope.approvals = rule;
        delegation = ledger.grant(ledger.org(), ledger.org_id(), std::nullopt, alice.id, scope);
        record = ledger.ok(ledger.org(),
                           ledger.statement(ledger.org_id(), std::nullopt,
                                            ledger.record_body(kanhe::test::document_type)));
        for (Person* p : {&alice, &chan, &lee, &ho}) {
            p->token = sessions.create(p->name);
        }
        bob = sessions.create("Bob");
        vera = sessions.create("Vera");
    }

    static std::string hex(const protocol::Id& id) { return kanhe::to_hex(id.bytes()); }

    static http::Response answer(int status, const nlohmann::json& value) {
        return HeldAtNode::answer(status, value);
    }

    http::Response send(std::string method, const std::string& path, const nlohmann::json& body,
                        const std::string& token) {
        auto r = request(std::move(method), path, "localhost:7470", "http://localhost:7470");
        r.headers.emplace_back("authorization", "Bearer " + token);
        const std::string text = body.dump();
        r.body.assign(text.begin(), text.end());
        return web.handle(r);
    }

    http::Response post(const std::string& path, const nlohmann::json& body,
                        const std::string& token) {
        return send("POST", path, body, token);
    }

    http::Response get(const std::string& path, const std::string& token) {
        auto r = request("GET", path, "localhost:7470");
        r.headers.emplace_back("authorization", "Bearer " + token);
        return web.handle(r);
    }

    /// Prepares an intent for `who`; the answer, which must be 200.
    nlohmann::json prepare(const nlohmann::json& intent, const Person& who) {
        const auto prepared = post("/console/api/prepare", intent, who.token);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        return json_of(prepared);
    }

    /// The tap confirming what `prepared` holds, with what goes along for
    /// approvers.
    http::Response confirm(const nlohmann::json& prepared, const Person& who,
                           const nlohmann::json& extra = nlohmann::json::object()) {
        const auto challenge =
            *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
        const auto proof = who.passkey.sign(provider(), challenge);
        nlohmann::json tap{{"prepared", prepared["prepared"]},
                           {"credential_id", kanhe::to_base64url(proof.credential_id)},
                           {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                           {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                           {"signature", kanhe::to_base64url(proof.signature)}};
        tap.update(extra);
        return post("/console/api/approve", tap, who.token);
    }

    /// The tap approving someone else's statement, `id`, as `prepared`
    /// holds it, with `with`'s passkey.
    http::Response give(const std::string& id, const nlohmann::json& prepared,
                        const kanhe::test::SoftPasskey& with, const std::string& token) {
        const auto challenge =
            *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
        const auto proof = with.sign(provider(), challenge);
        return post("/console/api/approvals/" + id + "/approve",
                    {{"prepared", prepared["prepared"]},
                     {"credential_id", kanhe::to_base64url(proof.credential_id)},
                     {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                     {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                     {"signature", kanhe::to_base64url(proof.signature)}},
                    token);
    }

    /// `who` approves `id` in person: prepared, then tapped.
    http::Response approve_as(const std::string& id, const Person& who) {
        const auto prepared =
            post("/console/api/approvals/" + id + "/prepare", nlohmann::json::object(), who.token);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        return give(id, json_of(prepared), who.passkey, who.token);
    }

    /// Alice's endorsement, sent for approval: its id.
    std::string endorse_for_approval(const std::string& role) {
        const auto prepared =
            prepare({{"action", "record.endorse"}, {"record", hex(record)}, {"role", role}}, alice);
        const auto sent = confirm(prepared, alice, {{"note", "for the audit"}});
        INFO(body(sent));
        REQUIRE(sent.status == 202);
        return json_of(sent)["id"].get<std::string>();
    }

    bool registered(const std::string& id) {
        return ledger.ledger().statement_index(*protocol::to_id(*kanhe::from_hex(id))).has_value();
    }
};

} // namespace

TEST_CASE("what someone may do: a delegation's approval rule, in words and in its scope",
          "[console][people][approvals]") {
    const auto a = *protocol::to_id(kanhe::Bytes(32, 0xaa));
    const auto b = *protocol::to_id(kanhe::Bytes(32, 0x0b));
    console::Permissions p;
    p.endorse = true;
    p.approvals = protocol::ApprovalRule{1, {a, b, a}, 7 * 86'400'000, false};
    const auto scope = console::scope_of(p);
    REQUIRE(scope.approvals);
    // As a scope encodes it: ascending, each once.
    CHECK(scope.approvals->approvers == std::vector<protocol::Id>{b, a});
    CHECK(console::permissions_of(scope).approvals == scope.approvals);
    const auto words = console::permissions_json(console::permissions_of(scope));
    CHECK(words["approvals"]["k"] == 1);
    CHECK(words["approvals"]["approvers"].size() == 2);
    CHECK(console::scope_json(scope)["approvals"]["within"] == 7 * 86'400'000);
    // From the page: refused when fewer people than must approve, or
    // outside 1 minute to 30 days.
    auto rule_of = [&](std::uint64_t k, const nlohmann::json& approvers, std::uint64_t within) {
        nlohmann::json may{{"endorse", true}};
        may["approvals"] = {{"k", k}, {"approvers", approvers}, {"within", within}};
        return console::parse_permissions(may);
    };
    const auto both = nlohmann::json::array({kanhe::to_hex(a.bytes()), kanhe::to_hex(b.bytes())});
    const auto one = nlohmann::json::array({kanhe::to_hex(a.bytes())});
    const auto read = rule_of(2, both, 86'400'000);
    REQUIRE(read);
    REQUIRE(read->approvals);
    CHECK(read->approvals->needed == 2);
    CHECK_FALSE(rule_of(3, one, 86'400'000));
    CHECK_FALSE(rule_of(1, one, 1000));
    CHECK_FALSE(rule_of(1, nlohmann::json::array({"xyz"}), 86'400'000));
    p.approvals->needed = 3;
    CHECK_THROWS_AS(console::scope_of(p), std::invalid_argument);
}

TEST_CASE("function limits survive reading, editing and signing a grant", "[console][people]") {
    using Json = nlohmann::json;
    auto read = [](const Json& functions) {
        return console::parse_permissions(
            {{"register", true}, {"act", true}, {"functions", functions}});
    };
    const auto limited = read(Json::array({"when.sync", "approve", "check"}));
    REQUIRE(limited);
    const auto scope = console::scope_of(*limited);
    const auto expected = Json::array({"approve", "check", "when.sync"});
    CHECK(console::scope_json(scope)["functions"] == expected);
    const auto words = console::permissions_json(console::permissions_of(scope));
    CHECK(words["functions"] == expected);
    const auto edited = console::parse_permissions(words);
    REQUIRE(edited);
    CHECK(console::scope_of(*edited).functions == scope.functions);
    const auto unrestricted = console::parse_permissions({{"act", true}});
    REQUIRE(unrestricted);
    CHECK_FALSE(console::scope_of(*unrestricted).functions);
    CHECK_FALSE(console::parse_permissions({{"endorse", true}, {"functions", expected}}));
    CHECK_FALSE(read(Json::array()));
    CHECK_FALSE(read(Json::array({"approve", "approve"})));
    CHECK_FALSE(read(Json::array({"invalid name"})));
    CHECK_FALSE(read(Json::array({"*"})));
    CHECK_FALSE(read(Json::array({""})));
    CHECK_FALSE(read(Json::array({std::string(65, 'x')})));
    CHECK_FALSE(read(Json::array({17})));
    CHECK_FALSE(read("approve"));
}

TEST_CASE("approvals: sent for approval, approved by two in person, then registered",
          "[console][approvals]") {
    ApprovalsWorld w;
    // Before the tap, the page is told who must approve it.
    const auto prepared = w.prepare(
        {{"action", "record.endorse"}, {"record", w.hex(w.record)}, {"role", "checked"}}, w.alice);
    const auto needs = prepared["summary"]["approvals"];
    CHECK(needs["needed"] == true);
    REQUIRE(needs["rules"].size() == 1);
    CHECK(needs["rules"][0]["source"] == "delegation");
    CHECK(needs["rules"][0]["k"] == 2);
    CHECK(needs["rules"][0]["approvers"].size() == 3);
    CHECK(needs["rules"][0]["missing"] == 2);
    CHECK(needs["rules"][0]["signer_counts"] == false);
    // Her tap sends it for approval: held, not registered.
    const auto sent = w.confirm(prepared, w.alice, {{"note", "for the audit"}});
    INFO(body(sent));
    REQUIRE(sent.status == 202);
    const std::string id = json_of(sent)["id"].get<std::string>();
    CHECK(json_of(sent)["note"] == "for the audit");
    CHECK(json_of(sent)["missing"] == nlohmann::json::array({2}));
    CHECK_FALSE(w.registered(id));

    // Alice sees it sent; Chan sees it waiting; Home counts both.
    const auto mine = json_of(w.get("/console/api/approvals", w.alice.token));
    REQUIRE(mine["sent"].size() == 1);
    CHECK(json_of(w.get("/console/api/approvals?open=1", w.alice.token))["sent"] == mine["sent"]);
    CHECK(mine["sent"][0]["id"] == id);
    CHECK(mine["waiting"].empty());
    const auto chans = json_of(w.get("/console/api/approvals", w.chan.token));
    REQUIRE(chans["waiting"].size() == 1);
    CHECK(chans["waiting"][0]["signer"]["name"] == "Alice");
    CHECK(chans["sent"].empty());
    CHECK(json_of(w.get("/console/api/home", w.chan.token))["approvals"]["waiting"] == 1);
    CHECK(json_of(w.get("/console/api/home", w.alice.token))["approvals"]["sent"] == 1);
    CHECK(json_of(w.get("/console/api/approvals", w.bob))["waiting"].empty());
    CHECK(w.get("/console/api/approvals", "khs_nobody").status == 401);

    // Its bytes, for the page: the id recomputed from them is its id.
    const auto view = json_of(w.get("/console/api/approvals/" + id, w.chan.token));
    CHECK(view["may_approve"] == true);
    CHECK(view["summary"]["type"] == "record-endorse");
    CHECK(view["summary"]["role"] == "checked");
    const auto parsed = protocol::parse_statement(
        provider(), *kanhe::from_base64url(view["statement"].get<std::string>()),
        kanhe::crypto::HashAlg::sha256);
    REQUIRE(parsed);
    CHECK(w.hex(parsed->id) == id);
    // Alice signed it: hers to withdraw, not to approve.
    const auto own = json_of(w.get("/console/api/approvals/" + id, w.alice.token));
    CHECK(own["may_approve"] == false);
    CHECK(own["may_withdraw"] == true);
    CHECK(w.get("/console/api/approvals/" + std::string(64, '0'), w.chan.token).status == 404);
    CHECK(w.get("/console/api/approvals/xyz", w.chan.token).status == 400);

    // Who may not prepare an approval: its signer, a viewer, someone who
    // acts as no one; and none for a statement not held.
    const std::string prepare = "/console/api/approvals/" + id + "/prepare";
    CHECK(w.post(prepare, nlohmann::json::object(), w.alice.token).status == 409);
    CHECK(w.post(prepare, nlohmann::json::object(), w.vera).status == 403);
    CHECK(w.post(prepare, nlohmann::json::object(), w.bob).status == 409);
    CHECK(w.post("/console/api/approvals/" + std::string(64, '0') + "/prepare",
                 nlohmann::json::object(), w.chan.token)
              .status == 404);

    // The approval's challenge is its own, over exactly this statement.
    const auto chan_prepared = json_of(w.post(prepare, nlohmann::json::object(), w.chan.token));
    const auto payload = protocol::decode_approval_payload(
        *kanhe::from_base64url(chan_prepared["payload"].get<std::string>()));
    REQUIRE(payload);
    CHECK(payload->approver == w.chan.id);
    CHECK(w.hex(payload->statement) == id);
    CHECK_FALSE(payload->presence);
    const auto kid =
        protocol::key_id(provider(), kanhe::crypto::HashAlg::sha256, w.chan.key.public_key());
    REQUIRE(kid);
    CHECK(
        protocol::approval_challenge(provider(), kanhe::crypto::HashAlg::sha256, *payload, *kid) ==
        *kanhe::from_base64url(chan_prepared["public_key"]["challenge"].get<std::string>()));
    CHECK(chan_prepared["public_key"]["userVerification"] == "required");
    // Another's passkey does not approve it; a prepared approval is taken
    // once.
    CHECK(w.give(id, chan_prepared, w.lee.passkey, w.chan.token).status == 403);
    CHECK(w.give(id, chan_prepared, w.chan.passkey, w.chan.token).status == 404);
    // A passkey that did not verify the person does not either.
    auto unverified = w.chan.passkey;
    unverified.flags = 0x01;
    CHECK(w.give(id, json_of(w.post(prepare, nlohmann::json::object(), w.chan.token)), unverified,
                 w.chan.token)
              .status == 403);

    // Chan approves in person: one more is needed. Once is enough.
    const auto first = w.approve_as(id, w.chan);
    INFO(body(first));
    REQUIRE(first.status == 202);
    CHECK(json_of(first)["missing"] == nlohmann::json::array({1}));
    REQUIRE(json_of(first)["approvals"].size() == 1);
    CHECK(json_of(first)["approvals"][0]["presence"] == "passkey");
    CHECK(json_of(first)["approvals"][0]["user_verified"] == true);
    CHECK(w.post(prepare, nlohmann::json::object(), w.chan.token).status == 409);
    CHECK(json_of(w.get("/console/api/approvals", w.chan.token))["waiting"].empty());

    // Lee declines: a hint for Alice, nothing on the ledger.
    CHECK(w.post("/console/api/approvals/" + id + "/decline", nlohmann::json::object(), w.lee.token)
              .status == 200);
    const auto declined = json_of(w.get("/console/api/approvals/" + id, w.alice.token));
    REQUIRE(declined["held"]["declines"].size() == 1);
    CHECK(declined["held"]["declines"][0]["approver"]["name"] == "Lee Ka Yan");
    CHECK(w.post("/console/api/approvals/" + id + "/decline", nlohmann::json::object(), w.bob)
              .status == 409);

    // Ho approves: registered, with both approvals in its log entry.
    const auto done = w.approve_as(id, w.ho);
    INFO(body(done));
    REQUIRE(done.status == 201);
    CHECK(json_of(done)["statement_id"] == id);
    CHECK(w.registered(id));
    const auto index = json_of(done)["index"].get<std::uint64_t>();
    const auto entry = protocol::decode_log_entry(*w.ledger.ledger().entry(index));
    REQUIRE(entry);
    CHECK(entry->approvals.size() == 2);
    const protocol::RecordState* r = w.ledger.ledger().state().record(w.record);
    REQUIRE(r->endorsements.size() == 1);
    CHECK(r->endorsements[0].role == "checked");
    // What became of it, in Alice's list.
    const auto after = json_of(w.get("/console/api/approvals", w.alice.token));
    REQUIRE(after["sent"].size() == 1);
    CHECK(after["sent"][0]["state"] == "registered");
    CHECK(json_of(w.get("/console/api/approvals?open=1", w.alice.token))["sent"].empty());
    CHECK(json_of(w.get("/console/api/home", w.alice.token))["approvals"]["sent"] == 0);
}

TEST_CASE("approvals: withdrawn by whoever sent it, and refused when locked",
          "[console][approvals]") {
    ApprovalsWorld w;
    const std::string id = w.endorse_for_approval("reviewed");
    auto withdraw = [&](const std::string& token) {
        return w.send("DELETE", "/console/api/approvals/" + id, nlohmann::json::object(), token);
    };
    // Not Chan's to withdraw, nor a viewer's.
    CHECK(withdraw(w.chan.token).status == 403);
    CHECK(withdraw(w.vera).status == 403);
    // From another site's page: refused before anything.
    auto foreign = request("DELETE", "/console/api/approvals/" + id, "localhost:7470",
                           "https://attacker.example");
    foreign.headers.emplace_back("authorization", "Bearer " + w.alice.token);
    CHECK(w.web.handle(foreign).status == 403);
    // Locked, the console approves nothing.
    w.keys.lock();
    CHECK(
        w.post("/console/api/approvals/" + id + "/prepare", nlohmann::json::object(), w.chan.token)
            .status == 423);
    // Alice withdraws it: held no more, and listed as withdrawn.
    REQUIRE(withdraw(w.alice.token).status == 200);
    CHECK(withdraw(w.alice.token).status == 404);
    const auto mine = json_of(w.get("/console/api/approvals", w.alice.token));
    REQUIRE(mine["sent"].size() == 1);
    CHECK(mine["sent"][0]["state"] == "withdrawn");
    CHECK(json_of(w.get("/console/api/approvals", w.chan.token))["waiting"].empty());
    CHECK_FALSE(w.registered(id));
}

TEST_CASE("guardians: set by an owner, approved by the new guardians, then in effect",
          "[console][approvals][guardians]") {
    ApprovalsWorld w;
    const auto hex = [&](const protocol::Id& id) {
        return w.hex(id);
    };
    const auto three = nlohmann::json::array({hex(w.chan.id), hex(w.lee.id), hex(w.ho.id)});
    // Only an owner sets them.
    CHECK(w.post("/console/api/prepare",
                 {{"action", "guardians.set"}, {"k", 2}, {"guardians", three}, {"within_days", 7}},
                 w.chan.token)
              .status == 403);
    // No guardian to spare: refused unless the owner accepts it; a guardian
    // who is not a person; too few.
    CHECK(w.post("/console/api/prepare",
                 {{"action", "guardians.set"}, {"k", 3}, {"guardians", three}, {"within_days", 7}},
                 w.alice.token)
              .status == 409);
    CHECK(w.post("/console/api/prepare",
                 {{"action", "guardians.set"},
                  {"k", 1},
                  {"guardians", nlohmann::json::array({hex(w.chan.id), hex(w.ledger.org_id())})},
                  {"within_days", 7}},
                 w.alice.token)
              .status == 409);
    CHECK(w.post("/console/api/prepare",
                 {{"action", "guardians.set"}, {"k", 4}, {"guardians", three}, {"within_days", 7}},
                 w.alice.token)
              .status == 400);
    CHECK(w.post("/console/api/prepare",
                 {{"action", "guardians.set"}, {"k", 2}, {"guardians", three}, {"within_days", 31}},
                 w.alice.token)
              .status == 400);
    CHECK(w.post("/console/api/prepare", {{"action", "guardians.remove"}}, w.alice.token).status ==
          409);

    // 2 of 3, guarding everything: the organization's statement, which the
    // new guardians approve before it takes effect.
    const auto prepared = w.prepare(
        {{"action", "guardians.set"}, {"k", 2}, {"guardians", three}, {"within_days", 7}}, w.alice);
    const auto summary = prepared["summary"];
    CHECK(summary["type"] == "ledger-set-guardians");
    CHECK(summary["by_organization"] == true);
    CHECK(summary["guardians"]["k"] == 2);
    CHECK(summary["guarded"].is_null());
    REQUIRE(summary["approvals"]["rules"].size() == 1);
    CHECK(summary["approvals"]["rules"][0]["source"] == "new_guardians");
    CHECK(summary["approvals"]["needed"] == true);
    const auto sent = w.confirm(prepared, w.alice);
    INFO(body(sent));
    REQUIRE(sent.status == 202);
    const std::string id = json_of(sent)["id"].get<std::string>();
    auto shown = json_of(w.get("/console/api/guardians", w.alice.token));
    CHECK(shown["in_effect"].is_null());
    REQUIRE(shown["waiting"].size() == 1);
    CHECK(shown["may_change"] == true);
    CHECK(shown["organization_work"].size() == 6);
    CHECK(json_of(w.get("/console/api/guardians", w.chan.token))["may_change"] == false);
    // An owner sees the organization's statement among what was sent.
    CHECK(json_of(w.get("/console/api/approvals", w.alice.token))["sent"].size() == 1);

    REQUIRE(w.approve_as(id, w.chan).status == 202);
    const auto done = w.approve_as(id, w.lee);
    INFO(body(done));
    REQUIRE(done.status == 201);
    shown = json_of(w.get("/console/api/guardians", w.alice.token));
    REQUIRE(shown["in_effect"].is_object());
    CHECK(shown["in_effect"]["k"] == 2);
    CHECK(shown["in_effect"]["guardians"].size() == 3);
    CHECK(shown["in_effect"]["guarded"].is_null());
    CHECK(shown["history"].size() == 1);
    // Each guardian's People row says so.
    const auto people = json_of(w.get("/console/api/people", w.alice.token));
    for (const auto& u : people["users"]) {
        CHECK(u["guardian"] == (u["name"] != "Alice" && u["actor"].is_string()));
    }

    // Their removal now needs the guardians in effect.
    const auto removal = w.prepare({{"action", "guardians.remove"}}, w.alice);
    REQUIRE(removal["summary"]["approvals"]["rules"].size() == 1);
    CHECK(removal["summary"]["approvals"]["rules"][0]["source"] == "guardians");
    // Day-to-day work goes on: Alice's endorsement under her own
    // delegation waits for her approvers only, not the guardians.
    const auto endorsing = w.prepare(
        {{"action", "record.endorse"}, {"record", w.hex(w.record)}, {"role", "seen"}}, w.alice);
    REQUIRE(endorsing["summary"]["approvals"]["rules"].size() == 1);
    CHECK(endorsing["summary"]["approvals"]["rules"][0]["source"] == "delegation");
}

namespace {

using Encoding = kanhe::protocol::ProvableEncoding;

/// A staff record's kind (spec v0.22): a name, and a birth date and a
/// monthly salary that can be proven later without being shown.
const nlohmann::json staff_kind{
    {"sheet", 1},
    {"kind", "document"},
    {"type", "example.org.staff/1"},
    {"name", "Staff"},
    {"fields",
     {{{"name", "name"}, {"required", true}},
      {{"name", "born"}, {"type", "date"}, {"provable", "date"}},
      {{"name", "salary"}, {"type", "number"}, {"provable", "money:HKD:2"}}}},
    {"files", "none"}};

/// The staff record of the examples: born on 2001-04-02 (day 11414), paid
/// HKD 32,000.50 a month.
const nlohmann::json staff_values{
    {"name", "Chan Tai Man"}, {"born", "2001-04-02"}, {"salary", "32000.50"}};

/// Registers a staff record from the console, its kind defined first.
std::string register_staff(FirstRunWorld& f, const std::string& token) {
    REQUIRE(f.w.post_as("/console/api/kinds", staff_kind, token).status == 200);
    const auto prepared = f.w.post_as(
        "/console/api/prepare",
        {{"action", "record.register"}, {"kind", "example.org.staff/1"}, {"fields", staff_values}},
        token);
    REQUIRE(prepared.status == 200);
    const auto approved = approve(f.w, token, json_of(prepared), f.alice);
    REQUIRE(approved.status == 201);
    return json_of(approved)["statement_id"].get<std::string>();
}

/// A record's openings, as the page asks for them.
http::Response openings_of(ConsoleWorld& w, const std::string& token, const std::string& record,
                           const nlohmann::json& body = nlohmann::json::object()) {
    return w.post_as("/console/api/records/" + record + "/openings", body, token);
}

/// Proves through the asynchronous handle, waiting for the answer, which
/// comes from another thread: a proof is made off the ledger's writer.
http::Response prove(ConsoleWorld& w, const std::string& token, const nlohmann::json& body) {
    auto r = request("POST", "/console/api/prove", "localhost:7470", w.origin);
    r.headers.emplace_back("authorization", "Bearer " + token);
    const std::string text = body.dump();
    r.body.assign(text.begin(), text.end());
    auto answered = std::make_shared<std::promise<http::Response>>();
    auto future = answered->get_future();
    w.web.handle(r,
                 [answered](http::Response response) { answered->set_value(std::move(response)); });
    REQUIRE(future.wait_for(std::chrono::seconds(120)) == std::future_status::ready);
    return future.get();
}

std::string error_code(const http::Response& r) {
    const auto answer = json_of(r);
    return answer.contains("error") ? answer["error"].value("code", std::string()) : std::string();
}

} // namespace

TEST_CASE("a kind's provable fields: private numbers and dates, as the command line writes them",
          "[console][kinds][ranges]") {
    const console::Kind kind = console::parse_kind(staff_kind);
    REQUIRE(kind.fields.size() == 3);
    CHECK_FALSE(kind.fields[0].provable);
    REQUIRE(kind.fields[1].provable);
    CHECK(kind.fields[1].provable->type == Encoding::Type::date);
    REQUIRE(kind.fields[2].provable);
    CHECK(*kind.fields[2].provable == Encoding{Encoding::Type::money, 2, "HKD"});
    const auto written = console::kind_json(kind);
    CHECK_FALSE(written["fields"][0].contains("provable"));
    CHECK(written["fields"][1]["provable"] == "date");
    CHECK(written["fields"][2]["provable"] == "money:HKD:2");
    CHECK(console::parse_kind(written).fields[2].provable == kind.fields[2].provable);

    auto with = [&](nlohmann::json field) {
        nlohmann::json sheet = staff_kind;
        sheet["fields"][2] = std::move(field);
        return sheet;
    };
    const auto score = console::parse_kind(
        with({{"name", "score"}, {"type", "number"}, {"provable", "number:1"}}));
    CHECK(*score.fields[2].provable == Encoding{Encoding::Type::number, 1, ""});
    CHECK(console::parse_kind(with({{"name", "n"}, {"type", "number"}, {"provable", "number"}}))
              .fields[2]
              .provable->scale == 0);
    // A text, or a public value, is never provable; the encoding is the
    // field's type's, its parameters in range.
    for (const nlohmann::json& refused : {
             nlohmann::json{{"name", "s"}, {"provable", "number"}},
             nlohmann::json{{"name", "s"}, {"type", "yes-no"}, {"provable", "number"}},
             nlohmann::json{
                 {"name", "s"}, {"type", "number"}, {"private", false}, {"provable", "number"}},
             nlohmann::json{{"name", "s"}, {"type", "number"}, {"provable", "date"}},
             nlohmann::json{{"name", "s"}, {"type", "date"}, {"provable", "number"}},
             nlohmann::json{{"name", "s"}, {"type", "number"}, {"provable", "money:hkd:2"}},
             nlohmann::json{{"name", "s"}, {"type", "number"}, {"provable", "money:HKD:5"}},
             nlohmann::json{{"name", "s"}, {"type", "number"}, {"provable", "number:19"}},
             nlohmann::json{{"name", "s"}, {"type", "number"}, {"provable", true}},
         }) {
        INFO(refused.dump());
        CHECK_THROWS_AS(console::parse_kind(with(refused)), std::invalid_argument);
    }
}

TEST_CASE("a document's provable values: committed apart when registered, as the page checks",
          "[console][documents][ranges]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    REQUIRE(f.w.post_as("/console/api/kinds", staff_kind, owner).status == 200);
    auto prepare = [&](nlohmann::json fields) {
        return f.w.post_as("/console/api/prepare",
                           {{"action", "record.register"},
                            {"kind", "example.org.staff/1"},
                            {"fields", std::move(fields)}},
                           owner);
    };
    // A value its encoding cannot read: an amount with more decimals than
    // its currency's places, a date that is none.
    CHECK(prepare({{"name", "A"}, {"salary", "32000.505"}}).status == 400);
    CHECK(prepare({{"name", "A"}, {"born", "2001-02-30"}}).status == 400);

    const auto answer = prepare(staff_values);
    REQUIRE(answer.status == 200);
    const auto prepared = json_of(answer);
    const auto& summary = prepared["summary"];
    REQUIRE(summary["provable"].size() == 2);
    CHECK(summary["provable"][0] ==
          nlohmann::json{
              {"field", "born"},
              {"encoding", {{"type", "date"}, {"scale", nullptr}, {"currency", nullptr}}}});
    CHECK(summary["provable"][1] ==
          nlohmann::json{{"field", "salary"},
                         {"encoding", {{"type", "money"}, {"scale", 2}, {"currency", "HKD"}}}});
    REQUIRE(summary["openings"].size() == 2);
    CHECK(summary["openings"][0]["x"] == "11414");
    CHECK(summary["openings"][1]["x"] == "3200050");
    // The bytes the passkey signs commit to each value with its opening, as
    // the page computes it, with a salt of its own.
    const auto payload = kanhe::protocol::decode_payload(
        *kanhe::from_base64url(prepared["payload"].get<std::string>()));
    REQUIRE(payload);
    const auto& body = std::get<kanhe::protocol::RecordRegisterBody>(payload->body);
    REQUIRE(body.provable.size() == 2);
    for (std::size_t i = 0; i < body.provable.size(); ++i) {
        const auto& opening = summary["openings"][i];
        const auto salt = *kanhe::from_base64url(opening["salt"].get<std::string>());
        CHECK(salt.size() == 32);
        CHECK(body.provable[i].name == opening["field"].get<std::string>());
        CHECK(*kanhe::protocol::range_commitment(provider(), salt,
                                                 std::stoll(opening["x"].get<std::string>())) ==
              body.provable[i].commitment);
        for (const auto& field : summary["fields"]) {
            if (field["name"] == opening["field"]) {
                CHECK(field["salt"] != opening["salt"]);
            }
        }
    }
    const auto approved = approve(f.w, owner, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const std::string record = json_of(approved)["statement_id"].get<std::string>();
    const auto id = *kanhe::protocol::to_id(*kanhe::from_hex(record));
    // On the ledger, the commitments; in the vault, the openings.
    CHECK(kanhe::client::registration_of(served.session, id).provable == body.provable);
    const auto vault = kanhe::client::read_vault(served.session, id, f.w.keys.open_vault_key());
    REQUIRE(vault.openings.size() == 2);
    CHECK(vault.openings[0].name == "born");
    CHECK(vault.openings[0].x == 11414);
    CHECK(vault.openings[1].x == 3200050);
    // A value left out is not provable: only those given are.
    const auto partly = prepare({{"name", "B"}, {"born", "1999-12-31"}});
    REQUIRE(partly.status == 200);
    CHECK(json_of(partly)["summary"]["provable"].size() == 1);

    // Its page names them to everyone, as the ledger does; who may prove
    // them, and who may hand them out.
    const std::string path = "/console/api/records/" + record;
    const auto page = json_of(f.w.get(path, owner));
    REQUIRE(page["provable"].size() == 2);
    CHECK(page["provable"][1]["field"] == "salary");
    CHECK(page["may_prove"] == kanhe::client::range_proofs_built());
    CHECK(page["may_hand_out"] == true);
    const std::string admin = f.w.session_for("Ada", console::Role::admin);
    CHECK(json_of(f.w.get(path, admin))["may_hand_out"] == true);
    for (const auto role : {console::Role::member, console::Role::viewer}) {
        const auto seen = json_of(
            f.w.get(path, f.w.session_for(role == console::Role::member ? "Mia" : "Vera", role)));
        CHECK(seen["provable"].size() == 2);
        CHECK(seen["may_prove"] == false);
        CHECK(seen["may_hand_out"] == false);
    }
}

TEST_CASE("a document's openings go to its holder, from an owner or an admin only",
          "[console][ranges]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string record = register_staff(f, owner);

    const auto all = openings_of(f.w, owner, record);
    REQUIRE(all.status == 200);
    CHECK(header(all, "Content-Disposition") ==
          "attachment; filename*=UTF-8''openings-" + record.substr(0, 12) + ".kanheopenings");
    const auto file = kanhe::protocol::decode_range_openings(all.body);
    REQUIRE(file);
    CHECK(file->ledger == served.session.state().ledger_id());
    CHECK(kanhe::to_hex(file->record.bytes()) == record);
    REQUIRE(file->openings.size() == 2);
    CHECK(file->openings[0].name == "born");
    CHECK(file->openings[0].x == 11414);
    CHECK(file->openings[1].name == "salary");
    CHECK(file->openings[1].x == 3200050);
    // Only those named; never a field that is not provable.
    const auto born = openings_of(f.w, owner, record, {{"fields", {"born"}}});
    REQUIRE(born.status == 200);
    CHECK(kanhe::protocol::decode_range_openings(born.body)->openings.size() == 1);
    CHECK(openings_of(f.w, owner, record, {{"fields", {"name"}}}).status == 400);
    CHECK(openings_of(f.w, owner, record, {{"fields", {"born", "born"}}}).status == 400);
    CHECK(openings_of(f.w, owner, record, {{"fields", "born"}}).status == 400);
    // An admin may hand them out; a member or a viewer may not.
    CHECK(openings_of(f.w, f.w.session_for("Ada", console::Role::admin), record).status == 200);
    CHECK(openings_of(f.w, f.w.session_for("Mia", console::Role::member), record).status == 403);
    CHECK(openings_of(f.w, f.w.session_for("Vera", console::Role::viewer), record).status == 403);
    std::vector<std::string> actions;
    for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
        actions.push_back(a.action);
    }
    CHECK(std::ranges::count(actions, std::string("record.openings")) == 3);
    // A document without provable values; none on this ledger; not POST.
    const auto photo = kanhe::to_hex(register_photo(f, owner, "the photo itself").bytes());
    const auto none = openings_of(f.w, owner, photo);
    CHECK(none.status == 409);
    CHECK(error_code(none) == "no_provable");
    CHECK(openings_of(f.w, owner, std::string(64, '0')).status == 404);
    CHECK(f.w.get("/console/api/records/" + record + "/openings", owner).status == 405);
    // Locked: the vault cannot be opened.
    f.w.keys.lock();
    CHECK(openings_of(f.w, owner, record).status == 423);
}

TEST_CASE("proving from the console that values lie within bounds, without showing them",
          "[console][ranges]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string record = register_staff(f, owner);
    const nlohmann::json both{{"record", record},
                              {"ranges",
                               {{{"field", "born"}, {"at_most", "2008-11-21"}},
                                {{"field", "salary"}, {"at_least", "HKD 30,000.00"}}}},
                              {"context", "c0ffee"}};
    if (!kanhe::client::range_proofs_built()) {
        const auto unbuilt = prove(f.w, owner, both);
        CHECK(unbuilt.status == 501);
        CHECK(error_code(unbuilt) == "unsupported");
        return;
    }
    const auto made = prove(f.w, owner, both);
    INFO(body(made));
    REQUIRE(made.status == 200);
    const auto answer = json_of(made);
    CHECK(answer["name"] == "proof-" + record.substr(0, 12) + ".cbor");
    REQUIRE(answer["range_proofs"].size() == 2);
    CHECK(answer["range_proofs"][0]["text"] == "born is at most 2008-11-21");
    CHECK(answer["range_proofs"][0]["status"] == "verified");
    CHECK(answer["range_proofs"][0]["context"] == "c0ffee");
    CHECK(answer["range_proofs"][1]["text"] == "salary is at least HKD 30,000.00");
    CHECK(answer["provable"].size() == 2);
    // The file verifies anywhere, with the relying party's challenge, and
    // discloses neither value.
    const auto bundle = *kanhe::from_base64url(answer["file"].get<std::string>());
    CHECK(answer["size"] == bundle.size());
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    options.range_verifier = kanhe::client::range_verifier();
    options.range_context = kanhe::Bytes{0xc0, 0xff, 0xee};
    const auto report = kanhe::ledger::verify_bundle(provider(), bundle, options);
    INFO((report ? std::string() : std::string(report.error().detail)));
    REQUIRE(report);
    REQUIRE(report->range_proofs.size() == 2);
    CHECK(report->range_proofs[0].verified);
    CHECK(report->range_proofs[1].verified);
    CHECK(report->disclosed_fields.empty());
    const std::string bytes(bundle.begin(), bundle.end());
    CHECK(bytes.find("2001-04-02") == std::string::npos);
    CHECK(bytes.find("Chan Tai Man") == std::string::npos);
    // Another relying party's challenge is not this one's.
    options.range_context = kanhe::Bytes{0x01};
    CHECK_FALSE(kanhe::ledger::verify_bundle(provider(), bundle, options));

    // Between two bounds, with no challenge; an admin may prove too.
    const auto between =
        prove(f.w, f.w.session_for("Ada", console::Role::admin),
              {{"record", record},
               {"ranges", {{{"field", "salary"}, {"at_least", "30000"}, {"at_most", "40000"}}}},
               {"context", ""}});
    INFO(body(between));
    REQUIRE(between.status == 200);
    CHECK(json_of(between)["range_proofs"][0]["text"] ==
          "salary is between HKD 30,000.00 and HKD 40,000.00");
    CHECK(json_of(between)["range_proofs"][0]["context"].is_null());
    std::vector<std::string> actions;
    for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
        actions.push_back(a.action);
    }
    CHECK(std::ranges::count(actions, std::string("evidence.prove")) == 2);

    // Refused: a value outside the bounds, bounds that do not read, a field
    // that is not provable, a bad challenge.
    auto one = [&](nlohmann::json range, nlohmann::json context = nullptr) {
        return prove(f.w, owner,
                     {{"record", record},
                      {"ranges", nlohmann::json::array({std::move(range)})},
                      {"context", std::move(context)}});
    };
    const auto outside = one({{"field", "born"}, {"at_least", "2010-01-01"}});
    CHECK(outside.status == 422);
    CHECK(error_code(outside) == "not_within");
    CHECK(error_code(one({{"field", "salary"}, {"at_most", "30000"}})) == "not_within");
    CHECK(error_code(one({{"field", "salary"}, {"at_least", "30000.505"}})) == "bad_bounds");
    CHECK(error_code(one({{"field", "salary"}, {"at_least", "USD 30,000.00"}})) == "bad_bounds");
    CHECK(error_code(one({{"field", "salary"}, {"at_least", "40000"}, {"at_most", "30000"}})) ==
          "bad_bounds");
    CHECK(error_code(one({{"field", "born"}, {"at_most", "2008-02-30"}})) == "bad_bounds");
    CHECK(error_code(one({{"field", "born"}, {"at_least", " "}})) == "bad_bounds");
    CHECK(one({{"field", "name"}, {"at_least", "A"}}).status == 400);
    CHECK(error_code(one({{"field", "born"}, {"at_most", "2008-11-21"}}, "xyz")) ==
          "bad_challenge");
    CHECK(error_code(one({{"field", "born"}, {"at_most", "2008-11-21"}}, std::string(130, 'a'))) ==
          "bad_challenge");
    CHECK(prove(f.w, owner,
                {{"record", record},
                 {"ranges",
                  {{{"field", "born"}, {"at_most", "2008-11-21"}},
                   {{"field", "born"}, {"at_least", "1990-01-01"}}}}})
              .status == 400);
    CHECK(prove(f.w, owner, {{"record", record}, {"ranges", nlohmann::json::array()}}).status ==
          400);
    // Who may: those who may read its private data.
    const nlohmann::json asked{{"record", record},
                               {"ranges", {{{"field", "born"}, {"at_most", "2008-11-21"}}}}};
    CHECK(prove(f.w, f.w.session_for("Vera", console::Role::viewer), asked).status == 403);
    CHECK(prove(f.w, f.w.session_for("Mia", console::Role::member), asked).status == 403);
    // A document without provable values; none on this ledger; locked.
    const auto photo = kanhe::to_hex(register_photo(f, owner, "the photo itself").bytes());
    const auto none =
        prove(f.w, owner,
              {{"record", photo}, {"ranges", {{{"field", "taken"}, {"at_most", "2027-01-01"}}}}});
    CHECK(none.status == 409);
    CHECK(error_code(none) == "no_provable");
    nlohmann::json nowhere = asked;
    nowhere["record"] = std::string(64, '0');
    CHECK(prove(f.w, owner, nowhere).status == 404);
    f.w.keys.lock();
    CHECK(prove(f.w, owner, asked).status == 423);
}

TEST_CASE("a renewed proof file keeps its range proofs, checked again",
          "[console][ranges][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string record = register_staff(f, owner);
    if (!kanhe::client::range_proofs_built()) {
        SUCCEED("built without range proofs");
        return;
    }
    const auto made =
        prove(f.w, owner,
              {{"record", record}, {"ranges", {{{"field", "born"}, {"at_most", "2008-11-21"}}}}});
    REQUIRE(made.status == 200);
    const auto proved = *kanhe::from_base64url(json_of(made)["file"].get<std::string>());
    // A newer checkpoint, cosigned by a witness.
    static_cast<void>(register_photo(f, owner, "the photo itself"));
    REQUIRE(served.session.ledger().checkpoint(f.w.keys.open("log")));
    TempDirectory archive;
    auto witness_key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519);
    REQUIRE(witness_key);
    kanhe::Bytes genesis;
    REQUIRE(served.session.ledger().visit_entry(
        0, [&](kanhe::ByteView e) { genesis.assign(e.begin(), e.end()); }));
    const auto ledger_id = served.session.state().ledger_id();
    kanhe::client::add_witnessed(archive.path,
                                 kanhe::client::state_from_genesis(genesis, "archive", ledger_id));
    const auto cosign = served.session.ledger().cosign_request(0);
    REQUIRE(cosign);
    const auto cosignature = kanhe::client::witness_cosign(
        archive.path, *witness_key, *kanhe::protocol::encode_cosign_request(*cosign),
        f.w.clock.now());
    REQUIRE(cosignature);
    REQUIRE(served.session.ledger().add_cosignature(*cosignature, witness_key->public_key()));

    const auto uploaded =
        upload(f.w, owner, "proof.cbor", std::string(proved.begin(), proved.end()));
    REQUIRE(uploaded.status == 200);
    const auto renewed = f.w.post_as("/console/api/long-term/renew",
                                     {{"upload", json_of(uploaded)["upload"]}}, owner);
    INFO(body(renewed));
    REQUIRE(renewed.status == 200);
    const auto answer = json_of(renewed);
    REQUIRE(answer["range_proofs"].size() == 1);
    CHECK(answer["range_proofs"][0]["text"] == "born is at most 2008-11-21");
    CHECK(answer["range_proofs"][0]["status"] == "verified");
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = ledger_id;
    options.range_verifier = kanhe::client::range_verifier();
    const auto report = kanhe::ledger::verify_bundle(
        provider(), *kanhe::from_base64url(answer["file"].get<std::string>()), options);
    REQUIRE(report);
    REQUIRE(report->range_proofs.size() == 1);
    CHECK(report->range_proofs[0].verified);
}

namespace {

/// An archive's server as far as the console asks it: GET
/// /a/LEDGER/v1/checkpoint, answered as the test says.
class StubArchive final : public kanhe::node::Application {
public:
    void handle(http::Request request, std::string, Respond respond) override {
        http::Response r;
        {
            const std::lock_guard lock(mutex_);
            asked_.push_back(request.path);
            r = answer_;
        }
        respond(std::move(r));
    }
    void answer(int status, kanhe::Bytes body) {
        const std::lock_guard lock(mutex_);
        answer_ = {};
        answer_.status = status;
        answer_.content_type = "application/cose";
        answer_.body = std::move(body);
    }
    void redirect(int status, std::string location) {
        const std::lock_guard lock(mutex_);
        answer_ = {};
        answer_.status = status;
        answer_.headers.emplace_back("Location", std::move(location));
    }
    std::vector<std::string> asked() {
        const std::lock_guard lock(mutex_);
        return asked_;
    }

private:
    std::mutex mutex_;
    std::vector<std::string> asked_;
    http::Response answer_;
};

/// A server on 127.0.0.1, on a thread of its own until destroyed.
class ArchiveServer {
public:
    explicit ArchiveServer(kanhe::node::Application& app) : server_(app, options()) {
        REQUIRE(server_.listen());
        thread_ = std::thread([this] { server_.run(); });
    }
    ArchiveServer(const ArchiveServer&) = delete;
    ArchiveServer& operator=(const ArchiveServer&) = delete;
    ~ArchiveServer() {
        server_.stop();
        thread_.join();
    }
    [[nodiscard]] std::string url() const {
        return "http://127.0.0.1:" + std::to_string(server_.port());
    }

private:
    static kanhe::node::ServerOptions options() {
        kanhe::node::ServerOptions o;
        o.host = "127.0.0.1";
        o.port = 0;
        o.threads = 1;
        o.request_timeout = std::chrono::seconds(10);
        return o;
    }
    kanhe::node::Server server_;
    std::thread thread_;
};

} // namespace

TEST_CASE("the archives that keep this ledger: added once one answers a checkpoint it made",
          "[console][archives]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string admin = f.w.session_for("Ada", console::Role::admin);
    const std::string member = f.w.session_for("Mia", console::Role::member);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto log = f.w.keys.open("log");
    REQUIRE(served.session.ledger().checkpoint(log));
    const auto mine = served.session.ledger().latest_checkpoint();
    REQUIRE(mine);
    const auto ledger_id = served.session.state().ledger_id();
    const std::string hex = kanhe::to_hex(ledger_id.bytes());
    StubArchive stub;
    ArchiveServer archive(stub);
    const std::string at = archive.url() + "/a/" + hex;
    auto listed = [&] {
        return json_of(f.w.get("/console/api/archives", owner));
    };
    auto refused = [&](const nlohmann::json& request, int status, const std::string& code) {
        const auto r = f.w.post_as("/console/api/archives", request, admin);
        INFO(body(r));
        CHECK(r.status == status);
        CHECK(json_of(r)["error"]["code"] == code);
    };
    auto actions = [&] {
        std::vector<std::string> out;
        for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
            out.push_back(a.action);
        }
        return out;
    };

    // Owners and admins only, even to look: the console asks each archive.
    CHECK(f.w.get("/console/api/archives", member).status == 403);
    CHECK(f.w.get("/console/api/archives", viewer).status == 403);
    CHECK(f.w.post_as("/console/api/archives", {{"url", at}}, member).status == 403);
    CHECK(f.w.web.handle(request("GET", "/console/api/archives", "localhost:7470")).status == 401);
    auto view = listed();
    CHECK(view["archives"].empty());
    CHECK(view["ledger"] == hex);
    CHECK(view["max"] == 4);
    CHECK(view["problem"].is_null());

    // Not an archive's address for this ledger, or a link-local / unspecified
    // host: nothing is asked.
    refused({{"url", archive.url() + "/a/" + std::string(64, '0')}}, 400, "not_address");
    refused({{"url", "ftp://archive.example/a/" + hex}}, 400, "not_address");
    refused({{"url", at + "?x=1"}}, 400, "not_address");
    refused({{"url", "http://169.254.169.254/a/" + hex}}, 400, "not_address");
    refused({{"url", "http://0.0.0.0/a/" + hex}}, 400, "not_address");
    refused({{"url", "http://[fe80::1]/a/" + hex}}, 400, "not_address");
    refused({{"url", "http://[::]/a/" + hex}}, 400, "not_address");
    refused({{"url", "http://[::ffff:169.254.169.254]/a/" + hex}}, 400, "not_address");
    refused({{"url", 7}}, 400, "invalid_argument");
    refused(nlohmann::json::object(), 400, "invalid_argument");
    CHECK(stub.asked().empty());

    // An archive that answers an error (without reflecting upstream error text
    // verbatim), a redirect (never followed), no checkpoint, another ledger's,
    // or one with this ledger's id that this ledger never made (signed with its
    // key, so only the comparison finds it), is not added.
    const std::string missing = R"({"error": {"message": "no such ledger here"}})";
    stub.answer(404, kanhe::Bytes(missing.begin(), missing.end()));
    refused({{"url", at}}, 502, "unreachable");
    CHECK(stub.asked().back() == "/a/" + hex + "/v1/checkpoint");
    const auto err_404 = json_of(f.w.post_as("/console/api/archives", {{"url", at}}, admin));
    CHECK(err_404["error"]["detail"] == "status 404");
    CHECK_FALSE(err_404.dump().contains("no such ledger here"));

    StubArchive redirect_target;
    redirect_target.answer(200, mine->encoded);
    ArchiveServer target_server(redirect_target);
    stub.redirect(307, target_server.url() + "/a/" + hex + "/v1/checkpoint");
    refused({{"url", at}}, 502, "unreachable");
    CHECK(redirect_target.asked().empty());
    stub.answer(200, kanhe::Bytes{1, 2, 3});
    refused({{"url", at}}, 422, "not_checkpoint");
    kanhe::test::World other;
    REQUIRE(other.ledger().checkpoint(other.log_key()));
    stub.answer(200, other.ledger().latest_checkpoint()->encoded);
    refused({{"url", at}}, 422, "other_ledger");
    auto forged = mine->checkpoint;
    forged.timestamp += 1;
    const auto signed_forged = kanhe::protocol::sign_checkpoint(log, provider(), forged);
    REQUIRE(signed_forged);
    stub.answer(200, signed_forged->encoded);
    refused({{"url", at}}, 422, "not_ours");
    // Nothing answers there at all.
    std::string nowhere;
    {
        StubArchive quiet;
        const ArchiveServer gone(quiet);
        nowhere = gone.url();
    }
    refused({{"url", nowhere}}, 502, "unreachable");
    CHECK(kanhe::node::load_archive_links(f.w.dir.path)->empty());
    CHECK(std::ranges::count(actions(), std::string("archives.add")) == 0);

    // Its answer is a checkpoint this ledger made: added (the archive's
    // server alone is completed with /a/LEDGER), logged, and listed with its
    // latest copy.
    stub.answer(200, mine->encoded);
    const auto added = f.w.post_as("/console/api/archives", {{"url", archive.url() + "/"}}, admin);
    INFO(body(added));
    REQUIRE(added.status == 200);
    CHECK(json_of(added)["added"] == at);
    CHECK(json_of(added)["size"] == mine->checkpoint.tree_size);
    auto links = kanhe::node::load_archive_links(f.w.dir.path);
    REQUIRE(links);
    REQUIRE(links->size() == 1);
    CHECK((*links)[0].url == at);
    CHECK((*links)[0].added == f.w.clock.now());
    CHECK(std::ranges::count(actions(), std::string("archives.add")) == 1);
    view = listed();
    REQUIRE(view["archives"].size() == 1);
    CHECK(view["archives"][0]["url"] == at);
    CHECK(view["archives"][0]["size"] == mine->checkpoint.tree_size);
    CHECK(view["archives"][0]["time"] == mine->checkpoint.timestamp);
    CHECK(view["archives"][0]["problem"].is_null());
    refused({{"url", at}}, 409, "listed");
    // One that stops answering is listed with why.
    stub.answer(503, {});
    view = listed();
    CHECK(view["archives"][0]["problem"] == "unreachable");
    CHECK(view["archives"][0]["size"].is_null());

    // Removed, and logged; a second time finds nothing.
    const auto removed = f.w.post_as("/console/api/archives", {{"remove", at}}, owner);
    REQUIRE(removed.status == 200);
    CHECK(kanhe::node::load_archive_links(f.w.dir.path)->empty());
    CHECK(std::ranges::count(actions(), std::string("archives.remove")) == 1);
    CHECK(f.w.post_as("/console/api/archives", {{"remove", at}}, owner).status == 404);

    // At most four; and none whose address would make a certificate's link
    // too long for its QR code. Both are refused before the archive is asked.
    std::vector<kanhe::node::ArchiveLink> four;
    for (int i = 1; i <= 4; ++i) {
        four.push_back({"https://keep-" + std::to_string(i) + ".example/a/" + hex, 1});
    }
    REQUIRE(kanhe::node::save_archive_links(f.w.dir.path, ledger_id, four));
    const std::size_t before = stub.asked().size();
    refused({{"url", at}}, 409, "full");
    REQUIRE(kanhe::node::save_archive_links(f.w.dir.path, ledger_id, {}));
    refused({{"url", archive.url() + "/" + std::string(700, 'x') + "/a/" + hex}}, 409, "too_long");
    CHECK(stub.asked().size() == before);

    // A damaged list is shown as such, and not written over.
    kanhe::client::write_file(f.w.dir.path / "trust" / "archives.json", kanhe::as_bytes("[1]"),
                              true);
    view = listed();
    CHECK(view["archives"].empty());
    CHECK(view["problem"].get<std::string>().contains("damaged"));
    stub.answer(200, mine->encoded);
    refused({{"url", at}}, 500, "internal");
    CHECK(kanhe::client::read_file(f.w.dir.path / "trust" / "archives.json") ==
          kanhe::Bytes{'[', '1', ']'});
    std::filesystem::remove(f.w.dir.path / "trust" / "archives.json");

    // A locked console changes nothing, as with its other settings; the list
    // is still shown.
    f.w.keys.lock();
    refused({{"url", at}}, 423, "locked");
    CHECK(f.w.post_as("/console/api/archives", {{"remove", at}}, owner).status == 423);
    CHECK(f.w.get("/console/api/archives", owner).status == 200);
}

TEST_CASE("a certificate's link names the archives that keep the ledger",
          "[console][archives][certificates]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    console::Kind kind;
    kind.type = "example.org.diploma/1";
    kind.name = "Diploma";
    kind.fields = {{"name", "Name", console::FieldType::text, true, true}};
    kind.printed = {"name"};
    console::save_kinds(f.w.state, {kind});
    const auto record = served.session.submit(
        f.w.keys.open("root"),
        kanhe::protocol::RecordRegisterBody{
            kind.type, kanhe::Bytes(32, 7), 1, {}, std::nullopt, std::nullopt, {}},
        std::nullopt);
    const auto published =
        kanhe::node::publish_record(f.w.dir.path, record, {}, f.w.entropy, f.w.clock);
    REQUIRE(published);
    const std::string token = published->token;
    const auto ledger_id = served.session.state().ledger_id();
    const std::string hex = kanhe::to_hex(ledger_id.bytes());
    const std::string own = "&b=http://localhost:7470/c/" + token;
    auto link = [&] {
        const auto view = json_of(f.w.get("/console/api/certificates", owner));
        REQUIRE(view["certificates"].size() == 1);
        return view["certificates"][0]["verify_url"].get<std::string>();
    };
    auto page = [&](const std::string& language) {
        const auto r =
            f.w.get("/console/api/certificates/" + token + "/page?language=" + language, owner);
        REQUIRE(r.status == 200);
        return body(r);
    };

    // None listed: the link is as it always was.
    CHECK(link().ends_with(own));
    CHECK_FALSE(link().contains("&a="));

    // Two: each after the certificate's own address, in the list's order,
    // in the list of certificates, the page to print, and its QR code.
    const std::string one = "https://one.example/a/" + hex;
    const std::string two = "http://two.example:8080/a/" + hex;
    REQUIRE(kanhe::node::save_archive_links(f.w.dir.path, ledger_id, {{one, 1}, {two, 2}}));
    const std::string both = own + "&a=" + one + "/c/" + token + "&a=" + two + "/c/" + token;
    CHECK(link().ends_with(both));
    const std::string escaped = [&] {
        std::string out;
        for (const char c : both + "&lang=zh-Hant") {
            out += c == '&' ? std::string("&amp;") : std::string(1, c);
        }
        return out;
    }();
    CHECK(page("zh-Hant-HK").contains(escaped));
    const auto qr = f.w.get("/console/api/certificates/" + token + "/qr?language=en", owner);
    REQUIRE(qr.status == 200);
    CHECK(body(qr).contains("<svg"));

    // A damaged list: the links name none, and Settings says so.
    kanhe::client::write_file(f.w.dir.path / "trust" / "archives.json", kanhe::as_bytes("{"), true);
    CHECK(link().ends_with(own));
    CHECK_FALSE(page("en").contains("&amp;a="));
    CHECK_FALSE(json_of(f.w.get("/console/api/archives", owner))["problem"].is_null());
}

TEST_CASE("held registrations with provable values check openings against shown fields",
          "[console][approvals][ranges]") {
    ApprovalsWorld a;
    const auto vault_key = kanhe::crypto::openssl::HpkeKey::generate();
    REQUIRE(vault_key);
    a.keys.seal_vault_key(*vault_key);
    const kanhe::Bytes vault_pub = *a.keys.vault_public_key();

    kanhe::protocol::Scope reg_scope;
    reg_scope.statement_types = {kanhe::protocol::StatementType::record_register};
    reg_scope.require_presence = false;
    kanhe::protocol::ApprovalRule rule;
    rule.needed = 2;
    rule.without_presence = true;
    rule.approvers = {a.chan.id, a.lee.id, a.ho.id};
    std::ranges::sort(rule.approvers, {},
                      [](const kanhe::protocol::Id& id) { return ApprovalsWorld::hex(id); });
    rule.within = 7 * 86'400'000;
    reg_scope.approvals = rule;
    const auto reg_delegation =
        a.ledger.grant(a.ledger.org(), a.ledger.org_id(), std::nullopt, a.alice.id, reg_scope);

    auto hold_provable = [&](std::string_view shown_text, std::int64_t committed_x,
                             bool with_vault) {
        const std::vector<kanhe::protocol::RecordField> raw_fields{
            {"amount", a.entropy.bytes<kanhe::protocol::salt_size>(),
             kanhe::cbor::Value::text(std::string(shown_text))}};
        const auto committed =
            kanhe::protocol::commit_fields(provider(), a.ledger.ledger().hash(), raw_fields);
        REQUIRE(committed);
        kanhe::protocol::ProvableEncoding enc{kanhe::protocol::ProvableEncoding::Type::money, 2,
                                              "HKD"};
        const auto range_salt_arr = a.entropy.bytes<kanhe::protocol::range_salt_size>();
        const kanhe::Bytes range_salt(range_salt_arr.begin(), range_salt_arr.end());
        const auto range_comm =
            kanhe::protocol::range_commitment(provider(), range_salt, committed_x);
        REQUIRE(range_comm);

        kanhe::protocol::RecordRegisterBody body;
        body.record_type = "example.org.offer/1";
        body.field_root.assign(committed->root.bytes().begin(), committed->root.bytes().end());
        body.field_count = committed->leaves.size();
        body.provable.push_back({"amount", enc, *range_comm});

        kanhe::protocol::Statement st =
            a.ledger.statement(a.alice.id, reg_delegation, std::move(body));
        const auto signed_st =
            kanhe::protocol::sign_statement(a.alice.key, provider(), a.ledger.ledger().hash(), st);
        REQUIRE(signed_st);

        kanhe::node::HeldStatement held;
        held.statement = signed_st->encoded;
        held.fields = committed->fields;
        if (with_vault) {
            kanhe::client::Vault vault;
            vault.fields = committed->fields;
            vault.openings.push_back({"amount", range_salt, committed_x});
            kanhe::protocol::SubmissionParts parts;
            parts.vault =
                kanhe::client::seal_vault(a.ledger.org_id(), signed_st->id, vault, vault_pub);
            const auto encoded_parts = kanhe::protocol::encode_submission_parts(parts);
            REQUIRE(encoded_parts);
            held.parts = *encoded_parts;
        }
        held.preparer = "cli";
        kanhe::Result<kanhe::node::HeldProgress> progress =
            kanhe::fail(kanhe::Errc::unavailable, "no state");
        a.ledger.ledger().read_state([&](const kanhe::protocol::LedgerState& s) {
            progress = a.held_at.desk.hold(provider(), s, std::move(held), a.ledger.clock().now());
        });
        REQUIRE(progress);
        REQUIRE(kanhe::node::apply_held_changes(a.dir.path, progress->changes));
        return ApprovalsWorld::hex(signed_st->id);
    };

    // Valid: comma + currency prefix ("HKD 30,000.00") matches x = 3000000;
    // summary carries the verified opening and prepare succeeds.
    const std::string valid_id = hold_provable("HKD 30,000.00", 3'000'000, true);
    const auto valid_get = a.get("/console/api/approvals/" + valid_id, a.chan.token);
    INFO(body(valid_get));
    REQUIRE(valid_get.status == 200);
    const auto valid_json = json_of(valid_get);
    CHECK(valid_json["may_approve"] == true);
    REQUIRE(valid_json["summary"].is_object());
    REQUIRE(valid_json["summary"]["openings"].is_array());
    REQUIRE(valid_json["summary"]["openings"].size() == 1);
    CHECK(valid_json["summary"]["openings"][0]["field"] == "amount");
    CHECK(valid_json["summary"]["openings"][0]["x"] == "3000000");
    CHECK(a.send("POST", "/console/api/approvals/" + valid_id + "/prepare",
                 nlohmann::json::object(), a.chan.token)
              .status == 200);

    // Mismatched commitment (commits to HKD 300,000.00 while showing HKD
    // 30,000.00): refused on both GET and prepare.
    const std::string mismatch_id = hold_provable("HKD 30,000.00", 30'000'000, true);
    const auto mismatch_json =
        json_of(a.get("/console/api/approvals/" + mismatch_id, a.chan.token));
    CHECK(mismatch_json["summary"].is_null());
    CHECK(mismatch_json["may_approve"] == false);
    CHECK(mismatch_json["why_not"].get<std::string>().contains("does not match the value shown"));
    CHECK(a.send("POST", "/console/api/approvals/" + mismatch_id + "/prepare",
                 nlohmann::json::object(), a.chan.token)
              .status == 409);

    // Missing vault parts with shown fields and provable commitment: refused.
    const std::string no_vault_id = hold_provable("HKD 30,000.00", 3'000'000, false);
    const auto no_vault_json =
        json_of(a.get("/console/api/approvals/" + no_vault_id, a.chan.token));
    CHECK(no_vault_json["summary"].is_null());
    CHECK(no_vault_json["may_approve"] == false);
    CHECK(no_vault_json["why_not"].get<std::string>().contains("without their openings"));
    CHECK(a.send("POST", "/console/api/approvals/" + no_vault_id + "/prepare",
                 nlohmann::json::object(), a.chan.token)
              .status == 409);
}

TEST_CASE("backups settle a rotated long-term log key before signing",
          "[console][backups][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string code = f.made["recovery_code"].get<std::string>();
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);

    const auto next_log = kanhe::crypto::openssl::KeyPair::generate(console::long_term_algorithm);
    REQUIRE(next_log);
    f.w.keys.seal(console::next_log_key_name, *next_log);

    const auto root = f.w.keys.open(console::root_key_name);
    kanhe::protocol::Statement rot;
    rot.ledger_id = served.session.state().ledger_id();
    rot.actor_id = rot.ledger_id;
    rot.issued_at = f.w.clock.now();
    rot.nonce = f.w.entropy.bytes<16>();
    rot.body = kanhe::protocol::LedgerRotateLogKeyBody{next_log->public_key()};
    const auto signed_rot =
        kanhe::protocol::sign_statement(root, provider(), served.session.ledger().hash(), rot);
    REQUIRE(signed_rot);
    REQUIRE(served.session.ledger().submit(signed_rot->encoded));

    // Backing up immediately (before any /home or /approvals request settled
    // `log-next`) settles `log-next` to `log` and signs the backup cleanly.
    const auto made = f.w.post_as("/console/api/backup", nlohmann::json::object(), owner);
    INFO(body(made));
    REQUIRE(made.status == 200);
    CHECK(f.w.keys.open(console::log_key_name).public_key() == next_log->public_key());

    std::vector<std::filesystem::path> files;
    for (const auto& e : std::filesystem::directory_iterator(folder.path)) {
        files.push_back(e.path());
    }
    REQUIRE(files.size() == 1);
    TempDirectory elsewhere;
    const auto restored = console::restore_sealed_backup(kanhe::client::read_file(files[0]), code,
                                                         elsewhere.path / "ledger");
    REQUIRE(restored);
    CHECK(restored->is_signed);
}

TEST_CASE("console search maps unsupported report overflow to 422", "[console][search]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    auto index = kanhe::search::Index::open(served.session.ledger(),
                                            kanhe::search::Index::file_for(f.w.dir.path));
    REQUIRE(index);
    f.w.web.set_search(index->get());

    const std::filesystem::path vectors =
        std::filesystem::path(KANHE_TESTVECTORS_DIR) / "protocol-v0.6.json";
    std::ifstream in(vectors, std::ios::binary);
    const auto doc = nlohmann::json::parse(in);
    const auto root = f.w.keys.open(console::root_key_name);
    const auto ledger_id = served.session.state().ledger_id();

    kanhe::protocol::ContractDeployBody deploy;
    deploy.code = *kanhe::from_hex(doc.at("contract").get<std::string>());
    deploy.interface = {{"apply", kanhe::protocol::FunctionKind::create}};
    deploy.language = "wasm";
    deploy.compiler = "test 1";
    deploy.name = "Overflow";
    kanhe::protocol::Statement dep_st;
    dep_st.ledger_id = ledger_id;
    dep_st.actor_id = ledger_id;
    dep_st.issued_at = f.w.clock.now();
    dep_st.nonce = f.w.entropy.bytes<16>();
    dep_st.body = std::move(deploy);
    const auto signed_dep =
        kanhe::protocol::sign_statement(root, provider(), served.session.ledger().hash(), dep_st);
    REQUIRE(signed_dep);
    const auto deployed = served.session.ledger().submit(signed_dep->encoded);
    REQUIRE(deployed);

    const kanhe::cbor::Value state_val = kanhe::cbor::Value::map(
        {{kanhe::cbor::Value::text("fields"),
          kanhe::cbor::Value::map({{kanhe::cbor::Value::text("fee"),
                                    kanhe::cbor::Value::integer(9'000'000'000'000'000'000LL)}})},
         {kanhe::cbor::Value::text("state"), kanhe::cbor::Value::text("open")}});
    kanhe::protocol::ContractAccept accept{
        *kanhe::cbor::Encoded::encode(state_val), "open", std::nullopt, {}, false, {}, {}};
    const auto out_bytes = kanhe::protocol::encode_contract_output(accept);
    REQUIRE(out_bytes);
    for (int i = 0; i < 2; ++i) {
        kanhe::protocol::ContractCallBody call;
        call.contract = deployed->statement_id;
        call.function = "apply";
        call.arguments = kanhe::cbor::Value::bytes(*out_bytes);
        kanhe::protocol::Statement call_st;
        call_st.ledger_id = ledger_id;
        call_st.actor_id = ledger_id;
        call_st.issued_at = f.w.clock.now();
        call_st.nonce = f.w.entropy.bytes<16>();
        call_st.body = std::move(call);
        const auto signed_call = kanhe::protocol::sign_statement(
            root, provider(), served.session.ledger().hash(), call_st);
        REQUIRE(signed_call);
        REQUIRE(served.session.ledger().submit(signed_call->encoded));
    }

    auto req = request("GET", "/console/api/reports/instances", "localhost:7470");
    req.query["sum"] = "fee";
    req.headers.emplace_back("authorization", "Bearer " + owner);
    const auto r = f.w.web.handle(req);
    INFO(body(r));
    CHECK(r.status == 422);
    CHECK(json_of(r)["error"]["code"] == "unsupported");
}

namespace {

// A change uses the revision a person actually saw. A rejected edit must
// leave that revision and the contents intact, including personal notices.
struct ProjectTeam {
    using Json = nlohmann::json;
    ConsoleWorld w;
    const std::string path = "/console/api/projects";
    const std::string manager = w.session_for("Olive", console::Role::admin);
    const std::string author = w.session_for("Ali", console::Role::member);
    const std::string other = w.session_for("Jo", console::Role::member);
    const std::string viewer = w.session_for("Val", console::Role::viewer);
    const std::string ali = account(author);
    const std::string jo = account(other);
    Json project;
    Json revision;

    Json view(const std::string& token) {
        const auto result = w.get(path, token);
        REQUIRE(result.status == 200);
        return json_of(result);
    }

    std::string account(const std::string& token) {
        return view(token).at("me").get<std::string>();
    }

    Json post(const std::string& token, Json edit, int expected = 200) {
        if (edit.at("action") != "create_project" && edit.at("action") != "read") {
            edit["project"] = project;
            if (!edit.contains("revision")) {
                edit["revision"] = revision;
            }
        }
        const auto file = w.state / "projects.json";
        const auto before = expected != 200 && std::filesystem::exists(file)
                                ? kanhe::client::read_file(file)
                                : kanhe::Bytes{};
        const auto result = w.post_as(path, edit, token);
        INFO(edit.dump());
        INFO(body(result));
        REQUIRE(result.status == expected);
        const auto answer = json_of(result);
        if (expected == 200 && edit.at("action") != "read") {
            project = answer.at("project");
            revision = answer.at("revision");
        } else if (!before.empty()) {
            CHECK(kanhe::client::read_file(file) == before);
        }
        return answer;
    }

    void create() {
        post(manager, {{"action", "create_project"},
                       {"title", "Field work"},
                       {"start", "2028-02-29"},
                       {"due", "2028-03-02"}});
        REQUIRE(revision == 1);
    }
};

} // namespace

TEST_CASE("projects enforce console roles and reject ambiguous edits", "[console][projects]") {
    ProjectTeam team;
    auto& w = team.w;
    const auto& path = team.path;
    CHECK(w.get(path, "").status == 401);
    CHECK(w.get(path + "/work", "").status == 401);
    CHECK(w.post_as(path + "/work", {}, team.manager).status == 405);
    CHECK(w.post_as(path, "bad shape", team.manager).status == 400);
    CHECK(w.post_as(path, std::string(128 * 1024, 'x'), team.manager).status == 413);
    auto cross = request("POST", path, "localhost:7470", "https://elsewhere.example");
    cross.headers.emplace_back("authorization", "Bearer " + team.manager);
    CHECK(w.web.handle(cross).status == 403);
    CHECK(team.view(team.viewer)["write"] == false);
    CHECK(team.view(team.author)["manage"] == false);
    CHECK(team.view(team.manager)["people"].size() == 3);
    for (const auto& token : {team.viewer, team.author}) {
        team.post(token, {{"action", "create_project"}, {"title", "No"}}, 403);
    }
    team.create();
    for (const auto& invalid : {"2026-02-29", "2027-1-15", "0000-04-04", "2028-03-00", "2030-04-31",
                                "2029-12-11T23:00"}) {
        team.post(team.manager, {{"action", "edit_project"}, {"due", invalid}}, 400);
    }
    team.post(team.manager, {{"action", "edit_project"}, {"start", "2029-01-01"}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "  "}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"spent", 100}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"estimate", -1}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"estimate", 0.2}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"case_id", "ref"}},
              400);
    team.post(team.viewer, {{"action", "comment"}, {"text", "No"}}, 403);
    const auto created = team.post(team.author, {{"action", "create_task"},
                                                 {"title", "Inspect"},
                                                 {"owner", team.ali},
                                                 {"estimate", 90},
                                                 {"description", "Keep this out of Home"},
                                                 {"case_id", std::string(64, 'a')},
                                                 {"record_id", std::string(64, 'b')}});
    const auto& task = created.at("task");
    team.post(team.other, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"owner", team.jo}}, 403);
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 30}});
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 0}}, 400);
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 10000000}}, 409);
    const auto stale = team.post(team.manager,
                                 {{"action", "edit_task"},
                                  {"task", task},
                                  {"revision", created.at("revision")},
                                  {"status", "done"}},
                                 409);
    CHECK(stale["error"]["code"] == "stale");
    CHECK(team.view(team.viewer)["projects"][0]["tasks"][0]["spent"] == 30);
    const auto summary = w.get(path + "/work", team.author);
    REQUIRE(summary.status == 200);
    CHECK(header(summary, "Cache-Control") == "no-store");
    CHECK(body(summary).find("Keep this out of Home") == std::string::npos);
    CHECK(json_of(summary)["items"][0]["mine"] == true);
    team.post(team.manager, {{"action", "archive_project"}});
    CHECK(json_of(w.get(path + "/work", team.author))["items"].empty());
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 409);
    team.post(team.author, {{"action", "restore_project"}}, 403);
    team.post(team.manager, {{"action", "restore_project"}});
    CHECK(team.view(team.manager)["projects"][0]["tasks"][0]["status"] == "todo");
    const auto archivedTask =
        team.post(team.manager,
                  {{"action", "create_task"}, {"title", "Finished"}, {"status", "done"}})
            .at("task");
    team.post(
        team.other,
        {{"action", "edit_task"}, {"task", archivedTask}, {"owner", team.jo}, {"status", "todo"}},
        403);
}

TEST_CASE("prerequisite changes cannot strand work in progress or create a cycle",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto& user = team.manager;
    const auto first =
        team.post(user, {{"action", "create_task"}, {"title", "Arrange"}}).at("task");
    const auto second =
        team.post(user, {{"action", "create_task"}, {"title", "Review"}, {"depends", {first}}})
            .at("task");
    const auto last = team.post(user, {{"action", "create_task"},
                                       {"title", "Finish"},
                                       {"milestone", true},
                                       {"depends", {second}}})
                          .at("task");
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"depends", {last}}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"depends", {first}}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", last}, {"depends", {first, first}}}, 400);
    for (const auto& state : {"doing", "done"}) {
        team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", state}}, 409);
    }
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "done"}});
    team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", "doing"}});
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "todo"}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", "done"}});
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "cancelled"}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", last}, {"status", "done"}});
    CHECK(json_of(team.w.get(team.path + "/work", user))["items"].empty());
    team.create();
    team.post(user, {{"action", "create_task"}, {"title", "Other"}, {"depends", {first}}}, 404);
}

TEST_CASE("handovers require the recipient and a current offer, even after a role change",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto task =
        team.post(team.manager, {{"action", "create_task"}, {"title", "Oversee"}}).at("task");
    team.post(team.author,
              {{"action", "edit_task"}, {"task", task}, {"owner", team.ali}, {"status", "done"}},
              403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"owner", team.ali}});
    const auto offer = [&] {
        team.post(team.author, {{"action", "offer"},
                                {"task", task},
                                {"to", team.jo},
                                {"note", "Read the shared draft"}});
    };
    const auto owner = [&] {
        return team.view(team.viewer)["projects"][0]["tasks"][0]["owner"];
    };
    offer();
    CHECK(owner() == team.ali);
    CHECK(json_of(team.w.get(team.path + "/work", team.other))["items"][0]["incoming"] == true);
    team.post(team.manager, {{"action", "accept"}, {"task", task}}, 403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 409);
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"owner", ""}}, 409);
    team.post(team.other, {{"action", "decline"}, {"task", task}});
    CHECK(owner() == team.ali);

    offer();
    auto users = console::load_people(team.w.state);
    users.find("Ali")->role = console::Role::viewer;
    console::save_people(team.w.state, users);
    team.post(team.other, {{"action", "accept"}, {"task", task}}, 409);
    team.post(team.author, {{"action", "cancel_offer"}, {"task", task}}, 403);
    team.post(team.manager, {{"action", "cancel_offer"}, {"task", task}});
    users.find("Ali")->role = console::Role::member;
    console::save_people(team.w.state, users);
    offer();
    team.post(team.other, {{"action", "accept"}, {"task", task}});
    CHECK(owner() == team.jo);
    team.post(team.other, {{"action", "accept"}, {"task", task}}, 409);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);

    // Replacing an account under the same label preserves historical
    // ownership but must not transfer either its work or its notices.
    team.w.clock.advance(1000);
    users.find("Jo")->created = team.w.clock.now();
    console::save_people(team.w.state, users);
    CHECK(team.w.get(team.path, team.other).status == 401);
    const auto replacement = team.w.sessions.create("Jo");
    const auto fresh = team.view(replacement);
    CHECK(fresh["me"] != team.jo);
    CHECK(fresh["notifications"].empty());
    CHECK(json_of(team.w.get(team.path + "/work", replacement))["items"][0]["former"] == true);
    team.post(replacement, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"owner", fresh["me"]}});
    CHECK(owner() == fresh["me"]);
}

TEST_CASE("discussion respects thread boundaries and private read markers", "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto task =
        team.post(team.author, {{"action", "create_task"}, {"title", "Proofread"}}).at("task");
    const auto original = team.post(team.author, {{"action", "comment"},
                                                  {"task", task},
                                                  {"text", "A sentence to retract"},
                                                  {"mentions", {team.jo}}})
                              .at("comment");
    const auto notes = team.view(team.other)["notifications"];
    REQUIRE(notes.size() == 1);
    CHECK(notes[0]["action"] == "mention");
    CHECK_FALSE(notes[0].contains("to"));
    CHECK(team.view(team.viewer)["notifications"].empty());
    const auto revision = team.revision;
    team.post(team.author, {{"action", "read"}, {"notification", notes[0]["id"]}}, 404);
    team.post(team.other, {{"action", "read"}, {"notification", notes[0]["id"]}});
    const auto seen = team.view(team.other);
    CHECK(seen["notifications"][0]["read"] == true);
    CHECK(seen["projects"][0]["revision"] == revision);
    team.post(team.author, {{"action", "comment"}, {"text", "New"}, {"mentions", {team.jo}}});
    team.post(team.author,
              {{"action", "read"}, {"notification", "all"}, {"through", notes[0]["id"]}}, 404);
    team.post(team.other,
              {{"action", "read"}, {"notification", "all"}, {"through", notes[0]["id"]}});
    CHECK(team.view(team.other)["notifications"][0]["read"] == false);
    team.post(team.other,
              {{"action", "comment"}, {"text", "Wrong discussion"}, {"reply", original}}, 409);
    team.post(team.other, {{"action", "edit_comment"}, {"comment", original}, {"text", "No"}}, 403);
    team.post(
        team.author,
        {{"action", "edit_comment"}, {"comment", original}, {"text", "Replacement sentence"}});
    team.post(team.other,
              {{"action", "comment"}, {"task", task}, {"text", "Reply"}, {"reply", original}});
    CHECK(team.view(team.author)["notifications"][0]["action"] == "reply");
    team.post(team.manager, {{"action", "remove_comment"}, {"comment", original}});
    team.post(team.other,
              {{"action", "comment"}, {"task", task}, {"text", "Late"}, {"reply", original}}, 409);
    const auto after = team.view(team.viewer)["projects"][0];
    CHECK(after["comments"][0]["removed"] == true);
    CHECK(after["comments"][0]["text"] == "");
    CHECK(after["comments"][0]["mentions"].empty());
    CHECK(after["comments"][2]["reply"] == original);
    CHECK(after.dump().find("sentence") == std::string::npos);
    for (const auto& event : console::read_activity(team.w.state, 30)) {
        CHECK(event.detail.dump().find("sentence") == std::string::npos);
    }
}

TEST_CASE("a discussion update cannot leave only some of its recipients notified",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    team.post(team.manager, {{"action", "comment"}, {"text", "Initial discussion"}});
    const auto file = team.w.state / "projects.json";
    auto state = Json::parse(kanhe::client::read_file(file));
    auto& project = state["projects"][0];
    auto& comments = project["comments"];
    auto entry = comments.at(0);
    const Json post{
        {"action", "comment"}, {"text", "Check this"}, {"mentions", {team.ali, team.jo}}};

    SECTION("the workspace is one byte short even after expiring older history") {
        // Measure the actual edit with both notices and only its newest event.
        team.post(team.manager, post);
        auto minimum = Json::parse(kanhe::client::read_file(file));
        REQUIRE(minimum["notifications"].size() == 2);
        auto& events = minimum["projects"][0]["events"];
        events.erase(events.begin() + 1, events.end());
        team.revision = project["revision"];

        // The final newline takes the encoded file one byte over the ordinary budget.
        constexpr std::size_t budget = 8 * 1024 * 1024 - 128 * 1024;
        const auto padding = budget - minimum.dump().size();
        entry["text"] = std::string(4096, 'x');
        const auto width = entry.dump().size() + 1; // Include the comma.
        for (std::size_t i = 0; i < padding / width; ++i) {
            entry["id"] = std::format("{:064x}", i + 1);
            comments.push_back(entry);
        }
        project["description"] = std::string(padding % width, 'x');
    }
    SECTION("the discussion alone has more recipients than the shared inbox allows") {
        auto users = console::load_people(team.w.state);
        for (unsigned i = 1; i <= 2048; ++i) {
            const auto name = std::format("Participant{}", i);
            users.users.push_back({name, console::Role::member, i, {}, {}, {}});
            entry["id"] = std::format("{:064x}", i);
            entry["author"] = std::format("{}:{}", i, name);
            comments.push_back(entry);
        }
        console::save_people(team.w.state, users);
    }
    kanhe::client::write_file(file, kanhe::as_bytes(state.dump()), true);
    CHECK(team.post(team.manager, post, 409)["error"]["code"] == "limit");

    // An administrator can still withdraw an old comment in either case.
    team.post(team.manager, {{"action", "remove_comment"}, {"comment", comments[1]["id"]}});
    CHECK(team.view(team.manager)["projects"][0]["comments"][1]["removed"] == true);
}

TEST_CASE("schedules require a complete seven-day window and a daily capacity",
          "[console][projects]") {
    ProjectTeam team;
    const auto view = team.view(team.viewer);
    const auto invalid = [&](std::string_view start, unsigned capacity) {
        INFO(start);
        INFO(capacity);
        try {
            static_cast<void>(console::project_schedule(view, start, capacity));
            FAIL("accepted an invalid schedule");
        } catch (const console::ProjectError& e) {
            CHECK(e.status == 400);
            CHECK(e.code == "invalid_argument");
        }
    };
    for (const auto* date : {"", "0000-01-01", "2026-02-29", "2100-02-29", "2028-02-3",
                             "2028/02/03", "2028-02-29Z", "9999-12-26"}) {
        invalid(date, 480);
    }
    invalid("2028-02-29", 0);
    invalid("2028-02-29", 1441);
    CHECK(console::project_schedule(view, "0001-01-01", 1)["days"][0] == "0001-01-01");
    const auto last = console::project_schedule(view, "9999-12-25", 1440);
    CHECK(last["days"][6] == "9999-12-31");
    CHECK(last["me"] == view["me"]);
    CHECK(last["role"] == "viewer");
    CHECK(last["capacity"] == 1440);
    REQUIRE(last["people"].size() == 3);
    for (const auto& person : last["people"]) {
        CHECK(person["tasks"].empty());
        CHECK(person["minutes"] == nlohmann::json::array({0, 0, 0, 0, 0, 0, 0}));
    }
}

TEST_CASE("a schedule spreads remaining work across projects, even past the last visible day",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    const auto first = team.project;
    const auto& user = team.manager;
    const auto task = team.post(user, {{"action", "create_task"},
                                       {"title", "Prepare"},
                                       {"owner", team.ali},
                                       {"status", "doing"},
                                       {"estimate", 105},
                                       {"start", "2028-02-20"},
                                       {"due", "2028-03-01"}})
                          .at("task");
    team.post(user, {{"action", "log_time"}, {"task", task}, {"minutes", 4}});
    team.post(team.author, {{"action", "offer"}, {"task", task}, {"to", team.jo}});
    for (const auto* closed : {"done", "cancelled"}) {
        team.post(user, {{"action", "create_task"},
                         {"title", "Closed"},
                         {"status", closed},
                         {"owner", team.ali},
                         {"due", "2028-02-29"},
                         {"estimate", 11}});
    }
    team.post(user, {{"action", "create_project"}, {"title", "Second"}});
    const auto second = team.project;
    team.post(user, {{"action", "create_task"},
                     {"title", "Deliver"},
                     {"owner", team.ali},
                     {"due", "2028-02-29"},
                     {"estimate", 500}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Start"},
                     {"owner", team.ali},
                     {"start", "2028-03-01"},
                     {"estimate", 27}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Review"},
                     {"status", "blocked"},
                     {"owner", team.ali},
                     {"start", "2028-03-04"},
                     {"due", "2028-03-08"},
                     {"estimate", 16}});
    team.post(user, {{"action", "create_task"}, {"title", "Later"}, {"start", "2028-03-06"}});
    team.create();
    team.post(user, {{"action", "create_task"}, {"title", "Old"}, {"owner", team.ali}});
    team.post(user, {{"action", "archive_project"}});
    const auto view = team.view(team.author);
    const auto report = console::project_schedule(view, "2028-02-28", 480);
    CHECK(report["days"] == Json::array({"2028-02-28", "2028-02-29", "2028-03-01", "2028-03-02",
                                         "2028-03-03", "2028-03-04", "2028-03-05"}));
    REQUIRE(report["people"].size() == 3);
    const auto& ali = report["people"][0];
    CHECK(ali["id"] == team.ali);
    CHECK(ali["minutes"] == Json::array({34, 534, 60, 0, 0, 4, 3}));
    const auto& tasks = ali["tasks"];
    REQUIRE(tasks.size() == 4);
    CHECK(tasks[0]["project"] == first);
    CHECK(tasks[0]["id"] == task);
    CHECK(tasks[0]["reason"] == "planned");
    CHECK(tasks[0]["minutes"] == Json::array({34, 34, 33, 0, 0, 0, 0}));
    CHECK(tasks[3]["project"] == second);
    CHECK(tasks[3]["name"] == "Second");
    CHECK(tasks[3]["title"] == "Review");
    CHECK(tasks[3]["minutes"] == Json::array({0, 0, 0, 0, 0, 4, 3}));
    CHECK(report["people"][1]["id"] == team.jo);
    CHECK(report["people"][1]["tasks"].empty());
    CHECK(view == team.view(team.author));
}

TEST_CASE("a schedule separates unassigned work, old accounts and tasks without usable estimates",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    const auto& user = team.manager;
    team.post(user, {{"action", "create_task"},
                     {"title", "Past"},
                     {"owner", team.jo},
                     {"due", "2028-02-27"},
                     {"estimate", 100}});
    team.post(user, {{"action", "create_task"}, {"title", "No date"}, {"estimate", 50}});
    const auto spent = team.post(user, {{"action", "create_task"},
                                        {"title", "Revisit"},
                                        {"due", "2028-03-01"},
                                        {"estimate", 10}})
                           .at("task");
    team.post(user, {{"action", "log_time"}, {"task", spent}, {"minutes", 11}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Long"},
                     {"start", "0001-01-01"},
                     {"due", "9999-12-31"},
                     {"estimate", 2}});
    auto users = console::load_people(team.w.state);
    team.w.clock.advance(1);
    users.find("Jo")->created = team.w.clock.now();
    console::save_people(team.w.state, users);
    const auto report = console::project_schedule(team.view(user), "2028-02-28", 480);
    const auto& rows = report["people"];
    REQUIRE(rows.size() == 5);
    CHECK(rows[1]["name"] == "Jo");
    CHECK(rows[1]["id"] != team.jo);
    CHECK(rows[1]["former"] == false);
    CHECK(rows[1]["tasks"].empty());
    CHECK(rows[3]["id"] == team.jo);
    CHECK(rows[3]["name"] == "Jo");
    CHECK(rows[3]["former"] == true);
    CHECK(rows[3]["tasks"][0]["reason"] == "late");
    CHECK(rows[3]["minutes"] == Json::array({0, 0, 0, 0, 0, 0, 0}));
    CHECK(rows[4]["id"] == "");
    CHECK(rows[4]["name"] == "");
    CHECK(rows[4]["former"] == false);
    REQUIRE(rows[4]["tasks"].size() == 3);
    CHECK(rows[4]["tasks"][0]["reason"] == "undated");
    CHECK(rows[4]["tasks"][1]["reason"] == "unestimated");
    CHECK(rows[4]["minutes"] == Json::array({1, 1, 0, 0, 0, 0, 0}));
}

TEST_CASE("a long backlog keeps handovers and urgent work at the top of the queue",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    team.post(team.manager, {{"action", "create_task"}, {"title", "Routine"}});
    const auto transfer = team.post(team.manager, {{"action", "create_task"},
                                                   {"title", "Review"},
                                                   {"owner", team.ali},
                                                   {"description", "Review the full design"}})
                              .at("task");
    team.post(team.author, {{"action", "offer"},
                            {"task", transfer},
                            {"to", team.jo},
                            {"note", "Read the shared draft"}});
    const auto urgent =
        team.post(team.manager,
                  {{"action", "create_task"}, {"title", "Repair"}, {"priority", "urgent"}})
            .at("task");

    // Seed a long prefix in one write, keeping the actual handover and notices.
    const auto file = team.w.state / "projects.json";
    auto state = Json::parse(kanhe::client::read_file(file));
    auto& tasks = state.at("projects").at(0).at("tasks");
    auto backlog = Json::array();
    for (unsigned i = 0; i < 201; ++i) {
        auto copy = tasks.at(0);
        copy["id"] = std::format("{:064x}", i + 1);
        backlog.push_back(std::move(copy));
    }
    tasks.insert(tasks.begin(), backlog.begin(), backlog.end());
    kanhe::client::write_file(file, kanhe::as_bytes(state.dump()), true);

    const auto reply = team.w.get(team.path + "/work", team.other);
    REQUIRE(reply.status == 200);
    const auto queue = json_of(reply);
    CHECK(queue.at("complete") == false);
    const auto& items = queue.at("items");
    REQUIRE(items.size() == 200);
    CHECK(items[0]["id"] == transfer);
    CHECK(items[0]["incoming"] == true);
    CHECK(items[1]["id"] == urgent);
    CHECK_FALSE(items[0].contains("description"));
    CHECK(body(reply).find("Read the shared draft") == std::string::npos);
    CHECK(team.view(team.other)["projects"][0]["tasks"].size() == 204);
}

TEST_CASE("a damaged project file cannot silently become an empty workspace",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto file = team.w.state / "projects.json";
    const auto broken = kanhe::as_bytes(R"({"version":1,"projects":[{}],"notifications":[]})");
    kanhe::client::write_file(file, broken, true);
    CHECK(team.w.get(team.path, team.author).status == 500);
    CHECK(team.w.get(team.path + "/work", team.author).status == 500);
    team.post(team.manager, {{"action", "create_project"}, {"title", "Fresh"}}, 500);
    const auto duplicate =
        kanhe::as_bytes(R"({"version":1,"projects":[{}],"projects":[],"notifications":[]})");
    kanhe::client::write_file(file, duplicate, true);
    CHECK(team.w.get(team.path, team.author).status == 500);
}

#if defined(BO_PROGRAM)

namespace {

std::string lending_source() {
    std::ifstream in(std::filesystem::path(KANHE_TESTVECTORS_DIR).parent_path() / "examples" /
                         "lending" / "lending.bo",
                     std::ios::binary);
    std::stringstream out;
    out << in.rdbuf();
    return out.str();
}

nlohmann::json answer_of(const http::Response& r) {
    return nlohmann::json::parse(body(r));
}

} // namespace

TEST_CASE("the rules routes run the compiler in a child process", "[console][rules]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string source = lending_source();

    const auto read = f.w.post_as("/console/api/rules/from", {{"source", source}}, owner);
    REQUIRE(read.status == 200);
    const auto sheet = answer_of(read);
    REQUIRE(sheet["fits"] == true);
    const auto written = f.w.post_as("/console/api/rules/form", {{"sheet", sheet["sheet"]}}, owner);
    REQUIRE(written.status == 200);
    CHECK(answer_of(written)["ok"] == true);
    CHECK(answer_of(written)["source"].get<std::string>().starts_with("contract Lending\n"));
    const auto chinese = f.w.post_as(
        "/console/api/rules/form", {{"sheet", sheet["sheet"]}, {"language", "zh-Hant-HK"}}, owner);
    CHECK(answer_of(chinese)["source"].get<std::string>().starts_with("合約 Lending\n"));
    // The text view's keywords in another language.
    const auto simplified = answer_of(f.w.post_as(
        "/console/api/rules/fmt", {{"source", source}, {"language", "zh-Hans-CN"}}, owner));
    CHECK(simplified["ok"] == true);
    CHECK(simplified["source"].get<std::string>().find("合约 Lending\n") != std::string::npos);

    CHECK(answer_of(f.w.post_as("/console/api/rules/check", {{"source", source}}, owner))["ok"] ==
          true);
    const auto text = answer_of(f.w.post_as(
        "/console/api/rules/explain", {{"source", source}, {"language", "zh-Hans-CN"}}, owner));
    CHECK(text["text"].get<std::string>().find("Lending") != std::string::npos);
    const auto tested =
        answer_of(f.w.post_as("/console/api/rules/test", {{"source", source}}, owner));
    CHECK(tested["passed"] == 3);
    CHECK(tested["failed"] == 0);
    const auto packs = f.w.get("/console/api/rules/packs", owner);
    REQUIRE(packs.status == 200);
    CHECK(answer_of(packs)["packs"].size() >= 4);

    // Limits and roles.
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", std::string(300'000, 'x')}}, owner)
              .status == 413);
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", source}, {"language", "fr"}}, owner)
              .status == 400);
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", source}}, member).status == 403);
    CHECK(f.w.get("/console/api/rules", member).status == 200);
}

TEST_CASE("rules are deployed and retired with a passkey tap", "[console][rules]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    // Rules that do not build are not prepared.
    const auto broken = f.w.post_as(
        "/console/api/prepare", {{"action", "contract.deploy"}, {"source", "parties we\n"}}, owner);
    CHECK(broken.status == 422);

    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto prepared_answer =
        f.w.post_as("/console/api/prepare",
                    {{"action", "contract.deploy"}, {"source", lending_source()}}, owner);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = answer_of(prepared_answer);
    CHECK(prepared["summary"]["type"] == "contract-deploy");
    CHECK(prepared["summary"]["name"] == "Lending");
    CHECK(prepared["summary"]["code_sha256"].get<std::string>().size() == 64);
    REQUIRE(approve(f.w, owner, prepared, f.alice).status == 201);

    const auto listed = answer_of(f.w.get("/console/api/rules", owner));
    REQUIRE(listed["contracts"].size() == 1);
    const auto contract = listed["contracts"][0];
    CHECK(contract["name"] == "Lending");
    CHECK(contract["retired"] == false);

    const auto retire = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.retire"}, {"contract", contract["id"]}, {"reason", "replaced"}},
        owner);
    REQUIRE(retire.status == 200);
    CHECK(answer_of(retire)["summary"]["name"] == "Lending");
    REQUIRE(approve(f.w, owner, answer_of(retire), f.alice).status == 201);
    CHECK(answer_of(f.w.get("/console/api/rules", owner))["contracts"][0]["retired"] == true);
    // Retired once.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.retire"}, {"contract", contract["id"]}}, owner)
              .status == 409);
    // Only owners and admins deploy.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.deploy"}, {"source", lending_source()}}, member)
              .status == 403);
}

namespace {

std::string golden_source(const std::string& name) {
    std::ifstream in(std::filesystem::path(KANHE_TESTVECTORS_DIR).parent_path() / "tests" / "bo" /
                         "golden" / "form" / name / "source.bo",
                     std::ios::binary);
    std::stringstream out;
    out << in.rdbuf();
    return out.str();
}

/// Deploys rules with a tap; their contract's id.
std::string deploy(FirstRunWorld& f, const std::string& token, const std::string& source) {
    const auto prepared = f.w.post_as("/console/api/prepare",
                                      {{"action", "contract.deploy"}, {"source", source}}, token);
    REQUIRE(prepared.status == 200);
    const auto done = approve(f.w, token, answer_of(prepared), f.alice);
    REQUIRE(done.status == 201);
    return answer_of(done)["statement_id"].get<std::string>();
}

/// Prepares an intent and approves it with a tap: the statement's id.
std::string act(FirstRunWorld& f, const std::string& token, nlohmann::json intent) {
    const auto prepared = f.w.post_as("/console/api/prepare", intent, token);
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    CHECK(answer_of(prepared)["summary"]["dry_run"]["verdict"] == "accept");
    const auto done = approve(f.w, token, answer_of(prepared), f.alice);
    INFO(body(done));
    REQUIRE(done.status == 201);
    return answer_of(done)["statement_id"].get<std::string>();
}

} // namespace

TEST_CASE("a thing with rules: created, acted on, and answered by hand, each with a tap",
          "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, golden_source("requests"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string partner(64, '2');

    // The contract's page: what its calls take.
    const auto page = f.w.get("/console/api/rules/" + contract + "?language=zh-Hant-HK", owner);
    REQUIRE(page.status == 200);
    const auto calls = answer_of(page)["calls"];
    REQUIRE(calls.size() >= 3);
    CHECK(calls[0]["function"] == "create");
    std::vector<std::string> names;
    for (const auto& in : calls[0]["inputs"]) {
        names.push_back(in["name"].get<std::string>());
    }
    CHECK(names == std::vector<std::string>{"note", "we", "partner"});

    // Values that do not go into the call, each named.
    const auto bad = f.w.post_as("/console/api/prepare",
                                 {{"action", "contract.create"},
                                  {"contract", contract},
                                  {"function", "create"},
                                  {"values", {{"we", "xyz"}, {"partner", partner}}}},
                                 owner);
    CHECK(bad.status == 422);
    CHECK(answer_of(bad)["problems"].size() == 2);

    const std::string thing =
        act(f, owner,
            {{"action", "contract.create"},
             {"contract", contract},
             {"function", "create"},
             {"values", {{"note", "first"}, {"we", ours}, {"partner", partner}}}});
    auto view = answer_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "active");
    CHECK(view["instance"]["reference"].is_null());
    CHECK(view["case"].is_null());
    REQUIRE(view["history"].size() == 1);
    CHECK(view["history"][0]["function"] == "create");
    CHECK(view["history"][0]["in_person"] == true);
    CHECK(view["history"][0]["by"] == "Alice");
    CHECK(view["state"]["fields"].dump().find("first") != std::string::npos);
    CHECK(view["may_act"] == true);

    // An action that makes a request, then its answer by hand.
    const auto first_head = view["instance"]["head"];
    nlohmann::json share{{"action", "contract.call"},
                         {"instance", thing},
                         {"function", "share"},
                         {"expected_head", "0"}};
    CHECK(f.w.post_as("/console/api/prepare", share, owner).status == 409);
    share["expected_head"] = 0;
    CHECK(f.w.post_as("/console/api/prepare", share, owner).status == 409);
    share["expected_head"] = first_head;
    act(f, owner, share);
    view = answer_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "shared");
    REQUIRE(view["requests"].size() == 1);
    CHECK(view["requests"][0]["kind"] == "sync");
    CHECK(view["requests"][0]["delegated"] == true);
    const std::string request = view["requests"][0]["id"].get<std::string>();
    const auto work = answer_of(f.w.get("/console/api/automation?work=1", owner));
    REQUIRE(work["requests"].size() == 1);
    CHECK(work["requests"][0]["id"] == request);
    CHECK(work["requests"][0]["instance"] == thing);
    nlohmann::json reply{{"action", "request.answer"},
                         {"request", request},
                         {"status", "done"},
                         {"expected_head", first_head}};
    CHECK(f.w.post_as("/console/api/prepare", reply, owner).status == 409);
    reply["expected_head"] = view["instance"]["head"];
    act(f, owner, reply);
    CHECK(answer_of(f.w.get("/console/api/automation?work=1", owner))["requests"].empty());
    view = answer_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "synced");
    CHECK(view["requests"].empty());
    REQUIRE(view["history"].size() == 3);
    CHECK(view["history"][2]["answer"]["kind"] == "sync");
    CHECK(view["history"][2]["answer"]["call"] == view["history"][1]["index"]);
    // Answered once; and the contract refuses an action from the wrong
    // state, in the reader's words, before any tap.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "request.answer"}, {"request", request}, {"status", "done"}},
                      owner)
              .status == 409);
    const auto refused = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.call"}, {"instance", thing}, {"function", "share"}}, owner);
    CHECK(refused.status == 422);
    CHECK(answer_of(refused)["dry_run"]["verdict"] == "refuse");
    CHECK(answer_of(refused)["dry_run"]["code"].get<std::string>().starts_with("bo:"));

    // Its proof: every call, verified as anyone would.
    const auto made = proof(f.w, owner, {{"instance", thing}});
    REQUIRE(made.status == 200);
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    const auto report = kanhe::ledger::verify_contract_evidence(provider(), made.body, options);
    REQUIRE(report);

    // A viewer reads it, and acts on nothing.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(answer_of(f.w.get("/console/api/instances/" + thing, viewer))["may_act"] == false);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.call"}, {"instance", thing}, {"function", "close"}},
                      viewer)
              .status == 403);
    CHECK(f.w.get("/console/api/instances/" + std::string(64, '0'), owner).status == 404);
}

TEST_CASE("a case and its documents are exported at the tree reviewed together",
          "[console][instances][things]") {
    using Json = nlohmann::json;
    FirstRunWorld f;
    Served served(f);
    auto& ledger = served.session.ledger();
    const std::string owner = f.made["session"].get<std::string>();
    const auto viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto photo = kanhe::to_hex(register_photo(f, owner, "private contents").bytes());
    const auto contract = deploy(f, owner, golden_source("requests"));
    const Json create{{"action", "contract.create"},
                      {"contract", contract},
                      {"function", "create"},
                      {"reference", "review"},
                      {"values",
                       {{"note", "first"},
                        {"we", kanhe::to_hex(ledger.id().bytes())},
                        {"partner", std::string(64, '2')}}}};
    const auto instance = act(f, owner, create);
    const auto first = proof(f.w, owner, {{"instance", instance}});
    REQUIRE(first.status == 200);
    const auto before = served.session.state().statement_count();
    for (const Json& bad : Json::array({nullptr, -1, 0, "1", 1.5, false})) {
        CHECK(proof(f.w, owner, {{"instance", instance}, {"expected_statements", bad}}).status ==
              400);
    }
    CHECK(proof(f.w, owner, {{"record", photo}, {"expected_statements", "1"}}).status == 400);

    // The checkpoint covers the case and the photo, but another write has
    // advanced the ledger. An individual proof can still use the old tree.
    static_cast<void>(act(f, owner, create));
    const auto size = served.session.state().statement_count();
    REQUIRE(size > before);
    const Json request_case{{"instance", instance}, {"expected_statements", size}};
    const Json request_doc{{"record", photo}, {"expected_statements", size}};
    CHECK(proof(f.w, owner, {{"instance", instance}, {"expected_statements", before}}).status ==
          409);
    CHECK(proof(f.w, owner, {{"record", photo}, {"expected_statements", before}}).status == 409);
    CHECK(proof(f.w, viewer, {{"record", photo}}).status == 200);
    CHECK(proof(f.w, viewer, request_doc).status == 409);
    CHECK(proof(f.w, viewer,
                {{"record", photo}, {"expected_statements", size}, {"disclose", {"taken"}}})
              .status == 403);
    CHECK(proof(f.w, owner, request_case).status == 503);
    int checkpoints = 0;
    f.w.web.set_checkpointer([&](auto done) {
        ++checkpoints;
        http::Response r;
        r.status = 503;
        done(std::move(r));
    });
    CHECK(proof(f.w, viewer, request_case).status == 409);
    CHECK(checkpoints == 0);
    CHECK(proof(f.w, owner, request_case).status == 503);
    CHECK(checkpoints == 1);
    f.w.web.set_checkpointer([&](auto done) {
        ++checkpoints;
        REQUIRE(ledger.checkpoint(f.w.keys.open("log")));
        http::Response r;
        r.status = 200;
        done(std::move(r));
    });
    const auto refreshed = proof(f.w, owner, request_case);
    REQUIRE(refreshed.status == 200);
    CHECK(checkpoints == 2);
    const auto document = proof(f.w, viewer, request_doc);
    REQUIRE(document.status == 200);
    const auto decoded = kanhe::protocol::decode_bundle(document.body);
    REQUIRE(decoded);
    CHECK(decoded->disclosures.empty());
    const auto at = kanhe::protocol::parse_checkpoint(decoded->checkpoint);
    REQUIRE(at);
    CHECK(at->checkpoint.tree_size == ledger.size());
    CHECK(at->checkpoint.tree_size > size);
    CHECK(served.session.state().statement_count() == size);
    CHECK(proof(f.w, viewer, request_case).status == 200);
    CHECK(checkpoints == 2);

    // Neither a stale response from an evidence source nor an append while
    // the writer is preparing the answer can silently change the set.
    f.w.web.set_instance_evidence([&](const auto&, auto done) { done(first.body); });
    CHECK(proof(f.w, owner, request_case).status == 409);
    f.w.web.set_instance_evidence([&](const auto&, auto done) {
        static_cast<void>(act(f, owner, create));
        done(refreshed.body);
    });
    CHECK(proof(f.w, owner, request_case).status == 409);
}

TEST_CASE("a call that needs another ledger's consent is not prepared", "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, lending_source());
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string camera = act(f, owner,
                                   {{"action", "contract.create"},
                                    {"contract", contract},
                                    {"function", "create"},
                                    {"values", {{"name", "Camera X100"}, {"owner", ours}}}});
    const std::string friend_ledger(64, '7');
    const auto lend = f.w.post_as("/console/api/prepare",
                                  {{"action", "contract.call"},
                                   {"instance", camera},
                                   {"function", "lend"},
                                   {"values", {{"counterparty", friend_ledger}}}},
                                  owner);
    CHECK(lend.status == 409);
    const auto declined = answer_of(lend);
    CHECK(declined["error"]["code"] == "consent_needed");
    CHECK(declined["dry_run"]["needs"] == nlohmann::json::array({friend_ledger}));
}

TEST_CASE("a time rule that is due is shown, and called with a tap", "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, golden_source("time"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    // Due long ago: three days overdue now, so the rule suspends it.
    const std::string plan =
        act(f, owner,
            {{"action", "contract.create"},
             {"contract", contract},
             {"function", "create"},
             {"values", {{"due", "2026-01-01"}, {"we", ours}, {"customer", ours}}}});
    auto view = answer_of(f.w.get("/console/api/instances/" + plan, owner));
    REQUIRE(view["due"].size() == 1);
    CHECK(view["due"][0]["function"] == "when.suspend");
    const auto queue = answer_of(f.w.get("/console/api/automation?work=1", owner));
    REQUIRE(queue["due"].size() == 1);
    CHECK(queue["due"][0]["function"] == "when.suspend");
    CHECK(queue["due"][0]["time"].is_number_unsigned());
    CHECK(queue["due"][0]["time"] < queue["time"]);
    // The console's machine, which the node runs as the keeper, may make
    // that call: its delegation covers it.
    served.session.ledger().read_state([&](const kanhe::protocol::LedgerState& state) {
        std::optional<kanhe::protocol::Id> machine;
        for (const auto& [key, a] : state.actors()) {
            if (a.display_name == "console") {
                machine = kanhe::protocol::Id(a.id);
            }
        }
        REQUIRE(machine);
        kanhe::node::DueOptions options;
        options.now = kanhe::ledger::SystemClock{}.now();
        options.keeper = machine;
        options.expiries = false;
        const auto work = kanhe::node::find_due(provider(), state, options);
        REQUIRE(work);
        REQUIRE(work->rules.size() == 1);
        CHECK(work->rules[0].function == "when.suspend");
    });
    act(f, owner, {{"action", "contract.call"}, {"instance", plan}, {"function", "when.suspend"}});
    view = answer_of(f.w.get("/console/api/instances/" + plan, owner));
    CHECK(view["instance"]["status"] == "suspended");
}

namespace {

http::Response post_async(ConsoleWorld& w, const std::string& path, const std::string& token,
                          const nlohmann::json& body) {
    auto r = request("POST", path, "localhost:7470", w.origin);
    r.headers.emplace_back("authorization", "Bearer " + token);
    const std::string text = body.dump();
    r.body.assign(text.begin(), text.end());
    return handle_async(w, r);
}

/// Uploads a file to a console: its upload id.
std::string uploaded(ConsoleWorld& w, const std::string& token, const std::string& name,
                     const kanhe::Bytes& content) {
    const auto answer =
        upload(w, token, name,
               std::string_view(reinterpret_cast<const char*>(content.data()), content.size()));
    REQUIRE(answer.status == 200);
    return answer_of(answer)["upload"].get<std::string>();
}

} // namespace

TEST_CASE("consents by file between two consoles: proposed, consented, and recorded",
          "[console][exchange]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();
    const std::string bob_ledger = kanhe::to_hex(bob.session.state().ledger_id().bytes());
    const std::string alice_ledger = kanhe::to_hex(alice.session.state().ledger_id().bytes());

    // Alice's camera, and a loan to Bob that waits for his consent.
    const std::string contract = deploy(fa, a, lending_source());
    const std::string camera =
        act(fa, a,
            {{"action", "contract.create"},
             {"contract", contract},
             {"function", "create"},
             {"values", {{"name", "Camera X100"}, {"owner", alice_ledger}}}});
    const nlohmann::json lend{{"instance", camera},
                              {"function", "lend"},
                              {"values", {{"counterparty", bob_ledger}}},
                              {"note", "For your trip"}};
    const auto proposed = post_async(fa.w, "/console/api/exchange/proposal", a, lend);
    REQUIRE(proposed.status == 200);
    CHECK(header(proposed, "Content-Disposition").find(".kanhe") != std::string::npos);
    const auto proposal = kanhe::protocol::decode_exchange_file(proposed.body);
    REQUIRE(proposal);
    CHECK(proposal->kind == kanhe::protocol::ExchangeKind::proposal);
    REQUIRE(proposal->needs.size() == 1);
    CHECK(kanhe::to_hex(proposal->needs[0].bytes()) == bob_ledger);
    // A call that waits for no one is no proposal.
    const std::string lens = act(fa, a,
                                 {{"action", "contract.create"},
                                  {"contract", contract},
                                  {"function", "create"},
                                  {"values", {{"name", "Lens"}, {"owner", alice_ledger}}}});
    CHECK(post_async(fa.w, "/console/api/exchange/proposal", a,
                     {{"instance", lens}, {"function", "bring_back"}})
              .status == 422);

    // Bob reads it: verified, asked of his ledger, the call in the contract's words.
    const std::string on_bob = uploaded(fb.w, b, "lend.kanhe", proposed.body);
    const auto read =
        answer_of(fb.w.post_as("/console/api/exchange/read", {{"upload", on_bob}}, b));
    CHECK(read["kind"] == "proposal");
    CHECK(read["verified"] == true);
    CHECK(read["asks_us"] == true);
    CHECK(read["contract"] == "Lending");
    CHECK(read["note"] == "For your trip");
    CHECK(read["call"]["function"] == "lend");
    CHECK_FALSE(read["call"]["clauses"].empty());
    CHECK(read["state"]["fields"].dump().find("Camera X100") != std::string::npos);

    // He consents with a tap, and writes the consent file.
    const auto prepared = fb.w.post_as("/console/api/prepare",
                                       {{"action", "contract.consent"}, {"upload", on_bob}}, b);
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    CHECK(answer_of(prepared)["summary"]["consent"]["function"] == "lend");
    const auto consented = approve(fb.w, b, answer_of(prepared), fb.alice);
    REQUIRE(consented.status == 201);
    const std::string record = answer_of(consented)["statement_id"].get<std::string>();
    const auto answered = post_async(fb.w, "/console/api/exchange/consent", b,
                                     {{"record", record}, {"upload", on_bob}});
    REQUIRE(answered.status == 200);

    // Alice reads the consent, and records the loan with it.
    const std::string on_alice = uploaded(fa.w, a, "lend-consent.kanhe", answered.body);
    const auto consent =
        answer_of(fa.w.post_as("/console/api/exchange/read", {{"upload", on_alice}}, a));
    CHECK(consent["kind"] == "consent");
    CHECK(consent["verified"] == true);
    CHECK(consent["from"] == bob_ledger);
    CHECK(consent["for_us"] == true);
    CHECK(consent["current"] == true);
    CHECK(consent["in_person"] == true);
    act(fa, a,
        {{"action", "contract.call"},
         {"instance", camera},
         {"function", "lend"},
         {"consents", {on_alice}}});
    const auto view = answer_of(fa.w.get("/console/api/instances/" + camera, a));
    CHECK(view["instance"]["status"] == "lent");
    REQUIRE(view["history"].size() == 2);
    CHECK(view["history"][1]["consents"] == 1);

    // Used once: the thing has moved on. And a proposal not asking a ledger
    // is not consented to there.
    CHECK(fa.w.post_as("/console/api/prepare",
                       {{"action", "contract.call"}, {"consents", {on_alice}}}, a)
              .status == 409);
    const std::string own = uploaded(fa.w, a, "lend.kanhe", proposed.body);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "contract.consent"}, {"upload", own}}, a)
              .status == 409);
    // A consent file is not consented to, nor a proposal cited.
    CHECK(fb.w.post_as("/console/api/prepare",
                       {{"action", "contract.consent"},
                        {"upload", uploaded(fb.w, b, "c.kanhe", answered.body)}},
                       b)
              .status == 422);
    CHECK(
        fa.w.post_as("/console/api/prepare", {{"action", "contract.call"}, {"consents", {own}}}, a)
            .status == 409);
    const std::string junk = uploaded(fa.w, a, "junk.kanhe", kanhe::Bytes{1, 2, 3});
    CHECK(fa.w.post_as("/console/api/exchange/read", {{"upload", junk}}, a).status == 422);
}

TEST_CASE("two consoles become parties with one code each way", "[console][parties]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();

    const auto invited = fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a);
    REQUIRE(invited.status == 200);
    const std::string code = answer_of(invited)["code"].get<std::string>();
    CHECK(code.starts_with("khp_"));
    const auto read = kanhe::client::decode_invitation(code);
    REQUIRE(read);
    CHECK(read->ledger == alice.session.state().ledger_id());
    CHECK(read->url == std::optional<std::string>("http://localhost:7470"));
    // With the console's witness, for Bob to ask to cosign his checkpoints.
    CHECK(read->witness == std::optional(console::witness_public_key(fa.w.keys)));
    // One invitation per name.
    CHECK(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a).status == 409);

    const auto accepted =
        fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b);
    REQUIRE(accepted.status == 200);
    CHECK(answer_of(accepted)["organization"] == "Alice");
    const std::string reply = answer_of(accepted)["reply"].get<std::string>();
    // Alice accepts it under the name she invited him with: no code back.
    const auto back = fa.w.post_as("/console/api/parties", {{"accept", reply}, {"name", "bob"}}, a);
    REQUIRE(back.status == 200);
    CHECK(answer_of(back)["reply"].is_null());

    const auto listed = answer_of(fa.w.get("/console/api/parties", a));
    REQUIRE(listed["peers"].size() == 1);
    CHECK(listed["peers"][0]["name"] == "bob");
    CHECK(listed["peers"][0]["online"] == true);
    CHECK(listed["peers"][0]["ledger"] == kanhe::to_hex(bob.session.state().ledger_id().bytes()));
    CHECK(listed["waiting"].empty());
    // Bob's console is not listening here: the inbox says so, by party.
    const auto inbox = answer_of(fb.w.get("/console/api/inbox?refresh=1", b));
    CHECK(inbox["time"].is_number_unsigned());
    CHECK(inbox["inbox"].empty());
    REQUIRE(inbox["problems"].size() == 1);
    CHECK(inbox["problems"][0]["peer"] == "alice");

    // Refused: not a code, a name taken, a viewer.
    CHECK(fb.w.post_as("/console/api/parties", {{"accept", "khp_nonsense"}, {"name", "x"}}, b)
              .status == 400);
    CHECK(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b).status ==
          409);
    const std::string viewer = fb.w.session_for("Vera", console::Role::viewer);
    CHECK(fb.w.post_as("/console/api/parties", {{"invite", "carol"}}, viewer).status == 403);
    CHECK(fb.w.get("/console/api/parties", viewer).status == 200);
    // Removed: the peer and its token.
    CHECK(fa.w.post_as("/console/api/parties", {{"remove", "bob"}}, a).status == 200);
    CHECK(answer_of(fa.w.get("/console/api/parties", a))["peers"].empty());
}

namespace {

/// Answers a request through the asynchronous handle, waiting for an answer
/// that comes from another thread.
http::Response post_waiting(ConsoleWorld& w, const std::string& path, const std::string& token,
                            const nlohmann::json& body) {
    auto r = request("POST", path, "localhost:7470", w.origin);
    r.headers.emplace_back("authorization", "Bearer " + token);
    const std::string text = body.dump();
    r.body.assign(text.begin(), text.end());
    auto answered = std::make_shared<std::promise<http::Response>>();
    auto future = answered->get_future();
    w.web.handle(r,
                 [answered](http::Response response) { answered->set_value(std::move(response)); });
    REQUIRE(future.wait_for(std::chrono::seconds(60)) == std::future_status::ready);
    return future.get();
}

/// A record's evidence from a served ledger, as its node exports it.
kanhe::Bytes evidence_of(FirstRunWorld& f, Served& s, const std::string& record) {
    const auto log = f.w.keys.open("log");
    REQUIRE(s.session.ledger().checkpoint(log));
    const auto bundle =
        s.session.ledger().export_evidence(log, *kanhe::protocol::to_id(*kanhe::from_hex(record)));
    REQUIRE(bundle);
    return *kanhe::protocol::encode_bundle(*bundle);
}

/// Writes a file as a node or a poll would, its folder made first.
void put(const std::filesystem::path& path, const kanhe::Bytes& content) {
    std::filesystem::create_directories(path.parent_path());
    kanhe::client::write_file(path, content, true);
}

/// What a step's approval registered: its statement id.
std::string approved_id(ConsoleWorld& w, const std::string& token, const http::Response& prepared,
                        const kanhe::test::SoftPasskey& passkey) {
    REQUIRE(prepared.status == 200);
    const auto approved = approve(w, token, answer_of(prepared), passkey);
    REQUIRE(approved.status == 201);
    return answer_of(approved)["statement_id"].get<std::string>();
}

} // namespace

TEST_CASE("documents between two consoles: asked, granted, delivered, and accepted",
          "[console][access]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();
    const std::filesystem::path alice_dir = fa.w.dir.path;
    const std::filesystem::path bob_dir = fb.w.dir.path;
    // Parties, one code each way.
    const std::string code =
        answer_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        answer_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
    REQUIRE(
        fa.w.post_as("/console/api/parties", {{"accept", accepted["reply"]}, {"name", "bob"}}, a)
            .status == 200);
    const std::string photo = "the photo itself";
    const std::string record = kanhe::to_hex(register_photo(fa, a, photo).bytes());

    // Bob asks for it with a tap: a request on his ledger, its key kept
    // sealed to his vault key.
    auto ask = [&](nlohmann::json more) {
        nlohmann::json intent{{"action", "access.request"},
                              {"peer", "alice"},
                              {"record", record},
                              {"purpose", "insurance claim"}};
        intent.update(more);
        return fb.w.post_as("/console/api/prepare", intent, b);
    };
    CHECK(ask({{"peer", "carol"}}).status == 404);
    CHECK(ask({{"record", "1234"}}).status == 400);
    CHECK(ask({{"purpose", ""}}).status == 400);
    CHECK(ask({{"days", 0}}).status == 400);
    CHECK(ask({{"fields", "place"}}).status == 400);
    const auto asked = ask({{"fields", {"place"}}, {"days", 10}});
    REQUIRE(asked.status == 200);
    const auto terms = answer_of(asked)["summary"]["access"];
    CHECK(terms["kind"] == "request");
    CHECK(terms["record"] == record);
    CHECK(terms["fields"] == nlohmann::json{"place"});
    CHECK(terms["attachments"].is_null());
    const std::string request = approved_id(fb.w, b, asked, fb.alice);
    CHECK(std::filesystem::exists(bob_dir / "vault" / "access" / (request + ".cbor")));
    auto bobs = answer_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["time"].is_number_unsigned());
    REQUIRE(bobs["asked_by_us"].size() == 1);
    CHECK(bobs["asked_by_us"][0]["status"] == "waiting");
    CHECK(bobs["asked_by_us"][0]["peer"] == "alice");

    // It reaches Alice's inbox, as her node's POST /v1/access/requests keeps it.
    put(alice_dir / "access" / "inbox" / (request + ".cbor"), evidence_of(fb, bob, request));
    auto alices = answer_of(fa.w.get("/console/api/access", a));
    REQUIRE(alices["asked_of_us"].size() == 1);
    CHECK(alices["asked_of_us"][0]["request"] == request);
    CHECK(alices["asked_of_us"][0]["peer"] == "bob");
    CHECK(alices["asked_of_us"][0]["purpose"] == "insurance claim");
    CHECK(alices["asked_of_us"][0]["granted"] == false);
    const auto view = answer_of(fa.w.get("/console/api/access/requests/" + request, a));
    CHECK(view["may_grant"] == true);
    CHECK(
        view["fields"] ==
        nlohmann::json::parse(R"([{"name":"place","asked":true},{"name":"taken","asked":false}])"));
    REQUIRE(view["files"].size() == 1);
    CHECK(view["files"][0]["kept"] == true);
    CHECK(view["files"][0]["asked"] == true);

    // Alice grants the place and the photo with a tap, and delivers.
    auto grant = [&](nlohmann::json fields, nlohmann::json files) {
        return fa.w.post_as("/console/api/prepare",
                            {{"action", "access.grant"},
                             {"request", request},
                             {"fields", std::move(fields)},
                             {"files", std::move(files)},
                             {"days", 5}},
                            a);
    };
    CHECK(grant({"taken"}, nlohmann::json::array()).status == 400); // not asked
    CHECK(grant({"colour"}, nlohmann::json::array()).status == 400);
    CHECK(grant({"place"}, {"other.jpg"}).status == 400);
    const auto granting = grant({"place"}, {"photo.jpg"});
    REQUIRE(granting.status == 200);
    CHECK(answer_of(granting)["summary"]["access"]["fields"] == nlohmann::json{"place"});
    const std::string granted = approved_id(fa.w, a, granting, fa.alice);
    CHECK(answer_of(fa.w.get("/console/api/access", a))["granted"][0]["status"] == "not_delivered");
    const auto delivered =
        post_waiting(fa.w, "/console/api/access/deliver", a, {{"grant", granted}});
    REQUIRE(delivered.status == 200);
    const auto outbox = alice_dir / "access" / "outbox" / (request + ".cbor");
    REQUIRE(std::filesystem::exists(outbox));
    alices = answer_of(fa.w.get("/console/api/access", a));
    CHECK(alices["granted"][0]["status"] == "delivered");
    CHECK(alices["asked_of_us"][0]["granted"] == true);

    // Bob's console fetches it (as its poll would), and reads it verified.
    put(fb.w.state / "access" / (request + ".cbor"), kanhe::client::read_file(outbox));
    const auto arrived = answer_of(fb.w.get("/console/api/access", b))["asked_by_us"][0];
    CHECK(arrived["status"] == "delivered");
    CHECK(arrived["may_open"] == true);
    for (const auto role : {console::Role::viewer, console::Role::member}) {
        const auto reader = fb.w.session_for(role == console::Role::viewer ? "Vera" : "Max", role);
        const auto list = answer_of(fb.w.get("/console/api/access", reader));
        CHECK(list["asked_by_us"][0]["may_open"] == false);
        CHECK(fb.w.get("/console/api/access/deliveries/" + request, reader).status == 403);
    }
    const auto opened = answer_of(fb.w.get("/console/api/access/deliveries/" + request, b));
    CHECK(opened["organization"] == "Alice");
    CHECK(opened["record"] == record);
    CHECK(opened["fields"] ==
          nlohmann::json::parse(R"([{"name":"place","value":"Victoria Harbour"}])"));
    REQUIRE(opened["files"].size() == 1);
    CHECK(opened["accepted"] == false);
    const auto file = fb.w.get("/console/api/access/deliveries/" + request + "/files/0", b);
    REQUIRE(file.status == 200);
    CHECK(body(file) == photo);
    CHECK(fb.w.get("/console/api/access/deliveries/" + request + "/files/1", b).status == 404);

    // Bob accepts with a tap: a receipt on his ledger.
    const std::string receipt =
        approved_id(fb.w, b,
                    fb.w.post_as("/console/api/prepare",
                                 {{"action", "access.receipt"}, {"request", request}}, b),
                    fb.alice);
    bobs = answer_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["asked_by_us"][0]["status"] == "accepted");
    CHECK(bobs["asked_by_us"][0]["receipt"] == receipt);
    CHECK(answer_of(fb.w.get("/console/api/access/deliveries/" + request, b))["accepted"] == true);
    // The receipt reaches Alice, as her node's POST /v1/access/receipts keeps it.
    REQUIRE(kanhe::node::store_receipt(alice_dir,
                                       *kanhe::protocol::to_id(*kanhe::from_hex(granted)),
                                       evidence_of(fb, bob, receipt)));
    CHECK(answer_of(fa.w.get("/console/api/access", a))["granted"][0]["status"] == "acknowledged");

    // Sending needs the party online: Bob's alice has a URL nobody listens on.
    CHECK(post_waiting(fb.w, "/console/api/access/send", b, {{"record", request}}).status == 502);
    CHECK(post_waiting(fb.w, "/console/api/access/send", b, {{"record", record}}).status == 404);

    // Another request, dismissed: gone from the inbox, nothing recorded.
    const std::string again = approved_id(fb.w, b, ask({{"purpose", "curiosity"}}), fb.alice);
    put(alice_dir / "access" / "inbox" / (again + ".cbor"), evidence_of(fb, bob, again));
    const std::string viewer = fa.w.session_for("Vera", console::Role::viewer);
    CHECK(fa.w.post_as("/console/api/access/dismiss", {{"request", again}}, viewer).status == 403);
    CHECK(fa.w.get("/console/api/access/requests/" + again, viewer).status == 200);
    REQUIRE(fa.w.post_as("/console/api/access/dismiss", {{"request", again}}, a).status == 200);
    CHECK(answer_of(fa.w.get("/console/api/access", a))["asked_of_us"].size() == 1);
    CHECK(fa.w.post_as("/console/api/access/dismiss", {{"request", again}}, a).status == 404);
}

TEST_CASE("a question between two consoles: asked, answered with a claim, read, acknowledged",
          "[console][access][claims]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();
    const std::filesystem::path alice_dir = fa.w.dir.path;
    const std::string code =
        answer_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        answer_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
    REQUIRE(
        fa.w.post_as("/console/api/parties", {{"accept", accepted["reply"]}, {"name", "bob"}}, a)
            .status == 200);
    const std::string record = kanhe::to_hex(register_photo(fa, a, "the photo").bytes());

    // Bob asks whether the photo was taken before 2027, not for its fields:
    // no key is made, nothing will be sealed to him.
    auto condition = [](std::string field, std::string op, std::string value) {
        return nlohmann::json::array(
            {nlohmann::json{{"field", std::move(field)}, {"op", std::move(op)}, {"value", value}}});
    };
    auto ask = [&](nlohmann::json more) {
        nlohmann::json intent{{"action", "access.request"},
                              {"peer", "alice"},
                              {"record", record},
                              {"purpose", "insurance check"},
                              {"conditions", condition("taken", "<", "2027-01-01")}};
        intent.update(more);
        return fb.w.post_as("/console/api/prepare", intent, b);
    };
    CHECK(ask({{"fields", {"place"}}}).status == 400);
    CHECK(ask({{"conditions", nlohmann::json::array()}}).status == 400);
    CHECK(ask({{"conditions", condition("taken", "~", "x")}}).status == 400);
    const auto asked = ask(nlohmann::json::object());
    REQUIRE(asked.status == 200);
    const auto terms = answer_of(asked)["summary"]["access"];
    CHECK(terms["condition"] == "taken is below 2027-01-01");
    CHECK(terms["recipient"] == "");
    const std::string request = approved_id(fb.w, b, asked, fb.alice);
    CHECK_FALSE(std::filesystem::exists(fb.w.dir.path / "vault" / "access" / (request + ".cbor")));
    CHECK(answer_of(fb.w.get("/console/api/access", b))["asked_by_us"][0]["condition"] ==
          "taken is below 2027-01-01");

    // It reaches Alice: she sees the question, and that it holds as it stands.
    put(alice_dir / "access" / "inbox" / (request + ".cbor"), evidence_of(fb, bob, request));
    CHECK(answer_of(fa.w.get("/console/api/access", a))["asked_of_us"][0]["condition"] ==
          "taken is below 2027-01-01");
    const auto view = answer_of(fa.w.get("/console/api/access/requests/" + request, a));
    CHECK(view["condition"] == "taken is below 2027-01-01");
    CHECK(view["holds"] == true);
    CHECK(view["may_answer"] == true);
    CHECK(view["may_grant"] == false);
    // A question is answered, not granted.
    CHECK(fa.w.post_as("/console/api/prepare",
                       {{"action", "access.grant"}, {"request", request}, {"fields", {"taken"}}}, a)
              .status == 409);
    const std::string viewer = fa.w.session_for("Vera", console::Role::viewer);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "access.answer"}, {"request", request}},
                       viewer)
              .status == 403);

    // Alice answers with a tap: a claim naming the request, then kept for Bob.
    const auto answering = fa.w.post_as(
        "/console/api/prepare",
        {{"action", "access.answer"}, {"request", request}, {"subject", "the harbour photo"}}, a);
    REQUIRE(answering.status == 200);
    const auto summary = answer_of(answering)["summary"]["claim"];
    CHECK(summary["text"] == "taken is below 2027-01-01");
    CHECK(summary["holds"] == true);
    CHECK(summary["answers"] == request);
    const std::string claim = approved_id(fa.w, a, answering, fa.alice);
    CHECK(answer_of(fa.w.get("/console/api/access", a))["answered"][0]["status"] ==
          "not_delivered");
    CHECK(post_waiting(fa.w, "/console/api/access/deliver", viewer, {{"claim", claim}}).status ==
          403);
    REQUIRE(post_waiting(fa.w, "/console/api/access/deliver", a, {{"claim", claim}}).status == 200);
    const auto outbox = alice_dir / "access" / "outbox" / (request + ".cbor");
    REQUIRE(std::filesystem::exists(outbox));
    auto alices = answer_of(fa.w.get("/console/api/access", a));
    CHECK(alices["answered"][0]["status"] == "delivered");
    CHECK(alices["answered"][0]["peer"] == "bob");
    CHECK(alices["asked_of_us"][0]["granted"] == true);

    // Bob's console fetches it, and reads the answer verified: no fields.
    put(fb.w.state / "access" / (request + ".cbor"), kanhe::client::read_file(outbox));
    const auto opened = answer_of(fb.w.get("/console/api/access/deliveries/" + request, b));
    CHECK(opened["kind"] == "claim");
    CHECK(opened["organization"] == "Alice");
    CHECK(opened["text"] == "taken is below 2027-01-01");
    CHECK(opened["holds"] == true);
    CHECK(opened["subject"] == "the harbour photo");
    CHECK(opened["record"] == record);
    CHECK(opened["accepted"] == false);
    CHECK_FALSE(opened.dump().contains("2026-10-16"));

    // Bob acknowledges with a tap; the receipt names the claim.
    const auto receipting = fb.w.post_as("/console/api/prepare",
                                         {{"action", "access.receipt"}, {"request", request}}, b);
    REQUIRE(receipting.status == 200);
    CHECK(answer_of(receipting)["summary"]["access"]["grant"] == claim);
    const std::string receipt = approved_id(fb.w, b, receipting, fb.alice);
    const auto bobs = answer_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["asked_by_us"][0]["status"] == "accepted");
    CHECK(bobs["asked_by_us"][0]["receipt"] == receipt);
    REQUIRE(kanhe::node::store_receipt(alice_dir, *kanhe::protocol::to_id(*kanhe::from_hex(claim)),
                                       evidence_of(fb, bob, receipt)));
    CHECK(answer_of(fa.w.get("/console/api/access", a))["answered"][0]["status"] == "acknowledged");

    // A condition that does not hold is answered only on purpose.
    const std::string later = approved_id(
        fb.w, b, ask({{"purpose", "later"}, {"conditions", condition("taken", ">", "2027-01-01")}}),
        fb.alice);
    put(alice_dir / "access" / "inbox" / (later + ".cbor"), evidence_of(fb, bob, later));
    CHECK(answer_of(fa.w.get("/console/api/access/requests/" + later, a))["holds"] == false);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "access.answer"}, {"request", later}}, a)
              .status == 422);
    const auto no =
        fa.w.post_as("/console/api/prepare",
                     {{"action", "access.answer"}, {"request", later}, {"allow_no", true}}, a);
    REQUIRE(no.status == 200);
    CHECK(answer_of(no)["summary"]["claim"]["holds"] == false);

    // The console answers by itself where the kind lets it, once an owner
    // lets its machine; only what holds, and nothing else.
    auto answering_kind = photo_kind;
    answering_kind["answers"] = {"taken"};
    REQUIRE(fa.w.post_as("/console/api/kinds", answering_kind, a).status == 200);
    auto asking = [&](const std::string& purpose, nlohmann::json conditions) {
        const std::string id = approved_id(
            fb.w, b, ask({{"purpose", purpose}, {"conditions", std::move(conditions)}}), fb.alice);
        put(alice_dir / "access" / "inbox" / (id + ".cbor"), evidence_of(fb, bob, id));
        return id;
    };
    auto answered = [&](const std::string& id) {
        return std::filesystem::exists(alice_dir / "access" / "outbox" / (id + ".cbor"));
    };
    const std::string early = asking("early", condition("taken", "<", "2026-12-31"));
    fa.w.web.answer_questions();
    CHECK_FALSE(answered(early)); // not yet let
    auto listed = answer_of(fa.w.get("/console/api/access", a));
    CHECK(listed["answers_by_console"] == false);
    CHECK(listed["may_allow_answers"] == true);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "machine.answer"}}, viewer).status ==
          403);
    static_cast<void>(approved_id(
        fa.w, a, fa.w.post_as("/console/api/prepare", {{"action", "machine.answer"}}, a),
        fa.alice));
    listed = answer_of(fa.w.get("/console/api/access", a));
    CHECK(listed["answers_by_console"] == true);
    CHECK(listed["may_allow_answers"] == false);
    const std::string where = asking("where", condition("place", "exists", ""));
    fa.w.web.answer_questions();
    CHECK(answered(early));
    CHECK_FALSE(answered(where)); // a field the kind does not let it answer about
    CHECK_FALSE(answered(later)); // it does not hold: a person decides
    // The machine's answer, read by Bob: no passkey, the console's device.
    put(fb.w.state / "access" / (early + ".cbor"),
        kanhe::client::read_file(alice_dir / "access" / "outbox" / (early + ".cbor")));
    const auto automatic = answer_of(fb.w.get("/console/api/access/deliveries/" + early, b));
    CHECK(automatic["kind"] == "claim");
    CHECK(automatic["holds"] == true);
    CHECK_FALSE(automatic["answered_by"].get<std::string>().contains("present"));
    CHECK(body(fa.w.get("/console/api/activity", a)).contains("access.answered"));
}

TEST_CASE("a public witness follows a ledger only once it cosigns, within quotas",
          "[witness][public]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    REQUIRE(alice.session.ledger().checkpoint(fa.w.keys.open("log")));
    REQUIRE(bob.session.ledger().checkpoint(fb.w.keys.open("log")));
    TempDirectory dir;
    auto key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519);
    REQUIRE(key);
    kanhe::client::PublicWitnessLimits limits;
    limits.max_ledgers = 1;
    kanhe::client::PublicWitness witness(
        dir.path / "state", std::make_shared<kanhe::crypto::openssl::KeyPair>(std::move(*key)),
        "unit", limits);
    const kanhe::protocol::Timestamp t = 1'800'000'000'000;
    auto post = [&](const std::string& path, const kanhe::Bytes& body,
                    kanhe::protocol::Timestamp now) {
        http::Request r;
        r.method = "POST";
        r.target = r.path = path;
        r.body = body;
        const auto answer = witness.handle(r, "192.0.2.1", now);
        REQUIRE(answer);
        return *answer;
    };
    auto registration = [](const kanhe::ledger::Ledger& ledger, kanhe::Bytes request) {
        return *kanhe::client::encode_witness_registration({*ledger.entry(0), std::move(request)});
    };
    const auto bob_request =
        *kanhe::protocol::encode_cosign_request(*bob.session.ledger().cosign_request(0));

    // Not a registration, or one whose checkpoint the log key did not sign:
    // refused, and nothing followed.
    CHECK(post("/v1/witness/register", {1, 2, 3}, t).status == 400);
    auto forged = bob_request;
    forged[forged.size() - 1] ^= 0x01;
    CHECK(post("/v1/witness/register", registration(bob.session.ledger(), forged), t).status /
              100 ==
          4);
    // Alice's genesis with Bob's request: not that ledger's.
    CHECK(
        post("/v1/witness/register", registration(alice.session.ledger(), bob_request), t).status ==
        400);
    CHECK(witness.ledgers() == 0);
    CHECK(post("/v1/witness/cosign", bob_request, t).status == 404);

    // Registered: cosigned, and followed.
    const auto registered =
        post("/v1/witness/register", registration(bob.session.ledger(), bob_request), t);
    REQUIRE(registered.status == 201);
    CHECK(registered.content_type == "application/cose");
    CHECK(kanhe::protocol::parse_cosignature(registered.body));
    CHECK(witness.ledgers() == 1);
    // Asked again at once: wait.
    const auto soon = post("/v1/witness/cosign", bob_request, t + 1'000);
    CHECK(soon.status == 429);
    CHECK(std::ranges::find(soon.headers, std::pair<std::string, std::string>{
                                              "Retry-After", "59"}) != soon.headers.end());
    // After the interval: the same checkpoint cosigned again (a lost answer).
    CHECK(post("/v1/witness/cosign", bob_request, t + 61'000).status == 200);
    // Registering again is a cosign request like any other.
    CHECK(post("/v1/witness/register", registration(bob.session.ledger(), bob_request), t + 122'000)
              .status == 200);
    // As many ledgers as it takes: Alice's is refused.
    const auto alice_request =
        *kanhe::protocol::encode_cosign_request(*alice.session.ledger().cosign_request(0));
    CHECK(post("/v1/witness/register", registration(alice.session.ledger(), alice_request), t)
              .status == 503);

    http::Request info;
    info.method = "GET";
    info.target = info.path = "/v1/witness";
    const auto described = nlohmann::json::parse(body(*witness.handle(info, "192.0.2.1", t)));
    CHECK(described["name"] == "unit");
    CHECK(described["ledgers"] == 1);
    info.path = "/v1/status";
    CHECK_FALSE(witness.handle(info, "192.0.2.1", t));
    info.path = "/v1/witness/register";
    CHECK(witness.handle(info, "192.0.2.1", t)->status == 405);
}

TEST_CASE("a public witness counts callers by address: IPv6 by its /64, a proxy's only if local",
          "[witness][public]") {
    using kanhe::client::forwarded_address;
    using kanhe::client::quota_address;
    CHECK(quota_address("192.0.2.1") == "192.0.2.1");
    CHECK(quota_address("::ffff:192.0.2.1") == "192.0.2.1");
    CHECK(quota_address("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64");
    CHECK(quota_address("2001:DB8:1:2::9") == "2001:db8:1:2::/64");
    CHECK(quota_address("2001:db8::1") == "2001:db8:0:0::/64");
    CHECK(quota_address("::1") == "0:0:0:0::/64");
    CHECK(quota_address("fe80::1%eth0") == "fe80:0:0:0::/64");
    CHECK(quota_address("1:2:3:4:5:6:192.0.2.1") == "1:2:3:4::/64");
    // Not an address: as it is.
    for (const std::string other : {"-", "relay", "", "1.2.3", "1.2.3.256", "01.2.3.4", "1.2.3.4.",
                                    "1::2::3", ":::", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8",
                                    "12345::", "g::", ":1::", "::1:", "1.2.3.4::"}) {
        INFO(other);
        CHECK(quota_address(other) == other);
    }

    // Behind a proxy on this host: the address it appended, taken from a
    // loopback connection only; anything else leaves the connection's.
    auto carrying = [](std::vector<std::pair<std::string, std::string>> headers) {
        http::Request r;
        r.headers = std::move(headers);
        return r;
    };
    const auto proxied = carrying({{"x-forwarded-for", "198.51.100.9, 203.0.113.5"}});
    CHECK(forwarded_address(proxied, "127.0.0.1") == "203.0.113.5");
    CHECK(forwarded_address(proxied, "::1") == "203.0.113.5");
    CHECK(forwarded_address(proxied, "::ffff:127.0.0.1") == "203.0.113.5");
    CHECK(forwarded_address(proxied, "192.0.2.1") == "192.0.2.1");
    CHECK(forwarded_address(proxied, "2001:db8::1") == "2001:db8::1");
    CHECK(forwarded_address(
              carrying({{"x-forwarded-for", "203.0.113.5"}, {"x-forwarded-for", " 2001:db8::7 "}}),
              "127.0.0.1") == "2001:db8::7");
    CHECK(forwarded_address(carrying({{"x-forwarded-for", "unknown"}}), "127.0.0.1") ==
          "127.0.0.1");
    CHECK(forwarded_address(carrying({{"x-forwarded-for", "203.0.113.5:4711"}}), "127.0.0.1") ==
          "127.0.0.1");
    CHECK(forwarded_address(carrying({}), "127.0.0.1") == "127.0.0.1");

    // The quota by caller: every attempt it counts (here a genesis entry
    // that is not one) spends that caller's share, and no one else's.
    FirstRunWorld f;
    Served served(f);
    REQUIRE(served.session.ledger().checkpoint(f.w.keys.open("log")));
    TempDirectory dir;
    auto key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519);
    REQUIRE(key);
    kanhe::client::PublicWitnessLimits limits;
    limits.registrations_per_day = 1;
    kanhe::client::PublicWitness witness(
        dir.path / "state", std::make_shared<kanhe::crypto::openssl::KeyPair>(std::move(*key)),
        "unit", limits);
    const auto attempt = *kanhe::client::encode_witness_registration(
        {kanhe::Bytes{1, 2, 3},
         *kanhe::protocol::encode_cosign_request(*served.session.ledger().cosign_request(0))});
    kanhe::protocol::Timestamp now = 1'800'000'000'000;
    auto status_from = [&](std::string_view address) {
        http::Request r;
        r.method = "POST";
        r.target = r.path = "/v1/witness/register";
        r.body = attempt;
        const auto answer = witness.handle(r, address, now);
        REQUIRE(answer);
        return answer->status;
    };
    CHECK(status_from("2001:db8:1:2::1") == 400);
    CHECK(status_from("2001:db8:1:2:ffff::9") == 429); // the same /64
    CHECK(status_from("2001:db8:1:3::1") == 400);      // another one
    CHECK(status_from("::ffff:192.0.2.7") == 400);
    CHECK(status_from("192.0.2.7") == 429); // the same IPv4 address
    CHECK(status_from("192.0.2.8") == 400);
    // The next day, each has its share again.
    now += 24 * 60 * minute;
    CHECK(status_from("2001:db8:1:2:ffff::9") == 400);
    CHECK(witness.ledgers() == 0);
}

TEST_CASE("a relay carries sealed requests and answers between witnessed ledgers", "[relay]") {
    using kanhe::client::RelayId;
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const auto alice_log = fa.w.keys.open("log");
    const auto bob_log = fb.w.keys.open("log");
    REQUIRE(alice.session.ledger().checkpoint(alice_log));
    REQUIRE(bob.session.ledger().checkpoint(bob_log));
    const auto a = alice.session.state().ledger_id();
    const auto b = bob.session.state().ledger_id();
    TempDirectory dir;
    const kanhe::protocol::Timestamp t = 1'800'000'000'000;
    // Both registered with the server's public witness, which the relay
    // reads their log keys from.
    auto witness_key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519);
    REQUIRE(witness_key);
    kanhe::client::PublicWitness witness(
        dir.path / "state",
        std::make_shared<kanhe::crypto::openssl::KeyPair>(std::move(*witness_key)), "w", {});
    for (const kanhe::ledger::Ledger* ledger : {&alice.session.ledger(), &bob.session.ledger()}) {
        http::Request r;
        r.method = "POST";
        r.target = r.path = "/v1/witness/register";
        r.body = *kanhe::client::encode_witness_registration(
            {*ledger->entry(0),
             *kanhe::protocol::encode_cosign_request(*ledger->cosign_request(0))});
        REQUIRE(witness.handle(r, "192.0.2.1", t)->status == 201);
    }
    kanhe::client::RelayLimits limits;
    limits.mailbox_messages = 3;
    kanhe::client::Relay relay(dir.path / "relay", dir.path / "state", limits);
    std::optional<http::Response> got;
    auto call = [&](const std::string& method, const std::string& path, kanhe::Bytes body,
                    std::optional<std::string> authorization, kanhe::protocol::Timestamp now) {
        http::Request r;
        r.method = method;
        r.target = path;
        r.path = path.substr(0, path.find('?'));
        if (const auto q = path.find('?'); q != std::string::npos) {
            std::string query = path.substr(q + 1);
            while (!query.empty()) {
                const std::string pair = query.substr(0, query.find('&'));
                query =
                    query.find('&') == std::string::npos ? "" : query.substr(query.find('&') + 1);
                r.query[pair.substr(0, pair.find('='))] = pair.substr(pair.find('=') + 1);
            }
        }
        if (authorization) {
            r.headers.emplace_back("authorization", *authorization);
        }
        r.body = std::move(body);
        got.reset();
        CHECK(relay.handle(r, now, [&](http::Response response) { got = std::move(response); }));
        return got;
    };
    auto auth = [&](const kanhe::crypto::Signer& log, const kanhe::protocol::Id& ledger,
                    kanhe::protocol::Timestamp now) {
        return *kanhe::client::relay_authorization(log, ledger, now);
    };
    auto messages = [](const http::Response& r) {
        std::vector<kanhe::client::RelayMessage> out;
        const auto list = kanhe::cbor::decode(r.body);
        REQUIRE(list);
        for (const auto& item : *list->as_array()) {
            auto m = kanhe::client::parse_relay_message(*item.as_bytes());
            REQUIRE(m);
            out.push_back(std::move(*m));
        }
        return out;
    };
    const std::string mailbox_a = "/v1/relay/messages?to=" + kanhe::to_hex(a.bytes());
    const std::string mailbox_b = "/v1/relay/messages?to=" + kanhe::to_hex(b.bytes());

    // Alice asks Bob's API for his genesis entry, sealed to his relay key.
    auto bob_relay_key = kanhe::crypto::openssl::HpkeKey::generate();
    auto answer_key = kanhe::crypto::openssl::HpkeKey::generate();
    REQUIRE(bob_relay_key);
    REQUIRE(answer_key);
    const RelayId id{1, 2, 3};
    const kanhe::client::RelayRequest request{
        "GET",
        "/v1/genesis",
        "",
        {},
        "kht_peer-token",
        kanhe::Bytes(answer_key->public_key().begin(), answer_key->public_key().end())};
    kanhe::client::RelayEnvelope envelope{
        b,
        a,
        id,
        *kanhe::client::seal_relay_request(bob_relay_key->public_key(), b, a, id, request),
        std::nullopt,
        t + 60'000};
    // Signed by another ledger's key, it is refused.
    CHECK(call("POST", "/v1/relay/messages", *kanhe::client::sign_relay_message(bob_log, envelope),
               std::nullopt, t)
              ->status == 422);
    REQUIRE(call("POST", "/v1/relay/messages",
                 *kanhe::client::sign_relay_message(alice_log, envelope), std::nullopt, t)
                ->status == 201);
    // Sent again: kept once.
    CHECK(call("POST", "/v1/relay/messages",
               *kanhe::client::sign_relay_message(alice_log, envelope), std::nullopt, t)
              ->status == 200);
    CHECK(relay.mailbox(b).first == 1);

    // Only Bob reads his mailbox, with a fresh signed fetch.
    CHECK(call("GET", mailbox_b, {}, std::nullopt, t)->status == 401);
    CHECK(call("GET", mailbox_b, {}, auth(alice_log, b, t), t)->status == 401);
    CHECK(call("GET", mailbox_b, {}, auth(bob_log, b, t - 6 * 60'000), t)->status == 401);
    const auto fetched = call("GET", mailbox_b, {}, auth(bob_log, b, t), t);
    REQUIRE(fetched->status == 200);
    const auto inbox = messages(*fetched);
    REQUIRE(inbox.size() == 1);
    CHECK_FALSE(kanhe::client::open_relay_request(*answer_key, inbox[0].envelope));
    const auto opened = kanhe::client::open_relay_request(*bob_relay_key, inbox[0].envelope);
    REQUIRE(opened);
    CHECK(opened->path == "/v1/genesis");
    CHECK(opened->token == "kht_peer-token");
    // A relayed request becomes an HTTP request again: what could not be
    // one as it is, or could be more than one, is no relayed request.
    const auto opens = [&](std::string method, std::string path, std::string type,
                           std::string token) {
        const kanhe::client::RelayRequest odd{std::move(method), std::move(path),
                                              std::move(type),   {},
                                              std::move(token),  request.answer_key};
        const kanhe::client::RelayEnvelope sealed{
            b,
            a,
            id,
            *kanhe::client::seal_relay_request(bob_relay_key->public_key(), b, a, id, odd),
            std::nullopt,
            t + 60'000};
        return kanhe::client::open_relay_request(*bob_relay_key, sealed).has_value();
    };
    CHECK(opens("POST", "/v1/access/requests?to=1", "application/cbor", "kht_peer-token"));
    CHECK(opens("DELETE", "/v1/relay/messages/00", "", ""));
    CHECK_FALSE(opens("POST /console/api/unlock HTTP/1.1\r\nHost: 127.0.0.1:8400\r\n\r\nGET",
                      "/v1/genesis", "", ""));
    CHECK_FALSE(opens("get", "/v1/genesis", "", ""));
    CHECK_FALSE(opens("CONNECT", "/v1/genesis", "", ""));
    CHECK_FALSE(opens("GET", "/console/api/session", "", ""));
    CHECK_FALSE(opens("GET", "/v1/genesis HTTP/1.1\r\nHost: x", "", ""));
    CHECK_FALSE(opens("GET", "/v1/gen esis", "", ""));
    CHECK_FALSE(opens("GET", "/v1/genesis", "text/plain\r\nOrigin: http://127.0.0.1", ""));
    CHECK_FALSE(opens("GET", "/v1/genesis", "", "kht_x\r\nOrigin: http://127.0.0.1"));
    CHECK_FALSE(opens("GET", "/v1/genesis", "", "kht x"));

    // Alice waits for the answer: a long poll that the answer ends.
    REQUIRE_FALSE(call("GET", mailbox_a + "&wait=20", {}, auth(alice_log, a, t), t));
    std::optional<http::Response> woken;
    {
        http::Request r;
        r.method = "GET";
        r.target = mailbox_a + "&wait=20";
        r.path = "/v1/relay/messages";
        r.query["to"] = kanhe::to_hex(a.bytes());
        r.query["wait"] = "20";
        r.headers.emplace_back("authorization", auth(alice_log, a, t));
        CHECK(relay.handle(r, t, [&](http::Response response) { woken = std::move(response); }));
        CHECK_FALSE(woken);
    }
    const RelayId answer_id{9, 9};
    const kanhe::client::RelayAnswer reply{200, "application/cbor", {0xa0}};
    const kanhe::client::RelayEnvelope back{
        a,  b,         answer_id, *kanhe::client::seal_relay_answer(*opened, b, a, id, reply),
        id, t + 60'000};
    REQUIRE(call("POST", "/v1/relay/messages", *kanhe::client::sign_relay_message(bob_log, back),
                 std::nullopt, t + 1'000)
                ->status == 201);
    REQUIRE(woken);
    const auto answers = messages(*woken);
    REQUIRE(answers.size() == 1);
    CHECK(answers[0].envelope.answers == id);
    const auto read =
        kanhe::client::open_relay_answer(*answer_key, b, a, id, answers[0].envelope.sealed);
    REQUIRE(read);
    CHECK(read->status == 200);
    CHECK(read->body == kanhe::Bytes{0xa0});
    // Bound to its request: under another id it does not open.
    CHECK_FALSE(
        kanhe::client::open_relay_answer(*answer_key, b, a, answer_id, answers[0].envelope.sealed));

    // Taken: gone from the mailbox.
    const std::string taken = "/v1/relay/messages/" + kanhe::to_hex(kanhe::ByteView(answer_id)) +
                              "?to=" + kanhe::to_hex(a.bytes());
    CHECK(call("DELETE", taken, {}, auth(bob_log, a, t), t)->status == 401);
    CHECK(call("DELETE", taken, {}, auth(alice_log, a, t), t)->status == 200);
    CHECK(relay.mailbox(a).first == 0);
    // A long poll with nothing coming ends empty.
    {
        http::Request r;
        r.method = "GET";
        r.path = "/v1/relay/messages";
        r.query["to"] = kanhe::to_hex(a.bytes());
        r.query["wait"] = "5";
        r.headers.emplace_back("authorization", auth(alice_log, a, t));
        std::optional<http::Response> late;
        CHECK(relay.handle(r, t, [&](http::Response response) { late = std::move(response); }));
        relay.tick(t + 4'000);
        CHECK_FALSE(late);
        relay.tick(t + 6'000);
        REQUIRE(late);
        CHECK(messages(*late).empty());
    }

    // A message past its time is refused, and one that waits past it goes.
    envelope.id = RelayId{7};
    envelope.until = t - 1;
    CHECK(call("POST", "/v1/relay/messages",
               *kanhe::client::sign_relay_message(alice_log, envelope), std::nullopt, t)
              ->status == 422);
    envelope.until = t + 30'000;
    REQUIRE(call("POST", "/v1/relay/messages",
                 *kanhe::client::sign_relay_message(alice_log, envelope), std::nullopt, t)
                ->status == 201);
    CHECK(relay.mailbox(b).first == 2);
    CHECK(messages(*call("GET", mailbox_b, {}, auth(bob_log, b, t + 31'000), t + 31'000)).size() ==
          1);
    REQUIRE(call("DELETE",
                 "/v1/relay/messages/" + kanhe::to_hex(kanhe::ByteView(RelayId{7})) +
                     "?to=" + kanhe::to_hex(b.bytes()),
                 {}, auth(bob_log, b, t + 31'000), t + 31'000)
                ->status == 404); // gone with its time
    envelope.until = t + 60'000;

    // Quotas: three messages in a mailbox.
    for (std::uint8_t n = 10; n < 13; ++n) {
        envelope.id = RelayId{n};
        CHECK(call("POST", "/v1/relay/messages",
                   *kanhe::client::sign_relay_message(alice_log, envelope), std::nullopt, t)
                  ->status == (n < 12 ? 201 : 429));
    }
    // Kept 14 days at most.
    relay.tick(t + 15 * 24 * 60 * 60'000LL);
    CHECK(relay.mailbox(b).first == 0);
    // Not a message.
    CHECK(call("POST", "/v1/relay/messages", {1, 2, 3}, std::nullopt, t)->status == 400);
}

TEST_CASE("a console witnesses its parties' ledgers, and refuses a fork", "[console][witness]") {
    FirstRunWorld fa;
    Served alice(fa);
    FirstRunWorld fb;
    Served bob(fb);
    const std::string a = fa.made["session"].get<std::string>();
    const std::string b = fb.made["session"].get<std::string>();
    const std::string code =
        answer_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        answer_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
    REQUIRE(
        fa.w.post_as("/console/api/parties", {{"accept", accepted["reply"]}, {"name", "bob"}}, a)
            .status == 200);

    // Alice follows Bob's ledger from its genesis, as her poll does from his
    // API: pinned to his ledger id.
    kanhe::Bytes genesis;
    REQUIRE(bob.session.ledger().visit_entry(
        0, [&](kanhe::ByteView e) { genesis.assign(e.begin(), e.end()); }));
    const auto bob_id = bob.session.state().ledger_id();
    CHECK_THROWS(
        kanhe::client::state_from_genesis(genesis, "bob", alice.session.state().ledger_id()));
    kanhe::client::add_witnessed(fa.w.state / "witness",
                                 kanhe::client::state_from_genesis(genesis, "bob", bob_id));

    const auto root = fb.w.keys.open("root");
    const auto log = fb.w.keys.open("log");
    auto cosign = [&](const kanhe::ledger::Ledger& ledger, std::uint64_t old) {
        const auto request = ledger.cosign_request(old);
        REQUIRE(request);
        return fa.w.web.witness_cosign(*kanhe::protocol::encode_cosign_request(*request));
    };
    auto device = [](const std::string& name) {
        return kanhe::protocol::ActorRegisterBody{
            kanhe::protocol::ActorKind::device, name,
            kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ed25519)->public_key(),
            std::nullopt, std::nullopt};
    };
    REQUIRE(bob.session.ledger().checkpoint(log));
    // A copy of Bob's ledger from here, to go another way.
    TempDirectory fork;
    for (const auto& e : std::filesystem::recursive_directory_iterator(fb.w.dir.path)) {
        const auto to = fork.path / "ledger" / std::filesystem::relative(e.path(), fb.w.dir.path);
        if (e.is_directory()) {
            std::filesystem::create_directories(to);
        } else if (e.is_regular_file()) {
            std::filesystem::create_directories(to.parent_path());
            std::filesystem::copy_file(e.path(), to);
        }
    }

    // Bob's checkpoint, cosigned; the cosignature verifies with Alice's
    // witness key, which her code gave him.
    const auto first = cosign(bob.session.ledger(), 0);
    REQUIRE(first);
    const auto witness = console::witness_public_key(fa.w.keys);
    REQUIRE(bob.session.ledger().add_cosignature(*first, witness));
    // His ledger goes on, and is cosigned again from where she left it.
    static_cast<void>(bob.session.submit(root, device("printer"), std::nullopt));
    REQUIRE(bob.session.ledger().checkpoint(log));
    const std::uint64_t cosigned = bob.session.ledger().latest_checkpoint()->checkpoint.tree_size;
    const auto second =
        cosign(bob.session.ledger(), (*bob.session.ledger().last_cosigned(witness))->tree_size);
    REQUIRE(second);
    REQUIRE(bob.session.ledger().add_cosignature(*second, witness));
    CHECK((*bob.session.ledger().last_cosigned(witness))->tree_size == cosigned);
    auto view = answer_of(fa.w.get("/console/api/parties", a))["peers"][0];
    CHECK(view["we_witness"]["size"] == cosigned);
    CHECK_FALSE(view["we_witness"].contains("refused"));
    // Bob's code gave Alice his witness key: he has cosigned nothing of hers yet.
    CHECK(view["witnesses_us"]["size"] == 0);

    // The copy goes another way: the same size, another history. Refused,
    // and the Parties screen says so.
    {
        kanhe::client::Session forked(kanhe::client::Location{fork.path / "ledger"});
        static_cast<void>(forked.submit(root, device("scanner"), std::nullopt));
        REQUIRE(forked.ledger().checkpoint(log));
        REQUIRE(forked.ledger().latest_checkpoint()->checkpoint.tree_size == cosigned);
        const auto refused = cosign(forked.ledger(), cosigned);
        REQUIRE_FALSE(refused);
        CHECK(refused.error().code == kanhe::Errc::verification_failed);
    }
    view = answer_of(fa.w.get("/console/api/parties", a))["peers"][0];
    CHECK(view["we_witness"]["size"] == cosigned);
    CHECK(view["we_witness"]["refused"].is_string());
    // Bob's own next checkpoint is still cosigned, and clears it.
    static_cast<void>(bob.session.submit(root, device("plotter"), std::nullopt));
    REQUIRE(bob.session.ledger().checkpoint(log));
    REQUIRE(cosign(bob.session.ledger(), cosigned));
    CHECK_FALSE(answer_of(fa.w.get("/console/api/parties", a))["peers"][0]["we_witness"].contains(
        "refused"));

    // Locked, the witness cosigns nothing.
    fa.w.keys.lock();
    CHECK_FALSE(cosign(bob.session.ledger(), cosigned));
}

TEST_CASE("what someone may do: the kinds chosen bound every document statement",
          "[console][people]") {
    using kanhe::protocol::StatementType;
    console::Permissions endorse;
    endorse.endorse = true;
    endorse.kinds = std::vector<std::string>{"example.document/1"};
    const auto scope = console::scope_of(endorse);
    CHECK(scope.statement_types == std::vector{StatementType::record_endorse});
    REQUIRE(scope.record_types);
    CHECK(std::ranges::contains(*scope.record_types, std::string("example.document/1")));
    const auto read = console::permissions_of(scope);
    CHECK(read.endorse);
    CHECK_FALSE(read.register_documents);
    CHECK(read.kinds == std::vector<std::string>{"example.document/1"});
    // Of any kind: no list at all.
    endorse.kinds.reset();
    CHECK_FALSE(console::scope_of(endorse).record_types);
    // Acting registers the mechanisms' records, and one list bounds every
    // record statement: endorsing documents then takes registering them.
    endorse.act = true;
    CHECK_THROWS_AS(console::scope_of(endorse), std::invalid_argument);
    endorse.register_documents = true;
    CHECK_FALSE(console::scope_of(endorse).record_types);
}

TEST_CASE("people: invited, approved with three taps, and acting in person within what they may",
          "[console][people]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const auto photo = register_photo(f, owner, "the photo itself");
    static_cast<void>(photo);

    // Invited: a link for Bob, who registers a passkey on his own device.
    const auto invited =
        f.w.post_as("/console/api/people", {{"invite", "Bob"}, {"role", "member"}}, owner);
    REQUIRE(invited.status == 200);
    const std::string link = answer_of(invited)["link"].get<std::string>();
    REQUIRE(link.starts_with("http://localhost:7470/console/#/enroll/khi_"));
    const auto bob_key = passkey(2);
    const auto enrolled = f.w.enroll(bob_key, link.substr(link.find("khi_")), "Bob");
    REQUIRE(enrolled.status == 200);
    const std::string bob = answer_of(enrolled)["session"].get<std::string>();
    auto person = [&](const std::string& name) {
        for (const auto& u : answer_of(f.w.get("/console/api/people", owner))["users"]) {
            if (u["name"] == name) {
                return u;
            }
        }
        FAIL("no such user");
        return nlohmann::json();
    };
    CHECK(person("Bob")["step"] == "actor");
    // Bob cannot approve himself, nor manage people.
    CHECK(f.w.post_as("/console/api/prepare", {{"action", "person.register"}, {"user", "Bob"}}, bob)
              .status == 403);
    CHECK(f.w.post_as("/console/api/people", {{"invite", "Carol"}}, bob).status == 403);
    CHECK(f.w.get("/console/api/tokens", bob).status == 403);

    // The owner approves him: his actor, his passkey, what he may do.
    auto step = [&](nlohmann::json intent) {
        const auto prepared = f.w.post_as("/console/api/prepare", intent, owner);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        const auto approved = approve(f.w, owner, answer_of(prepared), f.alice);
        INFO(body(approved));
        REQUIRE(approved.status == 201);
        return answer_of(prepared)["summary"];
    };
    const auto registered = step({{"action", "person.register"}, {"user", "Bob"}});
    CHECK(registered["type"] == "actor-register");
    CHECK(registered["display_name"] == "Bob");
    CHECK(person("Bob")["step"] == "presence");
    CHECK(
        f.w.post_as("/console/api/prepare", {{"action", "person.register"}, {"user", "Bob"}}, owner)
            .status == 409);
    const auto presence = step({{"action", "person.presence"}, {"user", "Bob"}});
    REQUIRE(presence["credentials"].size() == 1);
    CHECK(person("Bob")["step"] == "delegation");
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "person.delegate"}, {"user", "Bob"}, {"may", {{"people", true}}}},
                      owner)
              .status == 409); // a member does not manage people
    CHECK(
        f.w.post_as(
               "/console/api/prepare",
               {{"action", "person.delegate"}, {"user", "Bob"}, {"may", nlohmann::json::object()}},
               owner)
            .status == 400); // nothing at all
    const auto granted = step({{"action", "person.delegate"},
                               {"user", "Bob"},
                               {"may", {{"register", true}, {"kinds", {"example.org.photo/1"}}}}});
    CHECK(granted["scope"]["require_presence"] == true);
    CHECK(granted["scope"]["may_delegate"] == false);
    const auto bob_view = person("Bob");
    CHECK(bob_view["step"] == "active");
    REQUIRE(bob_view["delegations"].size() == 1);
    CHECK(bob_view["delegations"][0]["register"] == true);
    CHECK(bob_view["delegations"][0]["kinds"] == nlohmann::json{"example.org.photo/1"});
    CHECK(bob_view["delegations"][0]["in_person"] == true);

    // Bob registers a photo with his own tap; the ledger checks his presence.
    auto bob_registers = [&] {
        const auto file = nlohmann::json::parse(body(upload(f.w, bob, "mine.jpg", "Bob's photo")));
        return f.w.post_as("/console/api/prepare",
                           {{"action", "record.register"},
                            {"kind", "example.org.photo/1"},
                            {"fields", {{"place", "Kowloon"}}},
                            {"files", {file["upload"]}}},
                           bob);
    };
    const auto prepared = bob_registers();
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    const auto approved = approve(f.w, bob, answer_of(prepared), bob_key);
    INFO(body(approved));
    CHECK(approved.status == 201);
    // Endorsing is not his to do.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "record.endorse"},
                       {"record", kanhe::to_hex(photo.bytes())},
                       {"role", "checked"}},
                      bob)
              .status == 409);

    // Withdrawn on the ledger: he may no longer register.
    const std::string delegation = bob_view["delegations"][0]["id"].get<std::string>();
    step({{"action", "delegation.revoke"}, {"delegation", delegation}});
    CHECK(person("Bob")["step"] == "delegation");
    CHECK(bob_registers().status == 409);

    // Roles: the only owner stays one; Bob becomes an admin, then is removed.
    CHECK(f.w.post_as("/console/api/people", {{"role", "Alice"}, {"to", "member"}}, owner).status ==
          409);
    CHECK(f.w.post_as("/console/api/people", {{"role", "Bob"}, {"to", "admin"}}, owner).status ==
          200);
    CHECK(f.w.get("/console/api/tokens", bob).status == 200);
    CHECK(f.w.post_as("/console/api/people", {{"role", "Bob"}, {"to", "owner"}}, bob).status ==
          403);
    REQUIRE(f.w.post_as("/console/api/people", {{"remove", "Bob"}}, owner).status == 200);
    // His sessions end with him: a new Bob, an admin, is someone else.
    const auto again =
        f.w.post_as("/console/api/people", {{"invite", "Bob"}, {"role", "admin"}}, owner);
    REQUIRE(again.status == 200);
    const std::string again_link = answer_of(again)["link"].get<std::string>();
    REQUIRE(f.w.enroll(passkey(3), again_link.substr(again_link.find("khi_")), "Bob").status ==
            200);
    CHECK(f.w.get("/console/api/tokens", bob).status == 401);
    CHECK(f.w.get("/console/api/people", bob).status == 401);

    // Tokens for programs, shown once.
    const auto made =
        f.w.post_as("/console/api/tokens", {{"create", "robot"}, {"scopes", {"read"}}}, owner);
    REQUIRE(made.status == 200);
    CHECK(answer_of(made)["token"].get<std::string>().starts_with("kht_"));
    CHECK(f.w.post_as("/console/api/tokens", {{"create", "robot"}, {"scopes", {"read"}}}, owner)
              .status == 409);
    const auto tokens = answer_of(f.w.get("/console/api/tokens", owner))["tokens"];
    CHECK(std::ranges::any_of(tokens, [](const auto& t) {
        return t["name"] == "robot" && t["scopes"] == nlohmann::json{"read"};
    }));
    CHECK(f.w.post_as("/console/api/tokens", {{"revoke", "robot"}}, owner).status == 200);

    // The activity log: who did what, newest first.
    const auto activity = answer_of(f.w.get("/console/api/activity", owner))["activity"];
    std::vector<std::string> actions;
    for (const auto& a : activity) {
        actions.push_back(a["action"].get<std::string>());
        CHECK(a["user"] == "Alice");
    }
    CHECK(actions == std::vector<std::string>{"tokens.revoke", "tokens.create", "people.invite",
                                              "people.remove", "people.role", "people.revoke",
                                              "people.delegate", "people.presence",
                                              "people.register", "people.invite", "kinds.save"});
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(f.w.get("/console/api/activity", viewer).status == 403);
    CHECK(f.w.get("/console/api/people", viewer).status == 200);
}

TEST_CASE("two approvals turning credentials on at once never overwrite the credential key",
          "[console][automation]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    auto prepare = [&] {
        const auto prepared =
            f.w.post_as("/console/api/prepare", {{"action", "machine.credentials"}}, owner);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        return answer_of(prepared);
    };
    // Two tabs prepare the credential device, each with a key of its own.
    const auto first = prepare();
    const auto second = prepare();
    REQUIRE(approve(f.w, owner, first, f.alice).status == 201);
    const auto late = approve(f.w, owner, second, f.alice);
    CHECK(late.status == 409);
    CHECK(body(late).contains("turn credentials on again"));
    // One device, with the key the console keeps.
    std::vector<kanhe::crypto::PublicKey> devices;
    served.session.ledger().read_state([&](const kanhe::protocol::LedgerState& state) {
        for (const auto& [id, actor] : state.actors()) {
            if (actor.kind == kanhe::protocol::ActorKind::device &&
                actor.display_name == "Credentials") {
                devices.push_back(actor.key);
            }
        }
    });
    REQUIRE(devices.size() == 1);
    const auto sealed = f.w.keys.keys();
    const auto kept =
        std::ranges::find(sealed, std::string("credentials"), &console::SealedKeyInfo::name);
    REQUIRE(kept != sealed.end());
    CHECK(kept->public_key == devices.front());
    // The next step lets it endorse; then credentials are on.
    REQUIRE(approve(f.w, owner, prepare(), f.alice).status == 201);
    CHECK(f.w.post_as("/console/api/prepare", {{"action", "machine.credentials"}}, owner).status ==
          409);
}

TEST_CASE("automation: an executor and an AI agent added with two taps, keys handed out once",
          "[console][automation]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string contract = deploy(f, owner, lending_source());
    auto step = [&](nlohmann::json intent) {
        const auto prepared = f.w.post_as("/console/api/prepare", intent, owner);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        const auto approved = approve(f.w, owner, answer_of(prepared), f.alice);
        INFO(body(approved));
        REQUIRE(approved.status == 201);
        return answer_of(approved)["statement_id"].get<std::string>();
    };
    // Refused: a bad name, an agent answering to no one, a member adding one.
    CHECK(f.w.post_as("/console/api/prepare", {{"action", "machine.register"}, {"name", "a b"}},
                      owner)
              .status == 400);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "machine.register"},
                       {"name", "helper"},
                       {"agent", true},
                       {"model", "test-model"}},
                      owner)
              .status == 400);
    const std::string member = f.w.session_for("Mel", console::Role::member);
    CHECK(
        f.w.post_as("/console/api/prepare", {{"action", "machine.register"}, {"name", "x"}}, member)
            .status == 403);

    // Losing the owner role between steps bars both a prepared grant and
    // queuing another one behind registration.
    const std::string notifier = step({{"action", "machine.register"}, {"name", "notifier"}});
    const auto pending = f.w.post_as("/console/api/prepare",
                                     {{"action", "machine.delegate"},
                                      {"actor", notifier},
                                      {"contract", contract},
                                      {"kinds", {"notify"}},
                                      {"functions", {"result"}}},
                                     owner);
    REQUIRE(pending.status == 200);
    auto people = console::load_people(f.w.state);
    people.find("Alice")->role = console::Role::admin;
    console::save_people(f.w.state, people);
    CHECK(approve(f.w, owner, answer_of(pending), f.alice).status == 403);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "machine.register"},
                       {"name", "pending"},
                       {"then", {{"action", "machine.delegate"}, {"may", {{"register", true}}}}}},
                      owner)
              .status == 403);
    people.find("Alice")->role = console::Role::owner;
    console::save_people(f.w.state, people);

    // An executor can call the rules to answer notify requests only.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "machine.delegate"},
                       {"actor", notifier},
                       {"contract", contract},
                       {"kinds", nlohmann::json::array()}},
                      owner)
              .status == 400);
    const std::string granted = step({{"action", "machine.delegate"},
                                      {"actor", notifier},
                                      {"contract", contract},
                                      {"kinds", {"notify"}},
                                      {"functions", {"result"}}});
    const auto* delegation =
        served.session.state().delegation(*kanhe::protocol::to_id(*kanhe::from_hex(granted)));
    REQUIRE(delegation != nullptr);
    CHECK_FALSE(delegation->scope.require_presence);
    CHECK(delegation->scope.request_kinds == std::optional(std::vector<std::string>{"notify"}));
    CHECK(delegation->scope.statement_types ==
          std::vector{kanhe::protocol::StatementType::contract_call});

    // Its key, once: encrypted with the passphrase, the actor's key; its token
    // an executor's; its config the actor's and the delegation's.
    auto setup = [&](const std::string& actor, const std::string& d, const std::string& pass) {
        return f.w.post_as("/console/api/automation/setup",
                           {{"actor", actor}, {"delegation", d}, {"passphrase", pass}}, owner);
    };
    CHECK(setup(notifier, granted, "short").status == 400);
    const auto handed = setup(notifier, granted, "a long passphrase");
    INFO(body(handed));
    REQUIRE(handed.status == 200);
    const auto out = answer_of(handed);
    TempDirectory keep;
    put(keep.path / "notifier.key", *kanhe::from_base64url(out["key"].get<std::string>()));
    const auto key = [&] {
        try {
            return kanhe::client::load_key(keep.path / "notifier.key",
                                           [] { return std::string("a long passphrase"); });
        } catch (const kanhe::client::ActionError& e) {
            FAIL(e.message);
            throw;
        }
    }();
    CHECK(key.public_key() ==
          served.session.state().actor(*kanhe::protocol::to_id(*kanhe::from_hex(notifier)))->key);
    CHECK(out["token"].get<std::string>().starts_with("kht_"));
    const auto config = kanhe::node::executor::parse_config(out["config"].get<std::string>());
    REQUIRE(config);
    CHECK(kanhe::to_hex(config->actor.bytes()) == notifier);
    CHECK(kanhe::to_hex(config->delegation.bytes()) == granted);
    CHECK(setup(notifier, granted, "a long passphrase").status == 404); // once
    const auto tokens = answer_of(f.w.get("/console/api/tokens", owner))["tokens"];
    CHECK(std::ranges::any_of(tokens, [](const auto& t) {
        return t["name"] == "notifier" && t["scopes"] == nlohmann::json{"executor"};
    }));

    // An AI agent, answering to Alice, that may register documents.
    const std::string helper = step({{"action", "machine.register"},
                                     {"name", "helper"},
                                     {"agent", true},
                                     {"model", "test-model"},
                                     {"responsible", "Alice"}});
    const std::string allowed =
        step({{"action", "machine.delegate"}, {"actor", helper}, {"may", {{"register", true}}}});
    const auto agent = answer_of(setup(helper, allowed, "another passphrase"));
    CHECK(agent["mcp"]["mcpServers"]["kanhe"]["args"][0] == "mcp");
    CHECK_FALSE(agent.contains("config"));

    const auto view = answer_of(f.w.get("/console/api/automation", owner));
    const auto work = answer_of(f.w.get("/console/api/automation?work=1", owner));
    CHECK(work["scan"] == "complete");
    CHECK(work["refused"].empty());
    CHECK(work["time"].is_number_unsigned());
    CHECK(work["requests"] == view["requests"]);
    CHECK(work["due"] == view["due"]);
    CHECK_FALSE(work.contains("machines"));
    CHECK_FALSE(work.contains("people"));
    CHECK_FALSE(work.contains("set_up"));
    CHECK_FALSE(work.contains("contracts"));
    CHECK(f.w.get("/console/api/automation?work=1", "khs_nobody").status == 401);
    std::vector<std::string> names;
    for (const auto& m : view["machines"]) {
        names.push_back(m["name"].get<std::string>() + ":" + m["kind"].get<std::string>());
        if (m["name"] == "helper") {
            CHECK(m["responsible"] == "Alice");
            CHECK(m["model"] == "test-model");
        }
    }
    std::ranges::sort(names);
    CHECK(names == std::vector<std::string>{"console:device", "helper:agent", "notifier:device"});
    CHECK(answer_of(f.w.get("/console/api/automation", member))["machines"].empty());

    // A QR code only for links to this console.
    auto qr = [&](const std::string& text) {
        auto r = request("GET", "/console/api/qr", "localhost:7470");
        r.query["text"] = text;
        r.headers.emplace_back("authorization", "Bearer " + owner);
        return f.w.web.handle(r);
    };
    const auto drawn = qr("http://localhost:7470/console/#/act/" + contract + "/lend");
    REQUIRE(drawn.status == 200);
    CHECK(drawn.content_type == "image/svg+xml");
    CHECK(body(drawn).starts_with("<svg"));
    CHECK(qr("https://elsewhere.example/").status == 400);
}

TEST_CASE("backups: a restore writes only the files a backup holds, by their names",
          "[console][backups]") {
    for (const char* path : {"vault/vault.pub", "witnesses.json", "console/users.json",
                             "console/projects.json", "console/slots/recovery.p8",
                             "console/slots/passkey-AbC_4-x.p8", "console/keys/witness.sealed"}) {
        INFO(path);
        CHECK(kanhe::client::backup_path_allowed(path));
    }
    // A name with ".." in it, even inside one name (found by fuzzing), a
    // hidden one, another folder, or not a name a console writes.
    for (const char* path :
         {"", "/etc/passwd", "console/slots/passkey-AbC_4-..p-x.p8", "console/slots/../x.p8",
          "console/keys/../../x.sealed", "console/slots/.hidden.p8", "console/slots/..p8",
          "vault\\vault.pub", "console/users.json/", "console/slots/a b.p8", "console/other.json",
          "vault/files/00/1.cbor"}) {
        INFO(path);
        CHECK_FALSE(kanhe::client::backup_path_allowed(path));
    }
}

TEST_CASE("backups copy the roster and projects under one console lock",
          "[console][backups][projects]") {
    TempDirectory dir;
    const auto state = dir.path / "console";
    put(state / "users.json", {1});
    std::future<std::vector<kanhe::ledger::BackupFile>> collecting;
    {
        const auto lock = kanhe::ledger::DirectoryLock::acquire(state);
        REQUIRE(lock);
        collecting = std::async(std::launch::async,
                                [&] { return kanhe::client::backup_files(dir.path, false, true); });
        CHECK(collecting.wait_for(std::chrono::milliseconds(80)) == std::future_status::timeout);
        put(state / "users.json", {2});
        put(state / "projects.json", {3});
    }
    const auto files = collecting.get();
    REQUIRE(files.size() == 2);
    CHECK(files[0].path == "console/users.json");
    CHECK(files[0].content == kanhe::Bytes{2});
    CHECK(files[1].path == "console/projects.json");
    CHECK(files[1].content == kanhe::Bytes{3});
}

TEST_CASE("a damaged project file cannot replace a good backup or pass a restore drill",
          "[console][backups][projects]") {
    using namespace kanhe;
    FirstRunWorld f;
    Served served(f);
    const auto& dir = served.session.directory();
    const auto& logbook = served.session.ledger();
    const auto code = f.made["recovery_code"].get<std::string>();
    const auto key = f.w.keys.open("log");
    const auto slot = client::read_file(f.w.state / "slots" / "recovery.p8");
    const auto now = f.w.clock.now();
    TempDirectory folder;
    const auto write = [&] {
        return console::write_sealed_backup(logbook, provider(), dir, f.w.keys, key, folder.path,
                                            now);
    };
    // A backup made before the first project remains usable.
    const auto path = write();
    const auto original = client::read_file(path);
    REQUIRE(console::check_sealed_backup(original, code, provider(), dir));
    auto files = client::backup_files(dir, true, true);

    // A second attempt in the same second would reuse the name.
    const auto malformed = as_bytes(R"({"version":1,"projects":[{}],"notifications":[]})");
    client::write_file(f.w.state / "projects.json", malformed, true);
    CHECK_THROWS_AS(write(), std::runtime_error);
    CHECK(client::read_file(path) == original);

    // Even if a different writer signed and sealed the broken state, a
    // failed restore must clean up files it already replayed.
    const auto refuse = [&] {
        std::ostringstream plain;
        REQUIRE(ledger::write_backup(logbook, provider(), files, now, plain, &key));
        const auto sealed = console::seal_backup(as_bytes(plain.str()), logbook.id(), now,
                                                 f.w.keys.recipient(), slot);
        const auto drill = console::check_sealed_backup(sealed, code, provider(), dir);
        REQUIRE_FALSE(drill);
        CHECK(drill.error().code == Errc::malformed);
        TempDirectory target;
        const auto restored = console::restore_sealed_backup(sealed, code, target.path);
        REQUIRE_FALSE(restored);
        CHECK(restored.error().code == Errc::malformed);
        CHECK_FALSE(std::filesystem::exists(target.path));
    };
    files.push_back({"console/projects.json", Bytes(malformed.begin(), malformed.end())});
    refuse();
    const auto blank = as_bytes(R"({"version":1,"projects":[],"notifications":[]})");
    files.back().content.assign(blank.begin(), blank.end());
    files.push_back(files.back());
    refuse();
}

TEST_CASE("upgrading a sealed backup preserves private data, relay and pending request keys",
          "[console][backups]") {
    using namespace kanhe;
    FirstRunWorld f;
    Served served(f);
    const auto owner = f.made["session"].get<std::string>();
    const auto code = f.made["recovery_code"].get<std::string>();
    const auto id = register_photo(f, owner, "a photo");
    const auto request = crypto::openssl::HpkeKey::generate();
    const auto relay = crypto::openssl::HpkeKey::generate();
    REQUIRE(request);
    REQUIRE(relay);
    f.w.keys.seal_hpke_key("relay", *relay);
    put(client::request_key_path(f.w.dir.path, id),
        client::seal_request_key(*f.w.keys.vault_public_key(), id, *request));
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);
    REQUIRE(f.w.post_as("/console/api/backup", nlohmann::json::object(), owner).status == 200);
    const auto backup = client::read_file(std::filesystem::directory_iterator(folder.path)->path());
    TempDirectory target;
    const auto upgraded =
        console::restore_with_new_storage(backup, code, target.path, std::nullopt);
    CHECK(upgraded.vault.records == 1);
    CHECK(upgraded.vault.files == 1);
    CHECK(upgraded.vault.request_keys == 1);
    const auto directory = target.path / "console";
    CHECK_FALSE(console::load_settings(directory).backup_folder);
    CHECK(console::load_settings(f.w.dir.path / "console").backup_folder == folder.path.string());
    console::KeyStore store(directory);
    REQUIRE(store.slots().size() == 1);
    CHECK_FALSE(store.unlock({console::SlotKind::recovery, {}}, code));
    REQUIRE(store.unlock({console::SlotKind::recovery, {}}, upgraded.recovery_code));
    CHECK(std::ranges::equal(store.open_hpke_key("relay").public_key(), relay->public_key()));
    const auto key = store.open_vault_key();
    CHECK(key.kem() == crypto::openssl::StorageKem::ml_kem_768);
    const auto opened = client::open_request_key(
        client::read_file(client::request_key_path(target.path, id)), id, key);
    CHECK(std::ranges::equal(opened.public_key(), request->public_key()));
    client::Session session(target.path);
    const auto fields = client::load_vault(session, id, &key);
    CHECK(fields.fields.size() == 2);
    const auto file = client::read_file(node::record_file_path(target.path, id, 0));
    const auto photo =
        client::open_sealed_file(file, session.state().ledger_id(), id, "photo.jpg", key);
    CHECK(std::ranges::equal(photo, as_bytes("a photo")));
    CHECK_THROWS(client::open_sealed_file(file, session.state().ledger_id(), id, "photo.jpg",
                                          f.w.keys.open_vault_key()));
}

TEST_CASE("backups: sealed for the recovery code, written once a day, restored with the console",
          "[console][backups]") {
    FirstRunWorld f;
    Served served(f);
    // The initial account was created with the ledger clock during setup.
    // Issue the test session after that instant on the manual clock.
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto owner = f.w.sessions.create("Alice");
    const std::string code = f.made["recovery_code"].get<std::string>();
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/projects",
                        {{"action", "create_project"}, {"title", "Keep the project"}}, owner)
                .status == 200);
    const auto projects = kanhe::client::read_file(f.w.state / "projects.json");
    // Span several read-back blocks and finish with a partial block. Vault
    // files are opaque here, including embedded zeros and non-text bytes.
    const auto attachment = std::filesystem::path("vault/files") / std::string(64, 'a') / "0.cbor";
    kanhe::Bytes content(48 * 1024 + 17, 0);
    content.front() = 0xff;
    content.back() = 0x81;
    put(served.session.directory() / attachment, content);
    // Without a folder, nothing to back up to.
    CHECK(f.w.post_as("/console/api/backup", nlohmann::json::object(), owner).status == 409);
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);
    const auto made = f.w.post_as("/console/api/backup", nlohmann::json::object(), owner);
    INFO(body(made));
    REQUIRE(made.status == 200);
    const auto view = answer_of(made);
    CHECK(view["overdue"] == false);
    std::vector<std::filesystem::path> files;
    for (const auto& e : std::filesystem::directory_iterator(folder.path)) {
        files.push_back(e.path());
    }
    REQUIRE(files.size() == 1);
    CHECK(files[0].extension() == ".kanhebackup");
    const auto sealed = kanhe::client::read_file(files[0]);
    CHECK(console::sealed_backup_info(sealed).ledger == served.session.state().ledger_id());
    // Home shows it; a member may not back up.
    CHECK(answer_of(f.w.get("/console/api/home", owner))["backup"]["file"] ==
          files[0].filename().string());
    const std::string member = f.w.session_for("Mel", console::Role::member);
    CHECK(f.w.post_as("/console/api/backup", nlohmann::json::object(), member).status == 403);

    // Only the recovery code opens it.
    CHECK_THROWS(console::open_sealed_backup(sealed, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA"));
    CHECK_THROWS(console::open_sealed_backup(sealed, "not a code"));
    auto damaged = sealed;
    damaged[damaged.size() - 3] ^= 1;
    CHECK_THROWS(console::open_sealed_backup(damaged, code));
    const auto plain = console::open_sealed_backup(sealed, code);
    REQUIRE_FALSE(plain.empty());

    // A correctly sealed envelope is no guarantee that it describes the
    // ledger backup inside. A rejected restore must preserve an empty target.
    const auto header = console::sealed_backup_info(sealed);
    const auto slot =
        kanhe::client::read_file(served.session.directory() / "console" / "slots" / "recovery.p8");
    const auto inconsistent =
        console::seal_backup(plain, header.ledger, header.created + 1, f.w.keys.recipient(), slot);
    const auto drill =
        console::check_sealed_backup(sealed, code, provider(), served.session.directory());
    REQUIRE(drill);
    CHECK(drill->restored.is_signed);
    CHECK(drill->restored.size == served.session.ledger().size());
    CHECK(drill->local_entries == drill->restored.size);
    CHECK_FALSE(
        console::check_sealed_backup(inconsistent, code, provider(), served.session.directory()));
    TempDirectory empty;
    REQUIRE(std::filesystem::create_directory(empty.path));
    const auto permissions = std::filesystem::perms::owner_all | std::filesystem::perms::group_exec;
    std::filesystem::permissions(empty.path, permissions);
    const auto rejected = console::restore_sealed_backup(inconsistent, code, empty.path);
    REQUIRE_FALSE(rejected);
    CHECK(rejected.error().code == kanhe::Errc::verification_failed);
    CHECK(std::filesystem::is_empty(empty.path));
    CHECK(std::filesystem::status(empty.path).permissions() == permissions);

    // Restored elsewhere: the ledger, audited, with its console's users and keys.
    TempDirectory elsewhere;
    const auto restored = console::restore_sealed_backup(sealed, code, elsewhere.path / "ledger");
    REQUIRE(restored);
    CHECK(restored->is_signed);
    CHECK(kanhe::client::read_file(elsewhere.path / "ledger" / attachment) == content);
    CHECK(kanhe::client::read_file(elsewhere.path / "ledger/console/projects.json") == projects);
    {
        kanhe::client::Session session(kanhe::client::Location{elsewhere.path / "ledger"});
        CHECK(session.ledger().audit());
        CHECK(session.state().ledger_id() == served.session.state().ledger_id());
    }
    const auto people = console::load_people(elsewhere.path / "ledger" / "console");
    REQUIRE(people.users.size() == 1);
    CHECK(people.users[0].name == "Alice");
    console::KeyStore keys(elsewhere.path / "ledger" / "console");
    CHECK(keys.unlock({console::SlotKind::recovery, {}}, code));
    CHECK(keys.open("owner").public_key() == f.w.keys.open("owner").public_key());
    // Not over a ledger.
    CHECK_FALSE(console::restore_sealed_backup(sealed, code, elsewhere.path / "ledger"));

    // Pruning: the newest 7, then the newest of each of 4 weeks before.
    TempDirectory many;
    const auto id = served.session.state().ledger_id();
    const std::string prefix = "kanhe-" + kanhe::to_hex(id.bytes()).substr(0, 12) + "-";
    std::vector<std::string> names;
    for (int day = 0; day < 40; ++day) {
        // 2026-09-01 plus `day` days.
        const auto date =
            std::chrono::sys_days{std::chrono::year{2026} / 9 / 1} + std::chrono::days{day};
        const std::chrono::year_month_day ymd{date};
        // Made before the rename, the older ones have the old extension.
        names.push_back(prefix +
                        std::format("{:04}{:02}{:02}-010000", static_cast<int>(ymd.year()),
                                    static_cast<unsigned>(ymd.month()),
                                    static_cast<unsigned>(ymd.day())) +
                        (day < 20 ? ".cexbackup" : ".kanhebackup"));
        put(many.path / names.back(), {1, 2, 3});
    }
    put(many.path / "someone-elses.cexbackup", {1});
    const auto removed = console::prune_backups(many.path, id);
    std::size_t left = 0;
    for (const auto& e : std::filesystem::directory_iterator(many.path)) {
        left += e.path().filename().string().starts_with(prefix) ? 1U : 0U;
    }
    CHECK(left == 11);
    CHECK(removed.size() == 29);
    CHECK(std::filesystem::exists(many.path / names.back()));
    CHECK(std::filesystem::exists(many.path / "someone-elses.cexbackup"));
}

namespace {

/// The actor a console user acts as, in hex.
std::string actor_of(FirstRunWorld& f, const std::string& token, const std::string& name) {
    const auto people = answer_of(f.w.get("/console/api/people", token));
    for (const auto& u : people["users"]) {
        if (u["name"] == name && u["actor"].is_string()) {
            return u["actor"].get<std::string>();
        }
    }
    FAIL("no actor for " + name);
    return {};
}

/// A person the owner approves in three taps (their actor, their passkey,
/// what they may do): their session and their actor's id.
std::pair<std::string, std::string> add_person(FirstRunWorld& f, const std::string& owner,
                                               const std::string& name,
                                               const kanhe::test::SoftPasskey& key,
                                               const nlohmann::json& may) {
    const auto invited =
        f.w.post_as("/console/api/people", {{"invite", name}, {"role", "member"}}, owner);
    REQUIRE(invited.status == 200);
    const std::string link = answer_of(invited)["link"].get<std::string>();
    const auto enrolled = f.w.enroll(key, link.substr(link.find("khi_")), name);
    REQUIRE(enrolled.status == 200);
    const std::string token = answer_of(enrolled)["session"].get<std::string>();
    const std::vector<nlohmann::json> steps{
        {{"action", "person.register"}, {"user", name}},
        {{"action", "person.presence"}, {"user", name}},
        {{"action", "person.delegate"}, {"user", name}, {"may", may}}};
    for (const nlohmann::json& intent : steps) {
        const auto prepared = f.w.post_as("/console/api/prepare", intent, owner);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        const auto done = approve(f.w, owner, answer_of(prepared), f.alice);
        INFO(body(done));
        REQUIRE(done.status == 201);
    }
    return {token, actor_of(f, owner, name)};
}

} // namespace

TEST_CASE("people: a delegation that needs approvals, and who approves for whom",
          "[console][people][approvals]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string alice = actor_of(f, owner, "Alice");
    // Too many approvals for the people named: not prepared.
    nlohmann::json may{{"endorse", true}};
    may["approvals"] = {
        {"k", 2}, {"approvers", nlohmann::json::array({alice})}, {"within", 86'400'000}};
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "person.delegate"}, {"user", "Alice"}, {"may", may}}, owner)
              .status == 400);
    // Bob endorses only once Alice approves, within a day.
    may["approvals"]["k"] = 1;
    const auto [bob, bob_actor] = add_person(f, owner, "Bob", passkey(3), may);
    static_cast<void>(bob);
    const auto people = answer_of(f.w.get("/console/api/people", owner));
    nlohmann::json bob_row;
    nlohmann::json alice_row;
    for (const auto& u : people["users"]) {
        (u["name"] == "Bob" ? bob_row : alice_row) = u;
    }
    REQUIRE(bob_row["delegations"].size() == 1);
    CHECK(bob_row["delegations"][0]["approvals"]["k"] == 1);
    CHECK(bob_row["delegations"][0]["approvals"]["approvers"] == nlohmann::json::array({alice}));
    CHECK(bob_row["approves_for"].empty());
    REQUIRE(alice_row["approves_for"].size() == 1);
    CHECK(alice_row["approves_for"][0]["grantee"] == bob_actor);
    CHECK(alice_row["approves_for"][0]["grantee_name"] == "Bob");
    CHECK(alice_row["guardian"] == false);
    // Who may be named: the ledger's people and machines, never the
    // organization.
    for (const auto& a : people["actors"]) {
        CHECK(a["kind"].is_number());
    }
}

TEST_CASE("a referenced case follows signed record links and the current person's grant",
          "[console][instances][search][people]") {
    using Json = nlohmann::json;
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto photo = kanhe::to_hex(register_photo(f, owner, "private contents").bytes());
    const std::string contract = deploy(f, owner, R"(contract Review
parties we

thing Item
  source_record text
  reviewer person
  next_action text = "finish"
  next_role text = "reviewer"
  remaining number = 1
  receipt_id text = ""

can finish by we with note_record text
  requires not note_record = ""
  remaining = 0
  receipt_id = "done"
  next_role = ""
  next_action = ""
  active -> closed
)");
    const auto bob_key = passkey(3);
    Json may{{"act", true},
             {"contracts", Json::array({contract})},
             {"functions", Json::array({"finish"})}};
    const auto [bob, reviewer] = add_person(f, owner, "Bob", bob_key, may);
    const auto people = answer_of(f.w.get("/console/api/people", owner));
    REQUIRE(people["contracts"].size() == 1);
    CHECK(std::ranges::contains(people["contracts"][0]["functions"], Json("finish")));

    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    Json start{{"action", "contract.create"},
               {"contract", contract},
               {"function", "create"},
               {"values", {{"source_record", photo}, {"reviewer", reviewer}, {"we", ours}}}};
    start["reference"] = 123;
    CHECK(f.w.post_as("/console/api/prepare", start, owner).status == 400);
    start["reference"] = std::string(1025, 'x');
    CHECK(f.w.post_as("/console/api/prepare", start, owner).status == 400);
    start["reference"] = "Review-7";
    CHECK(f.w.post_as("/console/api/prepare", start, bob).status == 409);
    const auto creating = f.w.post_as("/console/api/prepare", start, owner);
    INFO(body(creating));
    REQUIRE(creating.status == 200);
    CHECK(answer_of(creating)["summary"]["reference"] == "Review-7");
    const auto created = approve(f.w, owner, answer_of(creating), f.alice);
    REQUIRE(created.status == 201);
    const std::string thing = answer_of(created)["statement_id"].get<std::string>();
    const std::string path = "/console/api/instances/" + thing;
    const auto page = answer_of(f.w.get(path, bob));
    CHECK(page["instance"]["reference"] == "Review-7");
    const auto& detail = page["case"];
    CHECK(detail["statement_count"] == served.session.state().statement_count());
    CHECK(detail["next_action"] == "finish");
    CHECK(detail["next_role"] == "reviewer");
    CHECK(detail["remaining"] == 1);
    CHECK(detail["pending"] == 0);
    REQUIRE(detail["people"].size() == 1);
    CHECK(detail["people"][0]["id"] == reviewer);
    CHECK(detail["people"][0]["name"] == "Bob");
    CHECK(detail["people"][0]["reader"] == true);
    REQUIRE(detail["records"].size() == 1);
    CHECK(detail["records"][0]["id"] == photo);
    CHECK(detail["records"][0]["field"] == "source_record");
    CHECK(detail["records"][0]["type"] == "example.org.photo/1");
    CHECK(detail["records"][0]["at"] == page["history"][0]["index"]);
    CHECK(detail["more_records"] == false);
    CHECK(page["history"][0]["records"] == Json::array({photo}));
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto read_only = answer_of(f.w.get(path, viewer));
    CHECK(read_only["case"]["people"][0]["reader"] == false);
    CHECK(read_only.dump().find("private contents") == std::string::npos);
    CHECK(read_only.dump().find("Victoria Harbour") == std::string::npos);
    for (const auto& call : read_only["calls"]) {
        CHECK(call["delegated"] == false);
    }

    // Another creation may use the same label. Unreferenced work never
    // displaces either of the two distinct things from an indexed page.
    const auto other = act(f, owner, start);
    start.erase("reference");
    static_cast<void>(act(f, owner, start));
    const std::string work = "/console/api/search/instances?work=1";
    const auto missing = f.w.get(work, bob);
    REQUIRE(missing.status == 503);
    CHECK(answer_of(missing)["error"]["code"] == "index_unavailable");
    auto index = kanhe::search::Index::open(served.session.ledger(),
                                            kanhe::search::Index::file_for(f.w.dir.path));
    REQUIRE(index);
    f.w.web.set_search(index->get());
    CHECK(f.w.get(work + "&limit=101", bob).status == 400);
    const auto first = answer_of(f.w.get(work + "&limit=1", bob));
    REQUIRE(first["instances"].size() == 1);
    CHECK(first["instances"][0]["id"] == other);
    CHECK(first["complete"] == false);
    CHECK(first["scan"] == "partial");
    REQUIRE(first["next"].is_string());
    const auto second =
        answer_of(f.w.get(work + "&cursor=" + first["next"].get<std::string>(), bob));
    REQUIRE(second["instances"].size() == 1);
    CHECK(second["instances"][0]["id"] == thing);
    CHECK(second["instances"][0]["people"] == detail["people"]);
    CHECK(second["instances"][0]["remaining"] == 1);
    CHECK(second["instances"][0]["last_index"] == page["instance"]["head"]);
    CHECK_FALSE(second["instances"][0].contains("fields"));
    CHECK(second["scan"] == "complete");
    CHECK(second["complete"] == true);
    CHECK(second["as_of"] == served.session.ledger().size());

    // Making proofs adds a state commitment to the index, but leaves the
    // reviewed statements and outstanding actions alone.
    const auto revision = served.session.state().statement_count();
    REQUIRE(served.session.ledger().checkpoint(f.w.keys.open("log")));
    REQUIRE(served.session.ledger().size() > revision);
    CHECK(answer_of(f.w.get(path, bob))["case"]["statement_count"] == revision);
    const auto after_proof = answer_of(f.w.get(work, bob));
    CHECK(after_proof["as_of"] == served.session.ledger().size());
    CHECK(after_proof["complete"] == true);
    CHECK(after_proof["instances"].size() == 2);

    // The newest grant is for another function. A real signed call must
    // still select the earlier, applicable one.
    may["functions"] = Json::array({"unknown"});
    Json grant{{"action", "person.delegate"}, {"user", "Bob"}, {"may", may}};
    CHECK(f.w.post_as("/console/api/prepare", grant, owner).status == 400);
    grant["may"]["functions"] = Json::array({"create"});
    const auto granting = f.w.post_as("/console/api/prepare", grant, owner);
    REQUIRE(granting.status == 200);
    CHECK(answer_of(granting)["summary"]["may"]["functions"] == Json::array({"create"}));
    REQUIRE(approve(f.w, owner, answer_of(granting), f.alice).status == 201);
    const auto finishing = f.w.post_as("/console/api/prepare",
                                       {{"action", "contract.call"},
                                        {"instance", thing},
                                        {"function", "finish"},
                                        {"expected_head", page["instance"]["head"]},
                                        {"values", {{"note_record", photo}}}},
                                       bob);
    INFO(body(finishing));
    REQUIRE(finishing.status == 200);
    REQUIRE(approve(f.w, bob, answer_of(finishing), bob_key).status == 201);
    const auto closed = answer_of(f.w.get(path, owner));
    CHECK(closed["instance"]["final"] == true);
    CHECK(closed["case"]["remaining"] == 0);
    CHECK(closed["case"]["receipt_id"] == "done");
    CHECK(closed["case"]["records"].size() == 1);
    CHECK(closed["history"][1]["records"] == Json::array({photo}));
    const auto left = answer_of(f.w.get(work, bob));
    REQUIRE(left["instances"].size() == 1);
    CHECK(left["instances"][0]["id"] == other);
    const auto all = answer_of(f.w.get("/console/api/search/instances?reference=Review-7", bob));
    CHECK(all["instances"].size() == 2);

    // An external caller can supply a non-existent or malformed reference.
    // The console must not offer an apparently complete proof set.
    start["reference"] = "Unresolved";
    for (const auto& broken : {std::string(64, 'e'), std::string("missing")}) {
        start["values"]["source_record"] = broken;
        const auto unresolved = act(f, owner, start);
        const auto result = answer_of(f.w.get("/console/api/instances/" + unresolved, bob));
        CHECK(result["case"]["more_records"] == true);
        CHECK(result["case"]["records"].empty());
    }
}

TEST_CASE("a contract's proposal waits for approvals, listed for those who may approve it",
          "[console][approvals][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto bob_key = passkey(2);
    const auto [bob, bob_actor] =
        add_person(f, owner, "Bob", bob_key,
                   {{"act", true}, {"functions", nlohmann::json::array({"approve"})}});
    const std::string alice = actor_of(f, owner, "Alice");
    const std::string contract = deploy(f, owner, golden_source("approvals"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string thing = act(f, owner,
                                  {{"action", "contract.create"},
                                   {"contract", contract},
                                   {"function", "create"},
                                   {"reference", "Review-1"},
                                   {"values",
                                    {{"amount", "HKD 2_000_000"},
                                     {"directors", nlohmann::json::array({alice, bob_actor})},
                                     {"we", ours}}}});
    // Alice disburses above the line: kept as a proposal, her approval
    // counted.
    const auto proposing = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.call"}, {"instance", thing}, {"function", "disburse"}}, owner);
    INFO(body(proposing));
    REQUIRE(proposing.status == 200);
    const auto proposed_events = answer_of(proposing)["summary"]["dry_run"]["events"];
    CHECK(std::ranges::contains(proposed_events, nlohmann::json("propose")));
    REQUIRE(approve(f.w, owner, answer_of(proposing), f.alice).status == 201);

    // Bob may approve it, and his approval completes it; Alice, who
    // proposed it, may not again.
    const auto bobs = answer_of(f.w.get("/console/api/approvals", bob));
    REQUIRE(bobs["proposals"].size() == 1);
    const nlohmann::json proposal = bobs["proposals"][0];
    CHECK(proposal["function"] == "disburse");
    CHECK(proposal["instance"] == thing);
    CHECK(proposal["may_approve"] == true);
    CHECK(proposal["completes"] == true);
    CHECK(proposal["by"]["id"] == alice);
    REQUIRE(proposal["approvals"].size() == 1);
    CHECK(proposal["approvals"][0]["in_person"] == true);
    CHECK(answer_of(f.w.get("/console/api/approvals", owner))["proposals"].empty());
    CHECK(answer_of(f.w.get("/console/api/home", bob))["approvals"]["waiting"] == 1);
    const auto page = answer_of(f.w.get("/console/api/instances/" + thing, owner));
    REQUIRE(page["proposals"].size() == 1);
    CHECK(proposal["head"] == page["instance"]["head"]);
    CHECK(page["case"]["pending"] == 1);
    CHECK(page["proposals"][0]["may_approve"] == false);
    CHECK(page["proposals"][0]["code"].get<std::string>().starts_with("bo:approved"));

    // A proposal the thing does not keep is refused before any tap.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.approve"},
                       {"instance", thing},
                       {"function", "disburse"},
                       {"arguments", "a0"}},
                      bob)
              .status == 409);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.approve"},
                       {"instance", thing},
                       {"function", "disburse"},
                       {"arguments", proposal["arguments_cbor"]},
                       {"expected_head", 0}},
                      bob)
              .status == 409);
    // Bob's approval, his own call of approve, confirmed in person.
    const auto approving = f.w.post_as("/console/api/prepare",
                                       {{"action", "contract.approve"},
                                        {"instance", thing},
                                        {"function", "disburse"},
                                        {"arguments", proposal["arguments_cbor"]},
                                        {"expected_head", proposal["head"]},
                                        {"language", "en"}},
                                       bob);
    INFO(body(approving));
    REQUIRE(approving.status == 200);
    CHECK(answer_of(approving)["summary"]["function"] == "approve");
    const auto approve_events = answer_of(approving)["summary"]["dry_run"]["events"];
    CHECK(std::ranges::contains(approve_events, nlohmann::json("approve")));
    const auto done = approve(f.w, bob, answer_of(approving), bob_key);
    INFO(body(done));
    REQUIRE(done.status == 201);
    CHECK(answer_of(f.w.get("/console/api/instances/" + thing, owner))["instance"]["status"] ==
          "disbursed");
    CHECK(answer_of(f.w.get("/console/api/approvals", bob))["proposals"].empty());
}

namespace {

/// `token`'s approval of the held statement `id`, with `key`'s tap.
http::Response give_held(FirstRunWorld& f, const std::string& id, const std::string& token,
                         const kanhe::test::SoftPasskey& key) {
    const auto prepared =
        f.w.post_as("/console/api/approvals/" + id + "/prepare", nlohmann::json::object(), token);
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    const auto options = answer_of(prepared);
    const auto challenge =
        *kanhe::from_base64url(options["public_key"]["challenge"].get<std::string>());
    const auto proof = key.sign(provider(), challenge);
    return f.w.post_as("/console/api/approvals/" + id + "/approve",
                       {{"prepared", options["prepared"]},
                        {"credential_id", kanhe::to_base64url(proof.credential_id)},
                        {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                        {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                        {"signature", kanhe::to_base64url(proof.signature)}},
                       token);
}

/// A first run with Bob and Carol, and 2 of Alice, Bob, and Carol set as the
/// organization's guardians (guarding everything), approved by Bob and
/// Carol; the node's held statements as HeldAtNode keeps them.
struct GuardedWorld {
    FirstRunWorld f;
    Served served{f};
    HeldAtNode held_at{served.session.ledger(), f.w.clock, f.w.dir.path};
    std::string owner;
    kanhe::test::SoftPasskey bob_key = passkey(2);
    kanhe::test::SoftPasskey carol_key = passkey(3);
    std::string bob;
    std::string carol;
    std::string alice_actor;

    GuardedWorld() {
        held_at.serve(f.w.web);
        owner = f.made["session"].get<std::string>();
        bob = add_person(f, owner, "Bob", bob_key, {{"endorse", true}}).first;
        carol = add_person(f, owner, "Carol", carol_key, {{"endorse", true}}).first;
        alice_actor = actor_of(f, owner, "Alice");
        const auto set = f.w.post_as(
            "/console/api/prepare",
            {{"action", "guardians.set"},
             {"k", 2},
             {"guardians", nlohmann::json::array({alice_actor, actor_of(f, owner, "Bob"),
                                                  actor_of(f, owner, "Carol")})},
             {"within_days", 7}},
            owner);
        INFO(body(set));
        REQUIRE(set.status == 200);
        const auto sent = approve(f.w, owner, answer_of(set), f.alice);
        INFO(body(sent));
        REQUIRE(sent.status == 202);
        const std::string setting = answer_of(sent)["id"].get<std::string>();
        REQUIRE(give_held(f, setting, bob, bob_key).status == 202);
        REQUIRE(give_held(f, setting, carol, carol_key).status == 201);
        REQUIRE(answer_of(f.w.get("/console/api/guardians", owner))["in_effect"].is_object());
    }
};

} // namespace

TEST_CASE("a lost passkey's recovery waits for the guardians, and is done once they approve",
          "[console][recover][guardians]") {
    GuardedWorld g;
    FirstRunWorld& f = g.f;
    const std::string code = f.made["recovery_code"].get<std::string>();
    // Before the new passkey is made, the screen is told who must approve.
    const auto began = f.w.post("/console/api/recover/begin", {{"recovery_code", code}});
    INFO(body(began));
    REQUIRE(began.status == 200);
    const auto begun = answer_of(began);
    REQUIRE(begun["approvals"]["needed"] == true);
    REQUIRE(begun["approvals"]["rules"].size() == 1);
    CHECK(begun["approvals"]["rules"][0]["source"] == "guardians");
    CHECK(begun["approvals"]["rules"][0]["k"] == 2);
    CHECK(begun["approvals"]["rules"][0]["missing"] == 2);
    // The new passkey's tap sends it for their approval.
    const auto phone = passkey(7);
    const auto challenge =
        *kanhe::from_base64url(begun["public_key"]["challenge"].get<std::string>());
    const auto sent =
        f.w.post("/console/api/recover/finish",
                 {{"ceremony", begun["ceremony"]},
                  {"attestation_object", kanhe::to_base64url(phone.attestation(provider()))},
                  {"client_data_json",
                   kanhe::to_base64url(phone.client_data("webauthn.create", challenge))}});
    INFO(body(sent));
    REQUIRE(sent.status == 202);
    const auto waiting = answer_of(sent);
    CHECK(waiting["held"] == true);
    CHECK(waiting["user"] == "Alice");
    CHECK(waiting["approvals"]["needed"] == true);
    const std::string id = waiting["id"].get<std::string>();
    // Nothing changed yet: the lost passkey is still the owner's, in the
    // console and on the ledger, and the new one signs in nowhere.
    auto passkeys_of_alice = [&] {
        const auto people = console::load_people(f.w.state);
        const console::User* alice = people.find("Alice");
        REQUIRE(alice != nullptr);
        return alice->passkeys;
    };
    REQUIRE(passkeys_of_alice().size() == 1);
    CHECK(passkeys_of_alice()[0].credential_id == f.alice.credential_id);
    CHECK(f.w.sign_in(phone).status == 401);
    const auto follow_up = f.w.state / "follow-ups" / (id + ".json");
    CHECK(std::filesystem::exists(follow_up));
    // Bob sees it waiting for him; the owner sees it among what was sent.
    const auto bobs = answer_of(f.w.get("/console/api/approvals", g.bob));
    REQUIRE(bobs["waiting"].size() == 1);
    CHECK(bobs["waiting"][0]["id"] == id);
    CHECK(bobs["waiting"][0]["type"] == "actor-set-presence");
    const auto sent_list = answer_of(f.w.get("/console/api/approvals", g.owner))["sent"];
    CHECK(std::ranges::any_of(sent_list, [&](const nlohmann::json& h) { return h["id"] == id; }));

    // Bob and Carol approve it: registered.
    REQUIRE(give_held(f, id, g.bob, g.bob_key).status == 202);
    const auto done = give_held(f, id, g.carol, g.carol_key);
    INFO(body(done));
    REQUIRE(done.status == 201);
    const auto* actor = g.served.session.ledger().state().actor(
        *kanhe::protocol::to_id(*kanhe::from_hex(g.alice_actor)));
    REQUIRE(actor != nullptr);
    REQUIRE(actor->presence.size() == 1);
    CHECK(actor->presence[0].credential_id == phone.credential_id);

    // A restart meanwhile: what follows comes from the console's own file.
    console::Console restarted{console::Services{f.w.state, &provider(), &f.w.clock, &f.w.entropy,
                                                 &f.w.sessions, &f.w.keys, compiler()}};
    restarted.set_origins(console::loopback_origins(7470));
    restarted.set_ledger(&g.served.session.ledger());
    auto listing = request("GET", "/console/api/approvals", "localhost:7470");
    listing.headers.emplace_back("authorization", "Bearer " + g.bob);
    REQUIRE(restarted.handle(listing).status == 200);
    CHECK_FALSE(std::filesystem::exists(follow_up));
    // The new passkey is the owner's only one; the lost one signs in no
    // more, and the owner's old session ended.
    REQUIRE(passkeys_of_alice().size() == 1);
    CHECK(passkeys_of_alice()[0].credential_id == phone.credential_id);
    CHECK(f.w.get("/console/api/session", g.owner).status == 401);
    CHECK(f.w.sign_in(f.alice).status == 401);
    CHECK(f.w.sign_in(phone).status == 200);
    std::vector<std::string> actions;
    for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
        actions.push_back(a.action);
    }
    CHECK(std::ranges::contains(actions, std::string("recovery.held")));
    CHECK(std::ranges::contains(actions, std::string("recovery.done")));
}

TEST_CASE("a machine's grant sent for the guardians' approval is set up once they approve",
          "[console][automation][guardians]") {
    GuardedWorld g;
    FirstRunWorld& f = g.f;
    // An AI agent answering to Alice: registered by her at once (her own
    // delegation), then what it may do, which the organization signs.
    const auto registering = f.w.post_as("/console/api/prepare",
                                         {{"action", "machine.register"},
                                          {"name", "helper"},
                                          {"agent", true},
                                          {"model", "a-model"},
                                          {"responsible", "Alice"},
                                          {"then", {{"may", {{"register", true}}}}}},
                                         g.owner);
    INFO(body(registering));
    REQUIRE(registering.status == 200);
    CHECK(answer_of(registering)["summary"]["approvals"]["needed"] == false);
    const auto registered = approve(f.w, g.owner, answer_of(registering), f.alice);
    INFO(body(registered));
    REQUIRE(registered.status == 201);
    const std::string machine = answer_of(registered)["statement_id"].get<std::string>();
    const auto granting = f.w.post_as(
        "/console/api/prepare",
        {{"action", "machine.delegate"}, {"actor", machine}, {"may", {{"register", true}}}},
        g.owner);
    INFO(body(granting));
    REQUIRE(granting.status == 200);
    CHECK(answer_of(granting)["summary"]["approvals"]["needed"] == true);
    CHECK(answer_of(granting)["summary"]["approvals"]["rules"][0]["source"] == "guardians");
    const auto held = approve(f.w, g.owner, answer_of(granting), f.alice);
    INFO(body(held));
    REQUIRE(held.status == 202);
    const std::string grant = answer_of(held)["id"].get<std::string>();
    // Not yet set up: its grant waits.
    CHECK(answer_of(f.w.get("/console/api/automation", g.owner))["set_up"].empty());
    REQUIRE(give_held(f, grant, g.bob, g.bob_key).status == 202);
    REQUIRE(give_held(f, grant, g.carol, g.carol_key).status == 201);
    // Then it is listed, and its key is handed out once.
    const auto listed = answer_of(f.w.get("/console/api/automation", g.owner))["set_up"];
    REQUIRE(listed.size() == 1);
    CHECK(listed[0]["actor"] == machine);
    CHECK(listed[0]["delegation"] == grant);
    CHECK(listed[0]["agent"] == true);
    const auto setup = f.w.post_as(
        "/console/api/automation/setup",
        {{"actor", machine}, {"delegation", grant}, {"passphrase", "a long passphrase"}}, g.owner);
    INFO(body(setup));
    CHECK(setup.status == 200);
    CHECK(answer_of(f.w.get("/console/api/automation", g.owner))["set_up"].empty());
}

namespace {

/// The console's node for the long term (spec v0.21): the log keys it signs
/// with, as `kanhe-console run` gives them (the next one held ahead of its
/// rotation while the log key is classical), and checkpoints made with them,
/// as LedgerApi::checkpoint_now makes them.
struct LongTermNode {
    std::vector<std::shared_ptr<const kanhe::crypto::Signer>> ring;

    LongTermNode(FirstRunWorld& f, Served& served) : ring(console::served_log_keys(f.w.keys)) {
        std::vector<kanhe::crypto::PublicKey> keys;
        for (const auto& key : ring) {
            keys.push_back(key->public_key());
        }
        f.w.web.set_node_log_keys(keys);
        f.w.web.set_checkpointer([this, &served](auto respond) {
            std::vector<const kanhe::crypto::Signer*> signers;
            for (const auto& key : ring) {
                signers.push_back(key.get());
            }
            const auto made = served.session.ledger().checkpoint(kanhe::ledger::LogKeys(signers));
            http::Response r;
            r.status = made ? 200 : 500;
            const std::string text =
                made ? std::string("{}")
                     : nlohmann::json{{"error", {{"message", made.error().detail}}}}.dump();
            r.body.assign(text.begin(), text.end());
            respond(std::move(r));
        });
    }
};

std::vector<std::string> sealed_names(console::KeyStore& keys) {
    std::vector<std::string> out;
    for (const auto& k : keys.keys()) {
        out.push_back(k.name);
    }
    std::ranges::sort(out);
    return out;
}

const nlohmann::json convert{{"action", "long-term.convert"}};

} // namespace

TEST_CASE("a first run for records that last decades makes the ledger's keys post-quantum",
          "[console][setup][long-term]") {
    FirstRunWorld f({}, true);
    Served served(f);
    CHECK(f.made["long_term"] == true);
    const std::string owner = f.made["session"].get<std::string>();
    // Its genesis names ML-DSA-65 root and log keys; the console's witness
    // key is ML-DSA-65 too; the owner's and the machine's keys are as before.
    const auto& state = served.session.state();
    CHECK(state.root_key().algorithm == kanhe::crypto::SigAlg::ml_dsa_65);
    CHECK(state.log_key().algorithm == kanhe::crypto::SigAlg::ml_dsa_65);
    CHECK(f.w.keys.open("witness").public_key().algorithm == kanhe::crypto::SigAlg::ml_dsa_65);
    CHECK(f.w.keys.open("owner").public_key().algorithm == kanhe::crypto::SigAlg::ed25519);
    CHECK(f.w.keys.open("machine").public_key().algorithm == kanhe::crypto::SigAlg::ed25519);
    // The node needs no next log key, so none is made.
    LongTermNode node(f, served);
    CHECK(node.ring.size() == 1);
    CHECK(sealed_names(f.w.keys) ==
          std::vector<std::string>{"log", "machine", "owner", "root", "witness"});
    // Settings say so; there is nothing to convert, and Home has no reminder.
    const auto lt = answer_of(f.w.get("/console/api/long-term", owner));
    CHECK(lt["status"]["post_quantum"] == true);
    CHECK(lt["status"]["genesis_post_quantum"] == true);
    CHECK(lt["readiness"]["vault"] == "ML-KEM-768");
    CHECK(lt["readiness"]["console_keys"] == "ML-KEM-768");
    CHECK(lt["readiness"]["new_console_backups"] == "ML-KEM-768");
    CHECK(lt["readiness"]["people"]["classical"] == 1);
    CHECK(lt["readiness"]["machines"]["classical"] == 1);
    CHECK(lt["readiness"]["presence"]["classical"] == 1);
    CHECK(lt["readiness"]["transport"] == "not-checked");
    CHECK(lt["readiness"]["evidence"] == "verify-separately");
    CHECK(lt["next"].is_null());
    CHECK(lt["remaining"].empty());
    CHECK(answer_of(f.w.get("/console/api/home", owner))["long_term"]["log_key_classical"] ==
          false);
    const auto refused = f.w.post_as("/console/api/prepare", convert, owner);
    CHECK(refused.status == 409);
    CHECK(body(refused).find("post-quantum already") != std::string::npos);
}

TEST_CASE("a classical ledger is prepared for the long term: two taps, then a checkpoint",
          "[console][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const auto old_root = served.session.state().root_key();
    const auto old_log = served.session.state().log_key();
    CHECK(old_log.algorithm == kanhe::crypto::SigAlg::ed25519);
    // The node holds the next log key ahead of the rotation: made once,
    // sealed, and the same at the next start.
    LongTermNode node(f, served);
    REQUIRE(node.ring.size() == 2);
    const auto next_log = node.ring[1]->public_key();
    CHECK(next_log.algorithm == kanhe::crypto::SigAlg::ml_dsa_65);
    const auto again = console::served_log_keys(f.w.keys);
    REQUIRE(again.size() == 2);
    CHECK(again[1]->public_key() == next_log);
    CHECK(f.w.keys.open("log-next").public_key() == next_log);

    // Classical: Home reminds, and Settings say what it takes.
    CHECK(answer_of(f.w.get("/console/api/home", owner))["long_term"]["log_key_classical"] == true);
    auto lt = answer_of(f.w.get("/console/api/long-term", owner));
    CHECK(lt["status"]["post_quantum"] == false);
    CHECK(lt["next"] == "rotate-log-key");
    CHECK(lt["may_convert"] == true);
    CHECK(lt["remaining"] == nlohmann::json::array({"rotate-log-key", "rotate-root-key"}));
    CHECK(lt["steps"][0]["from"]["algorithm"] == "Ed25519");
    CHECK(lt["steps"][0]["to"]["algorithm"] == "ML-DSA-65");
    CHECK(lt["guardians"] == false);

    // The log key's rotation, signed by the organization after the tap.
    const auto first = f.w.post_as("/console/api/prepare", convert, owner);
    INFO(body(first));
    REQUIRE(first.status == 200);
    const auto prepared = answer_of(first);
    CHECK(prepared["summary"]["type"] == "ledger-rotate-log-key");
    CHECK(prepared["summary"]["algorithm"] == "ML-DSA-65");
    CHECK(prepared["summary"]["by_organization"] == true);
    CHECK(prepared["summary"]["long_term"] == "rotate-log-key");
    CHECK(prepared["summary"]["approvals"]["needed"] == false);
    const auto rotated = approve(f.w, owner, prepared, f.alice);
    INFO(body(rotated));
    REQUIRE(rotated.status == 201);
    // The new log key is in effect, and is the console's log key now.
    CHECK(served.session.state().log_key() == next_log);
    CHECK(f.w.keys.open("log").public_key() == next_log);
    CHECK(f.w.keys.open("log-retired").public_key() == old_log);
    CHECK(sealed_names(f.w.keys) ==
          std::vector<std::string>{"log", "log-retired", "machine", "owner", "root", "witness"});

    // Then the top key's.
    lt = answer_of(f.w.get("/console/api/long-term", owner));
    CHECK(lt["next"] == "rotate-root-key");
    CHECK(lt["steps"][0]["status"] == "kept");
    const auto second = f.w.post_as("/console/api/prepare", convert, owner);
    INFO(body(second));
    REQUIRE(second.status == 200);
    const auto prepared_root = answer_of(second);
    CHECK(prepared_root["summary"]["type"] == "actor-rotate-key");
    CHECK(prepared_root["summary"]["subject"] ==
          kanhe::to_hex(served.session.state().ledger_id().bytes()));
    CHECK(prepared_root["summary"]["algorithm"] == "ML-DSA-65");
    CHECK(prepared_root["summary"]["long_term"] == "rotate-root-key");
    const auto next_root = f.w.keys.open("root-next").public_key();
    REQUIRE(approve(f.w, owner, prepared_root, f.alice).status == 201);
    CHECK(served.session.state().root_key() == next_root);
    CHECK(f.w.keys.open("root").public_key() == next_root);
    CHECK(f.w.keys.open("root-retired").public_key() == old_root);
    CHECK(f.w.post_as("/console/api/prepare", convert, owner).status == 409);

    // Then the checkpoint with the new log key.
    lt = answer_of(f.w.get("/console/api/long-term", owner));
    CHECK(lt["status"]["post_quantum"] == true);
    const auto finished =
        f.w.post_as("/console/api/long-term/checkpoint", nlohmann::json::object(), owner);
    INFO(body(finished));
    REQUIRE(finished.status == 200);
    const auto done = answer_of(finished);
    CHECK(done["status"]["post_quantum"] == true);
    CHECK(done["status"]["genesis_post_quantum"] == false);
    CHECK(done["status"]["log_key"]["algorithm"] == "ML-DSA-65");
    CHECK(done["steps"][2]["status"] == "done");
    CHECK(done["next"].is_null());
    CHECK(kanhe::client::long_term_checkpointed(served.session.ledger()));
    // Home reminds no more; the node, started again, holds the new key only.
    CHECK(answer_of(f.w.get("/console/api/home", owner))["long_term"]["log_key_classical"] ==
          false);
    const auto restarted = console::served_log_keys(f.w.keys);
    REQUIRE(restarted.size() == 1);
    CHECK(restarted[0]->public_key() == next_log);
    // The organization's statements sign with the new top key.
    HeldAtNode held_at{served.session.ledger(), f.w.clock, f.w.dir.path};
    held_at.serve(f.w.web);
    const auto guardians =
        f.w.post_as("/console/api/prepare",
                    {{"action", "guardians.set"},
                     {"k", 1},
                     {"guardians", nlohmann::json::array({actor_of(f, owner, "Alice")})},
                     {"within_days", 7},
                     {"no_spare", true}},
                    owner);
    REQUIRE(guardians.status == 200);
    // Signed with the new top key, and held for its guardian's approval.
    const auto held = approve(f.w, owner, answer_of(guardians), f.alice);
    INFO(body(held));
    CHECK(held.status == 202);
    std::vector<std::string> actions;
    for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
        actions.push_back(a.action);
    }
    CHECK(std::ranges::contains(actions, std::string("long-term.log-key")));
    CHECK(std::ranges::contains(actions, std::string("long-term.root-key")));
    CHECK(std::ranges::contains(actions, std::string("long-term.checkpoint")));
}

TEST_CASE("preparing for the long term is an owner's, unlocked, with the next key held",
          "[console][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string admin = f.w.session_for("Ann", console::Role::admin);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    LongTermNode node(f, served);
    CHECK(f.w.post_as("/console/api/prepare", convert, admin).status == 403);
    CHECK(f.w.post_as("/console/api/prepare", convert, viewer).status == 403);
    auto lt = answer_of(f.w.get("/console/api/long-term", admin));
    CHECK(lt["readiness"]["vault"] == "X25519");
    CHECK(lt["readiness"]["console_keys"] == "X25519");
    CHECK(lt["readiness"]["new_console_backups"] == "X25519");
    CHECK(answer_of(f.w.get("/console/api/long-term", viewer))["readiness"].is_null());
    CHECK(lt["may_convert"] == false);
    CHECK(lt["why_not"] == "owner");
    CHECK(
        f.w.post_as("/console/api/long-term/checkpoint", nlohmann::json::object(), viewer).status ==
        403);
    CHECK(f.w.post_as("/console/api/long-term/renew", {{"upload", "x"}}, viewer).status == 403);
    CHECK(f.w.post_as("/console/api/long-term/elsewhere", nlohmann::json::object(), owner).status ==
          404);
    CHECK(f.w.post_as("/console/api/long-term", nlohmann::json::object(), owner).status == 405);
    // A node that does not hold the next log key: never rotated to.
    f.w.web.set_node_log_keys({node.ring[0]->public_key()});
    lt = answer_of(f.w.get("/console/api/long-term", owner));
    CHECK(lt["why_not"] == "restart");
    const auto restart = f.w.post_as("/console/api/prepare", convert, owner);
    CHECK(restart.status == 409);
    CHECK(body(restart).find("restart the console") != std::string::npos);
    // Locked: nothing is signed.
    const std::string code = f.made["recovery_code"].get<std::string>();
    f.w.keys.lock();
    CHECK(answer_of(f.w.get("/console/api/long-term", owner))["why_not"] == "locked");
    CHECK(f.w.post_as("/console/api/prepare", convert, owner).status == 423);
    REQUIRE(f.w.keys.unlock({console::SlotKind::recovery, {}}, code));
}

TEST_CASE("a proof file is renewed with this ledger's newest attested checkpoint",
          "[console][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    LongTermNode node(f, served);
    const auto id = register_photo(f, owner, "the photo itself");
    const auto exported = proof(f.w, owner, {{"record", kanhe::to_hex(id.bytes())}});
    REQUIRE(exported.status == 200);
    const std::string old_proof(exported.body.begin(), exported.body.end());
    auto renew = [&](const std::string& content, const std::string& token = {}) {
        const std::string as = token.empty() ? owner : token;
        const auto uploaded = upload(f.w, as, "proof.cbor", content);
        REQUIRE(uploaded.status == 200);
        return f.w.post_as("/console/api/long-term/renew",
                           {{"upload", answer_of(uploaded)["upload"]}}, as);
    };
    auto code_of = [](const http::Response& r) {
        return answer_of(r)["error"]["code"].get<std::string>();
    };
    // Not a proof file.
    const auto junk = renew("not a proof");
    CHECK(junk.status == 422);
    CHECK(code_of(junk) == "not_a_proof");

    // The ledger prepared for the long term: two taps, and its checkpoint.
    for (int step = 0; step < 2; ++step) {
        const auto prepared = f.w.post_as("/console/api/prepare", convert, owner);
        REQUIRE(prepared.status == 200);
        REQUIRE(approve(f.w, owner, answer_of(prepared), f.alice).status == 201);
    }
    REQUIRE(
        f.w.post_as("/console/api/long-term/checkpoint", nlohmann::json::object(), owner).status ==
        200);
    // Nothing has attested a checkpoint since the proof was made.
    const auto unattested = renew(old_proof);
    CHECK(unattested.status == 409);
    CHECK(code_of(unattested) == "not_attested");

    // A witness whose key is ML-DSA-65 cosigns the latest checkpoint (dated),
    // following the ledger from its genesis.
    TempDirectory archive;
    auto witness_key = kanhe::crypto::openssl::KeyPair::generate(kanhe::crypto::SigAlg::ml_dsa_65);
    REQUIRE(witness_key);
    kanhe::Bytes genesis;
    REQUIRE(served.session.ledger().visit_entry(
        0, [&](kanhe::ByteView e) { genesis.assign(e.begin(), e.end()); }));
    const auto ledger_id = served.session.state().ledger_id();
    kanhe::client::add_witnessed(archive.path,
                                 kanhe::client::state_from_genesis(genesis, "archive", ledger_id));
    const auto request = served.session.ledger().cosign_request(0);
    REQUIRE(request);
    const auto cosignature = kanhe::client::witness_cosign(
        archive.path, *witness_key, *kanhe::protocol::encode_cosign_request(*request),
        f.w.clock.now());
    INFO((cosignature ? std::string() : std::string(cosignature.error().detail)));
    REQUIRE(cosignature);
    REQUIRE(served.session.ledger().add_cosignature(*cosignature, witness_key->public_key()));

    // Renewed, though this console does not trust that witness yet.
    const auto untrusted = renew(old_proof);
    INFO(body(untrusted));
    REQUIRE(untrusted.status == 200);
    const auto first = answer_of(untrusted);
    CHECK(first["name"] == "proof-renewed.cbor");
    CHECK(first["renewals"] == 1);
    CHECK(first["added"]["key_rotations"] == 2);
    CHECK(first["added"]["cosignatures"] == 1);
    CHECK(first["tree_size"].get<std::uint64_t>() > first["from_size"].get<std::uint64_t>());
    CHECK(first["long_term"]["post_quantum"] == false);
    const auto renewed_bytes = *kanhe::from_base64url(first["file"].get<std::string>());
    // Whoever trusts the witness finds a post-quantum attestation covering it.
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = ledger_id;
    options.trusted_witnesses.push_back(witness_key->public_key());
    const auto checked = kanhe::ledger::verify_bundle(provider(), renewed_bytes, options);
    INFO((checked ? std::string() : std::string(checked.error().detail)));
    REQUIRE(checked);
    // Renewed again with nothing newer: nothing to add.
    const auto again = renew(std::string(renewed_bytes.begin(), renewed_bytes.end()));
    CHECK(again.status == 409);
    CHECK(code_of(again) == "nothing_new");

    // Once this console asks that witness, the renewal says it covers it.
    kanhe::client::save_used_witnesses(
        f.w.dir.path, {kanhe::client::UsedWitness{"archive", "https://archive.example.org",
                                                  witness_key->public_key(), f.w.clock.now()}});
    const auto trusted = renew(old_proof);
    INFO(body(trusted));
    REQUIRE(trusted.status == 200);
    const auto lt = answer_of(trusted)["long_term"];
    CHECK(lt["post_quantum"] == true);
    REQUIRE(lt["attested_by"].size() >= 1);
    CHECK(lt["attested_by"][0]["kind"] == "witness");
    CHECK(lt["attested_by"][0]["algorithm"] == "ml-dsa-65");
    std::vector<std::string> actions;
    for (const console::Activity& a : console::read_activity(f.w.state, 50)) {
        actions.push_back(a.action);
    }
    CHECK(std::ranges::contains(actions, std::string("evidence.renew")));

    // A proof file of another ledger is refused, with what to do.
    FirstRunWorld other;
    Served other_served(other);
    const std::string other_owner = other.made["session"].get<std::string>();
    const auto other_id = register_photo(other, other_owner, "another photo");
    const auto elsewhere =
        proof(other.w, other_owner, {{"record", kanhe::to_hex(other_id.bytes())}});
    REQUIRE(elsewhere.status == 200);
    const auto refused = renew(std::string(elsewhere.body.begin(), elsewhere.body.end()));
    CHECK(refused.status == 409);
    CHECK(code_of(refused) == "other_ledger");
}

TEST_CASE("under guardians, each new key waits for them, and the console goes on by itself",
          "[console][long-term][guardians]") {
    GuardedWorld g;
    FirstRunWorld& f = g.f;
    LongTermNode node(f, g.served);
    const auto next_log = node.ring.at(1)->public_key();
    auto lt = answer_of(f.w.get("/console/api/long-term", g.owner));
    CHECK(lt["guardians"] == true);
    // The log key's rotation: for the guardians' approval.
    const auto prepared = f.w.post_as("/console/api/prepare", convert, g.owner);
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    CHECK(answer_of(prepared)["summary"]["approvals"]["needed"] == true);
    CHECK(answer_of(prepared)["summary"]["approvals"]["rules"][0]["source"] == "guardians");
    const auto sent = approve(f.w, g.owner, answer_of(prepared), f.alice);
    INFO(body(sent));
    REQUIRE(sent.status == 202);
    const std::string first = answer_of(sent)["id"].get<std::string>();
    lt = answer_of(f.w.get("/console/api/long-term", g.owner));
    CHECK(lt["why_not"] == "held");
    REQUIRE(lt["held"].size() == 1);
    CHECK(lt["held"][0]["step"] == "rotate-log-key");
    CHECK(f.w.post_as("/console/api/prepare", convert, g.owner).status == 409);
    REQUIRE(give_held(f, first, g.bob, g.bob_key).status == 202);
    REQUIRE(give_held(f, first, g.carol, g.carol_key).status == 201);
    CHECK(g.served.session.state().log_key() == next_log);

    // At the next look, the new log key is the console's, and the top key's
    // rotation goes for their approval by itself.
    REQUIRE(f.w.get("/console/api/home", g.owner).status == 200);
    CHECK(f.w.keys.open("log").public_key() == next_log);
    lt = answer_of(f.w.get("/console/api/long-term", g.owner));
    REQUIRE(lt["held"].size() == 1);
    CHECK(lt["held"][0]["step"] == "rotate-root-key");
    const std::string second = lt["held"][0]["id"].get<std::string>();
    REQUIRE(give_held(f, second, g.bob, g.bob_key).status == 202);
    REQUIRE(give_held(f, second, g.carol, g.carol_key).status == 201);

    // Then the checkpoint with the new log key, by itself too.
    REQUIRE(f.w.get("/console/api/home", g.owner).status == 200);
    CHECK(g.served.session.state().root_key().algorithm == kanhe::crypto::SigAlg::ml_dsa_65);
    CHECK(f.w.keys.open("root").public_key() == g.served.session.state().root_key());
    CHECK(kanhe::client::long_term_checkpointed(g.served.session.ledger()));
    lt = answer_of(f.w.get("/console/api/long-term", g.owner));
    CHECK(lt["status"]["post_quantum"] == true);
    CHECK(lt["next"].is_null());
    CHECK(lt["held"].empty());
}

#endif
