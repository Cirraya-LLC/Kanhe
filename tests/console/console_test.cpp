// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/contracts.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/search/index.hpp>

#include "support/ledger_world.hpp"
#include "world.hpp"

namespace console_tests {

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

TEST_CASE("the first owner sets the console up with a passkey, then signs in",
          "[console][passkeys]") {
    ConsoleWorld w;
    const auto alice = passkey(1);
    const std::string setup = w.invite("", console::Role::owner);

    const auto made = w.enroll(alice, setup, "Alice");
    REQUIRE(made.status == 200);
    auto who = request("GET", "/console/api/session", "localhost:7470");
    who.headers.emplace_back("authorization", "Bearer " + session_of(made));
    const auto me = json_of(w.web.handle(who));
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
    CHECK(json_of(signed_in)["user"] == "Alice");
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
    const auto options = json_of(begun);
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
    expired["ceremony"] = json_of(late)["ceremony"];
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
    CHECK(json_of(made)["role"] == "member");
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

    const auto home = json_of(w.get("/console/api/home", token));
    CHECK(home["counts"]["records"] == 3);
    CHECK(home["ledger"]["organization"] == ledger.ledger().state().organization());
    CHECK(home["you"]["role"] == "viewer");

    const auto things = json_of(w.get("/console/api/things", token));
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
    const auto limited = json_of(w.get(path, viewer));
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
    CHECK(json_of(w.get(path, admin)).at("last_restore_drill").is_null());
    status.drill->ledger_id = limited.at("ledger_id").get<std::string>();
    console::save_backup_status(w.state, status);
    const auto full = json_of(w.get(path, admin));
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
    const auto failed = json_of(w.get(path, admin));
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

    const auto things = json_of(w.get("/console/api/things", token));
    REQUIRE(things["records"].size() == 2);
    CHECK(things["records"][0]["superseded"] == false); // newest first: v2
    CHECK(things["records"][1]["superseded"] == true);

    const std::string hex1 = kanhe::to_hex(v1.bytes());
    const std::string hex2 = kanhe::to_hex(v2.bytes());
    const auto old = json_of(w.get("/console/api/records/" + hex1, token));
    CHECK(old["superseded_by"] == hex2);
    CHECK(old["supersedes"].is_null());
    CHECK(old["superseded_index"] == 2);
    REQUIRE(old["versions"].size() == 2);
    CHECK(old["versions"][0]["current"] == true);
    CHECK(old["versions"][1]["id"] == hex2);
    const auto latest = json_of(w.get("/console/api/records/" + hex2, token));
    CHECK(latest["supersedes"] == hex1);
    CHECK(latest["superseded_by"].is_null());
    CHECK(latest["versions"][1]["current"] == true);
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

} // namespace console_tests
