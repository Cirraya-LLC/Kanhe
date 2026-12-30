// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/records.hpp>
#include <kanhe/console/people.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/approval_file.hpp>
#include <kanhe/core/protocol/approvals.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/ranges.hpp>
#include <kanhe/core/protocol/record.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/node/approvals.hpp>

#include "held.hpp"
#include "support/ledger_world.hpp"

namespace console_tests {

namespace {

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
        return web.handle(json_request(std::move(method), path, body, token));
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

} // namespace console_tests
