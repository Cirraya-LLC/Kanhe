// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/kinds.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/environment.hpp>

#include "support/ledger_world.hpp"
#include "world.hpp"

namespace console_tests {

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

TEST_CASE("a stopped console finishes only registered key rotations and can resume each step",
          "[console][keys][long-term]") {
    using namespace kanhe;
    const TempDirectory dir;
    ledger::SeededEntropy entropy(37);
    console::KeyStore keys(dir.path);
    static_cast<void>(keys.initialize(entropy));
    const auto log = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto root = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto next_log = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto next_root = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    REQUIRE(log);
    REQUIRE(root);
    REQUIRE(next_log);
    REQUIRE(next_root);
    keys.seal("log", *log);
    keys.seal("root", *root);
    keys.seal("log-next", *next_log);
    keys.seal("root-next", *next_root);

    // Only the log rotation has reached the ledger.
    console::settle_rotated_keys(keys, next_log->public_key(), root->public_key());
    CHECK(keys.open("log-retired").public_key() == log->public_key());
    CHECK(keys.open("log").public_key() == next_log->public_key());
    CHECK(keys.open("root").public_key() == root->public_key());
    CHECK(keys.open("root-next").public_key() == next_root->public_key());
    REQUIRE(keys.keys().size() == 4);
    CHECK_FALSE(console::sealed_ledger_keys(keys).next_log);

    // Resume the root rotation after each possible interruption.
    SECTION("before retiring the old key") {
        CHECK(keys.open("root").public_key() == root->public_key());
    }
    SECTION("after keeping a retired copy") {
        keys.seal("root-retired", *root);
    }
    SECTION("after replacement but before removing the pending name") {
        keys.seal("root-retired", *root);
        keys.seal("root", *next_root);
    }
    for (int attempt = 0; attempt < 2; ++attempt) {
        console::settle_rotated_keys(keys, next_log->public_key(), next_root->public_key());
        CHECK(keys.open("root-retired").public_key() == root->public_key());
        CHECK(keys.open("root").public_key() == next_root->public_key());
        CHECK(keys.open("log-retired").public_key() == log->public_key());
        CHECK(keys.open("log").public_key() == next_log->public_key());
        CHECK(keys.keys().size() == 4);
        CHECK_FALSE(console::sealed_ledger_keys(keys).next_root);
    }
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
    CHECK_FALSE(json_of(plain)["public_key"].contains("extensions"));

    const std::string code = w.keys.initialize(w.entropy);
    w.keys.add_slot({console::SlotKind::passphrase, {}}, "the owner's passphrase");
    w.keys.lock();
    const auto begun = w.post("/console/api/sign-in/begin", nlohmann::json::object());
    const auto salt = json_of(begun)["public_key"]["extensions"]["prf"]["eval"]["first"];
    CHECK(salt.get<std::string>().size() == 43);

    // Locked: a PRF the console has no slot for does not unlock it.
    const std::string prf = kanhe::to_base64url(kanhe::Bytes(32, 0x42));
    const auto first = w.sign_in(alice, prf);
    REQUIRE(first.status == 200);
    CHECK(json_of(first)["keys"] == "locked");
    CHECK(unlock(token, {{"secret", "not the passphrase"}}).status == 403);
    const auto opened = unlock(token, {{"secret", "the owner's passphrase"}});
    REQUIRE(opened.status == 200);
    CHECK(json_of(opened)["keys"] == "unlocked");

    // Unlocked, the owner's next sign-in gives her passkey a slot of its own...
    REQUIRE(w.sign_in(alice, prf).status == 200);
    CHECK(w.keys.slots().size() == 3);
    CHECK(json_of(unlock(token, {{"lock", true}}))["keys"] == "locked");
    // ...so that the next one unlocks the console.
    const auto again = w.sign_in(alice, prf);
    CHECK(json_of(again)["keys"] == "unlocked");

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
    CHECK(json_of(demoted)["keys"] == "locked");
}

namespace {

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
        return web.handle(json_request("POST", path, body, session));
    }

    nlohmann::json endorse(const std::string& role, const std::string& session) {
        const auto r = post("/console/api/prepare",
                            {{"action", "record.endorse"},
                             {"record", kanhe::to_hex(record.bytes())},
                             {"role", role}},
                            session);
        auto answer = json_of(r);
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
    const auto registered = json_of(approved);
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
    auto view = json_of(listed);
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
    CHECK(json_of(checked)["to_issue"] == 2);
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
    const auto prepared = json_of(r);
    CHECK(prepared["summary"]["reason"] == "issued by mistake");
    REQUIRE(w.approve(prepared, w.alice_passkey, w.challenge_of(prepared), w.token).status == 200);
    CHECK(w.ledger.ledger().state().record(w.record)->revoked);
}

} // namespace console_tests
