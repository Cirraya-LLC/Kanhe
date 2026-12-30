// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/records.hpp>
#include <kanhe/client/session.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/ledger/environment.hpp>

#include "world.hpp"

namespace console_tests {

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
        return json_of(r);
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
    const auto answer = json_of(recovered);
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
    const auto begun = json_of(invited);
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
        return json_of(w.web.handle(request("GET", "/console/api/start", "localhost:7470")));
    };
    CHECK(start()["first_run"] == false);
    CHECK(start()["language"].is_null());

    const auto seen = json_of(w.get("/console/api/settings", viewer));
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
    CHECK(json_of(changed)["may_change"] == true);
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
    CHECK(json_of(signed_in)["keys"] == "unlocked");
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
    const auto prepared = json_of(prepared_answer);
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

} // namespace console_tests
