// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/errors.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/people.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/crypto.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/node/executor.hpp>

#include "actions.hpp"

namespace console_tests {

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
    const std::string link = json_of(invited)["link"].get<std::string>();
    REQUIRE(link.starts_with("http://localhost:7470/console/#/enroll/khi_"));
    const auto bob_key = passkey(2);
    const auto enrolled = f.w.enroll(bob_key, link.substr(link.find("khi_")), "Bob");
    REQUIRE(enrolled.status == 200);
    const std::string bob = json_of(enrolled)["session"].get<std::string>();
    auto person = [&](const std::string& name) {
        for (const auto& u : json_of(f.w.get("/console/api/people", owner))["users"]) {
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
        const auto approved = approve(f.w, owner, json_of(prepared), f.alice);
        INFO(body(approved));
        REQUIRE(approved.status == 201);
        return json_of(prepared)["summary"];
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
        const auto file = json_of(upload(f.w, bob, "mine.jpg", "Bob's photo"));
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
    const auto approved = approve(f.w, bob, json_of(prepared), bob_key);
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
    const std::string again_link = json_of(again)["link"].get<std::string>();
    REQUIRE(f.w.enroll(passkey(3), again_link.substr(again_link.find("khi_")), "Bob").status ==
            200);
    CHECK(f.w.get("/console/api/tokens", bob).status == 401);
    CHECK(f.w.get("/console/api/people", bob).status == 401);

    // Tokens for programs, shown once.
    const auto made =
        f.w.post_as("/console/api/tokens", {{"create", "robot"}, {"scopes", {"read"}}}, owner);
    REQUIRE(made.status == 200);
    CHECK(json_of(made)["token"].get<std::string>().starts_with("kht_"));
    CHECK(f.w.post_as("/console/api/tokens", {{"create", "robot"}, {"scopes", {"read"}}}, owner)
              .status == 409);
    const auto tokens = json_of(f.w.get("/console/api/tokens", owner))["tokens"];
    CHECK(std::ranges::any_of(tokens, [](const auto& t) {
        return t["name"] == "robot" && t["scopes"] == nlohmann::json{"read"};
    }));
    CHECK(f.w.post_as("/console/api/tokens", {{"revoke", "robot"}}, owner).status == 200);

    // The activity log: who did what, newest first.
    const auto activity = json_of(f.w.get("/console/api/activity", owner))["activity"];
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
        return json_of(prepared);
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
        const auto approved = approve(f.w, owner, json_of(prepared), f.alice);
        INFO(body(approved));
        REQUIRE(approved.status == 201);
        return json_of(approved)["statement_id"].get<std::string>();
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
    CHECK(approve(f.w, owner, json_of(pending), f.alice).status == 403);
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
    const auto out = json_of(handed);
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
    const auto tokens = json_of(f.w.get("/console/api/tokens", owner))["tokens"];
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
    const auto agent = json_of(setup(helper, allowed, "another passphrase"));
    CHECK(agent["mcp"]["mcpServers"]["kanhe"]["args"][0] == "mcp");
    CHECK_FALSE(agent.contains("config"));

    const auto view = json_of(f.w.get("/console/api/automation", owner));
    const auto work = json_of(f.w.get("/console/api/automation?work=1", owner));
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
    CHECK(json_of(f.w.get("/console/api/automation", member))["machines"].empty());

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
    const auto people = json_of(f.w.get("/console/api/people", owner));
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

} // namespace console_tests
