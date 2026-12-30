// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <chrono>
#include <filesystem>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/peers.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/exchange.hpp>
#include <kanhe/node/peers.hpp>

#include "actions.hpp"

namespace console_tests {

namespace {

/// Uploads a file to a console: its upload id.
std::string uploaded(ConsoleWorld& w, const std::string& token, const std::string& name,
                     const kanhe::Bytes& content) {
    const auto answer =
        upload(w, token, name,
               std::string_view(reinterpret_cast<const char*>(content.data()), content.size()));
    REQUIRE(answer.status == 200);
    return json_of(answer)["upload"].get<std::string>();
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
    const auto read = json_of(fb.w.post_as("/console/api/exchange/read", {{"upload", on_bob}}, b));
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
    CHECK(json_of(prepared)["summary"]["consent"]["function"] == "lend");
    const auto consented = approve(fb.w, b, json_of(prepared), fb.alice);
    REQUIRE(consented.status == 201);
    const std::string record = json_of(consented)["statement_id"].get<std::string>();
    const auto answered = post_async(fb.w, "/console/api/exchange/consent", b,
                                     {{"record", record}, {"upload", on_bob}});
    REQUIRE(answered.status == 200);

    // Alice reads the consent, and records the loan with it.
    const std::string on_alice = uploaded(fa.w, a, "lend-consent.kanhe", answered.body);
    const auto consent =
        json_of(fa.w.post_as("/console/api/exchange/read", {{"upload", on_alice}}, a));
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
    const auto view = json_of(fa.w.get("/console/api/instances/" + camera, a));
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
    const std::string code = json_of(invited)["code"].get<std::string>();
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
    CHECK(json_of(accepted)["organization"] == "Alice");
    const std::string reply = json_of(accepted)["reply"].get<std::string>();
    // Alice accepts it under the name she invited him with: no code back.
    const auto back = fa.w.post_as("/console/api/parties", {{"accept", reply}, {"name", "bob"}}, a);
    REQUIRE(back.status == 200);
    CHECK(json_of(back)["reply"].is_null());

    const auto listed = json_of(fa.w.get("/console/api/parties", a));
    REQUIRE(listed["peers"].size() == 1);
    CHECK(listed["peers"][0]["name"] == "bob");
    CHECK(listed["peers"][0]["online"] == true);
    CHECK(listed["peers"][0]["ledger"] == kanhe::to_hex(bob.session.state().ledger_id().bytes()));
    CHECK(listed["waiting"].empty());
    // Bob's console is not listening here: the inbox says so, by party.
    const auto inbox = json_of(fb.w.get("/console/api/inbox?refresh=1", b));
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
    CHECK(json_of(fa.w.get("/console/api/parties", a))["peers"].empty());
}

namespace {

/// Answers a request through the asynchronous handle, waiting for an answer
/// that comes from another thread.
http::Response post_waiting(ConsoleWorld& w, const std::string& path, const std::string& token,
                            const nlohmann::json& body) {
    const auto r = json_request("POST", path, body, token, w.origin);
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

/// What a step's approval registered: its statement id.
std::string approved_id(ConsoleWorld& w, const std::string& token, const http::Response& prepared,
                        const kanhe::test::SoftPasskey& passkey) {
    REQUIRE(prepared.status == 200);
    const auto approved = approve(w, token, json_of(prepared), passkey);
    REQUIRE(approved.status == 201);
    return json_of(approved)["statement_id"].get<std::string>();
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
        json_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        json_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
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
    const auto terms = json_of(asked)["summary"]["access"];
    CHECK(terms["kind"] == "request");
    CHECK(terms["record"] == record);
    CHECK(terms["fields"] == nlohmann::json{"place"});
    CHECK(terms["attachments"].is_null());
    const std::string request = approved_id(fb.w, b, asked, fb.alice);
    CHECK(std::filesystem::exists(bob_dir / "vault" / "access" / (request + ".cbor")));
    auto bobs = json_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["time"].is_number_unsigned());
    REQUIRE(bobs["asked_by_us"].size() == 1);
    CHECK(bobs["asked_by_us"][0]["status"] == "waiting");
    CHECK(bobs["asked_by_us"][0]["peer"] == "alice");

    // It reaches Alice's inbox, as her node's POST /v1/access/requests keeps it.
    put(alice_dir / "access" / "inbox" / (request + ".cbor"), evidence_of(fb, bob, request));
    auto alices = json_of(fa.w.get("/console/api/access", a));
    REQUIRE(alices["asked_of_us"].size() == 1);
    CHECK(alices["asked_of_us"][0]["request"] == request);
    CHECK(alices["asked_of_us"][0]["peer"] == "bob");
    CHECK(alices["asked_of_us"][0]["purpose"] == "insurance claim");
    CHECK(alices["asked_of_us"][0]["granted"] == false);
    const auto view = json_of(fa.w.get("/console/api/access/requests/" + request, a));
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
    CHECK(json_of(granting)["summary"]["access"]["fields"] == nlohmann::json{"place"});
    const std::string granted = approved_id(fa.w, a, granting, fa.alice);
    CHECK(json_of(fa.w.get("/console/api/access", a))["granted"][0]["status"] == "not_delivered");
    const auto delivered =
        post_waiting(fa.w, "/console/api/access/deliver", a, {{"grant", granted}});
    REQUIRE(delivered.status == 200);
    const auto outbox = alice_dir / "access" / "outbox" / (request + ".cbor");
    REQUIRE(std::filesystem::exists(outbox));
    alices = json_of(fa.w.get("/console/api/access", a));
    CHECK(alices["granted"][0]["status"] == "delivered");
    CHECK(alices["asked_of_us"][0]["granted"] == true);

    // Bob's console fetches it (as its poll would), and reads it verified.
    put(fb.w.state / "access" / (request + ".cbor"), kanhe::client::read_file(outbox));
    const auto arrived = json_of(fb.w.get("/console/api/access", b))["asked_by_us"][0];
    CHECK(arrived["status"] == "delivered");
    CHECK(arrived["may_open"] == true);
    for (const auto role : {console::Role::viewer, console::Role::member}) {
        const auto reader = fb.w.session_for(role == console::Role::viewer ? "Vera" : "Max", role);
        const auto list = json_of(fb.w.get("/console/api/access", reader));
        CHECK(list["asked_by_us"][0]["may_open"] == false);
        CHECK(fb.w.get("/console/api/access/deliveries/" + request, reader).status == 403);
    }
    const auto opened = json_of(fb.w.get("/console/api/access/deliveries/" + request, b));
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
    bobs = json_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["asked_by_us"][0]["status"] == "accepted");
    CHECK(bobs["asked_by_us"][0]["receipt"] == receipt);
    CHECK(json_of(fb.w.get("/console/api/access/deliveries/" + request, b))["accepted"] == true);
    // The receipt reaches Alice, as her node's POST /v1/access/receipts keeps it.
    REQUIRE(kanhe::node::store_receipt(alice_dir,
                                       *kanhe::protocol::to_id(*kanhe::from_hex(granted)),
                                       evidence_of(fb, bob, receipt)));
    CHECK(json_of(fa.w.get("/console/api/access", a))["granted"][0]["status"] == "acknowledged");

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
    CHECK(json_of(fa.w.get("/console/api/access", a))["asked_of_us"].size() == 1);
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
        json_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        json_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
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
    const auto terms = json_of(asked)["summary"]["access"];
    CHECK(terms["condition"] == "taken is below 2027-01-01");
    CHECK(terms["recipient"] == "");
    const std::string request = approved_id(fb.w, b, asked, fb.alice);
    CHECK_FALSE(std::filesystem::exists(fb.w.dir.path / "vault" / "access" / (request + ".cbor")));
    CHECK(json_of(fb.w.get("/console/api/access", b))["asked_by_us"][0]["condition"] ==
          "taken is below 2027-01-01");

    // It reaches Alice: she sees the question, and that it holds as it stands.
    put(alice_dir / "access" / "inbox" / (request + ".cbor"), evidence_of(fb, bob, request));
    CHECK(json_of(fa.w.get("/console/api/access", a))["asked_of_us"][0]["condition"] ==
          "taken is below 2027-01-01");
    const auto view = json_of(fa.w.get("/console/api/access/requests/" + request, a));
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
    const auto summary = json_of(answering)["summary"]["claim"];
    CHECK(summary["text"] == "taken is below 2027-01-01");
    CHECK(summary["holds"] == true);
    CHECK(summary["answers"] == request);
    const std::string claim = approved_id(fa.w, a, answering, fa.alice);
    CHECK(json_of(fa.w.get("/console/api/access", a))["answered"][0]["status"] == "not_delivered");
    CHECK(post_waiting(fa.w, "/console/api/access/deliver", viewer, {{"claim", claim}}).status ==
          403);
    REQUIRE(post_waiting(fa.w, "/console/api/access/deliver", a, {{"claim", claim}}).status == 200);
    const auto outbox = alice_dir / "access" / "outbox" / (request + ".cbor");
    REQUIRE(std::filesystem::exists(outbox));
    auto alices = json_of(fa.w.get("/console/api/access", a));
    CHECK(alices["answered"][0]["status"] == "delivered");
    CHECK(alices["answered"][0]["peer"] == "bob");
    CHECK(alices["asked_of_us"][0]["granted"] == true);

    // Bob's console fetches it, and reads the answer verified: no fields.
    put(fb.w.state / "access" / (request + ".cbor"), kanhe::client::read_file(outbox));
    const auto opened = json_of(fb.w.get("/console/api/access/deliveries/" + request, b));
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
    CHECK(json_of(receipting)["summary"]["access"]["grant"] == claim);
    const std::string receipt = approved_id(fb.w, b, receipting, fb.alice);
    const auto bobs = json_of(fb.w.get("/console/api/access", b));
    CHECK(bobs["asked_by_us"][0]["status"] == "accepted");
    CHECK(bobs["asked_by_us"][0]["receipt"] == receipt);
    REQUIRE(kanhe::node::store_receipt(alice_dir, *kanhe::protocol::to_id(*kanhe::from_hex(claim)),
                                       evidence_of(fb, bob, receipt)));
    CHECK(json_of(fa.w.get("/console/api/access", a))["answered"][0]["status"] == "acknowledged");

    // A condition that does not hold is answered only on purpose.
    const std::string later = approved_id(
        fb.w, b, ask({{"purpose", "later"}, {"conditions", condition("taken", ">", "2027-01-01")}}),
        fb.alice);
    put(alice_dir / "access" / "inbox" / (later + ".cbor"), evidence_of(fb, bob, later));
    CHECK(json_of(fa.w.get("/console/api/access/requests/" + later, a))["holds"] == false);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "access.answer"}, {"request", later}}, a)
              .status == 422);
    const auto no =
        fa.w.post_as("/console/api/prepare",
                     {{"action", "access.answer"}, {"request", later}, {"allow_no", true}}, a);
    REQUIRE(no.status == 200);
    CHECK(json_of(no)["summary"]["claim"]["holds"] == false);

    // The console answers by itself where the kind lets it, once an owner
    // lets its machine; only what holds, and nothing else.
    auto answering_kind = photo_kind();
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
    auto listed = json_of(fa.w.get("/console/api/access", a));
    CHECK(listed["answers_by_console"] == false);
    CHECK(listed["may_allow_answers"] == true);
    CHECK(fa.w.post_as("/console/api/prepare", {{"action", "machine.answer"}}, viewer).status ==
          403);
    static_cast<void>(approved_id(
        fa.w, a, fa.w.post_as("/console/api/prepare", {{"action", "machine.answer"}}, a),
        fa.alice));
    listed = json_of(fa.w.get("/console/api/access", a));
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
    const auto automatic = json_of(fb.w.get("/console/api/access/deliveries/" + early, b));
    CHECK(automatic["kind"] == "claim");
    CHECK(automatic["holds"] == true);
    CHECK_FALSE(automatic["answered_by"].get<std::string>().contains("present"));
    CHECK(body(fa.w.get("/console/api/activity", a)).contains("access.answered"));
}

} // namespace console_tests
