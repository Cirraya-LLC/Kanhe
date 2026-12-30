// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/public_witness.hpp>
#include <kanhe/client/relay.hpp>
#include <kanhe/client/relay_server.hpp>
#include <kanhe/client/session.hpp>
#include <kanhe/client/witness.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/error.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/core/protocol/witness.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/ledger.hpp>

#include "world.hpp"

namespace console_tests {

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
    const auto described = json_of(*witness.handle(info, "192.0.2.1", t));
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
        json_of(fa.w.post_as("/console/api/parties", {{"invite", "bob"}}, a))["code"];
    const auto accepted =
        json_of(fb.w.post_as("/console/api/parties", {{"accept", code}, {"name", "alice"}}, b));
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
    auto view = json_of(fa.w.get("/console/api/parties", a))["peers"][0];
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
    view = json_of(fa.w.get("/console/api/parties", a))["peers"][0];
    CHECK(view["we_witness"]["size"] == cosigned);
    CHECK(view["we_witness"]["refused"].is_string());
    // Bob's own next checkpoint is still cosigned, and clears it.
    static_cast<void>(bob.session.submit(root, device("plotter"), std::nullopt));
    REQUIRE(bob.session.ledger().checkpoint(log));
    REQUIRE(cosign(bob.session.ledger(), cosigned));
    CHECK_FALSE(
        json_of(fa.w.get("/console/api/parties", a))["peers"][0]["we_witness"].contains("refused"));

    // Locked, the witness cosigns nothing.
    fa.w.keys.lock();
    CHECK_FALSE(cosign(bob.session.ledger(), cosigned));
}

} // namespace console_tests
