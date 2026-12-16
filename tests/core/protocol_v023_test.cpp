// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The portable v0.23 vectors. Held statements and evidence export run
// against a real node and ledger in their own integration tests.

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/approval_file.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/ranges.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/state_tree.hpp>
#include <kanhe/crypto/openssl.hpp>

#include "support/vectors.hpp"

namespace {

using namespace kanhe;

const crypto::openssl::Provider& provider() {
    static const crypto::openssl::Provider p;
    return p;
}

const nlohmann::json& vectors() {
    static const auto doc = test::load_vectors("protocol-v0.23.json");
    return doc;
}

} // namespace

TEST_CASE("v0.23 provable_field_x reads numbers, money, and dates with formatting",
          "[protocol][v023]") {
    const protocol::ProvableEncoding num2{protocol::ProvableEncoding::Type::number, 2, ""};
    CHECK(protocol::provable_field_x(num2, cbor::Value::text(" 1,234.5 ")) == 123'450);
    CHECK(protocol::provable_field_x(num2, cbor::Value::integer(-7)) == -700);
    CHECK_FALSE(protocol::provable_field_x(num2, cbor::Value::text("1.234")));

    const protocol::ProvableEncoding hkd2{protocol::ProvableEncoding::Type::money, 2, "HKD"};
    CHECK(protocol::provable_field_x(hkd2, cbor::Value::text("HKD 30,000.00")) == 3'000'000);
    CHECK(protocol::provable_field_x(hkd2, cbor::Value::text("30,000")) == 3'000'000);
    CHECK(protocol::provable_field_x(
              hkd2, cbor::Value::array({cbor::Value::integer(3'000'000), cbor::Value::text("HKD"),
                                        cbor::Value::unsigned_integer(2)})) == 3'000'000);
    CHECK_FALSE(protocol::provable_field_x(hkd2, cbor::Value::text("USD 30,000.00")));

    const protocol::ProvableEncoding date{protocol::ProvableEncoding::Type::date, 0, ""};
    CHECK(protocol::provable_field_x(date, cbor::Value::text("1970-01-02")) == 1);
    CHECK(protocol::provable_field_x(date, cbor::Value::text("1969-12-31")) == -1);
    CHECK_FALSE(protocol::provable_field_x(date, cbor::Value::text("2026-02-29")));
}

TEST_CASE("v0.23 vectors: approval files with range openings valid and refused",
          "[protocol][vectors][v023]") {
    const auto& af = vectors()["approval_files"];
    REQUIRE(af["valid"].size() == 2);
    for (const auto& c : af["valid"]) {
        INFO(c["name"].get<std::string>());
        const Bytes raw = test::hex_field(c["encoded"]);
        const auto decoded = protocol::decode_approval_file(provider(), raw);
        INFO((decoded ? std::string() : std::string(decoded.error().detail)));
        REQUIRE(decoded);
        CHECK(to_hex(decoded->statement.id.bytes()) == c["statement_id"].get<std::string>());
        REQUIRE(decoded->openings.size() == c["openings"].size());
        for (std::size_t i = 0; i < decoded->openings.size(); ++i) {
            CHECK(decoded->openings[i].name == c["openings"][i]["name"].get<std::string>());
            CHECK(to_hex(decoded->openings[i].salt) == c["openings"][i]["salt"].get<std::string>());
            CHECK(decoded->openings[i].x == c["openings"][i]["x"].get<std::int64_t>());
        }
        const auto reencoded = protocol::encode_approval_file(*decoded);
        REQUIRE(reencoded);
        CHECK(*reencoded == raw);
    }

    REQUIRE(af["refused"].size() >= 8);
    for (const auto& c : af["refused"]) {
        INFO(c["name"].get<std::string>() + " (" + c["why"].get<std::string>() + ")");
        CHECK_FALSE(protocol::decode_approval_file(provider(), test::hex_field(c["encoded"])));
    }
}

TEST_CASE("v0.23 vectors: actor state leaves list grants and revocations naming them",
          "[protocol][vectors][v023]") {
    const auto& al = vectors()["actor_leaves"];
    const auto& entries = al["log_entries"];
    std::optional<protocol::LedgerState> state;
    const std::size_t commit_idx = al["state_commitment"]["index"].get<std::size_t>();
    REQUIRE(commit_idx + 1 == entries.size());

    for (std::size_t i = 0; i < commit_idx; ++i) {
        const auto entry = protocol::decode_log_entry(test::hex_field(entries[i]));
        REQUIRE(entry);
        const auto parsed =
            protocol::parse_statement(provider(), entry->statement, crypto::HashAlg::sha256);
        REQUIRE(parsed);
        if (i == 0) {
            auto genesis =
                protocol::LedgerState::from_genesis(provider(), *parsed, entry->registered_at);
            REQUIRE(genesis);
            state.emplace(std::move(*genesis));
        } else {
            REQUIRE(state->validate(provider(), *parsed, entry->registered_at));
            REQUIRE(state->apply(provider(), *parsed, i, entry->registered_at));
        }
    }

    // Snapshot encode/decode preserves `approver_updates` and produces identical leaves.
    const auto snap = state->encode();
    REQUIRE(snap);
    const auto decoded_state = protocol::LedgerState::decode(
        *snap, [](std::uint64_t) -> Result<Bytes> { return fail(Errc::not_found, "no code"); });
    REQUIRE(decoded_state);

    for (const protocol::LedgerState* s :
         std::initializer_list<const protocol::LedgerState*>{&*state, &*decoded_state}) {
        const auto leaves = protocol::state_leaves(*s);
        REQUIRE(leaves.size() == al["state_leaves"].size());
        for (std::size_t i = 0; i < leaves.size(); ++i) {
            const auto& want = al["state_leaves"][i];
            CHECK(static_cast<int>(leaves[i].kind) == want["kind"].get<int>());
            CHECK(to_hex(leaves[i].id.bytes()) == want["id"].get<std::string>());
            CHECK(leaves[i].history == want["history"].get<std::vector<std::uint64_t>>());
        }
    }

    const auto commit_entry = protocol::decode_log_entry(test::hex_field(entries[commit_idx]));
    REQUIRE(commit_entry);
    REQUIRE(commit_entry->is_state_commitment());
    const auto commitment =
        protocol::parse_state_commitment(provider(), commit_entry->state_commitment);
    REQUIRE(commitment);
    CHECK(protocol::check_state_commitment(provider(), *state, *commitment, commit_idx));
}
