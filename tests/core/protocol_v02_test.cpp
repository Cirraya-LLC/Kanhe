// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The objects of specification revision v0.2, as built by an independent
// Python encoder (tools/testvectors/generate.py), must be read, checked, and
// reproduced byte for byte.

#include <cstdint>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/merkle.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/presence.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/state_tree.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/core/protocol/witness.hpp>
#include <kanhe/crypto/openssl.hpp>

#include "support/vectors.hpp"

namespace {

namespace crypto = kanhe::crypto;
namespace protocol = kanhe::protocol;
using kanhe::Bytes;
using kanhe::to_hex;
using kanhe::test::hex;
using kanhe::test::load_vectors;

const crypto::Provider& provider() {
    static const crypto::openssl::Provider instance;
    return instance;
}

constexpr protocol::Timestamp t0 = 1'791'244'800'000;

std::string text(const nlohmann::json& value) {
    return value.get<std::string>();
}

} // namespace

TEST_CASE("v0.2 objects from an independent encoder", "[protocol][vectors]") {
    const auto document = load_vectors("protocol-v0.2.json");
    for (const auto& ledger : document["ledgers"]) {
        const auto hash = *crypto::hash_alg_from_cose(ledger["hash"].get<std::int64_t>());
        INFO(crypto::name(hash));

        // Every statement parses, has the expected id, and re-encodes exactly.
        std::vector<protocol::SignedStatement> statements;
        for (const auto& st : ledger["statements"]) {
            INFO(text(st["name"]));
            auto parsed = protocol::parse_statement(provider(), hex(text(st["encoded"])), hash);
            REQUIRE(parsed);
            CHECK(to_hex(parsed->id.bytes()) == text(st["statement_id"]));
            CHECK(*protocol::encode_payload(parsed->statement) == hex(text(st["payload"])));
            statements.push_back(std::move(*parsed));
        }

        // Replayed under the rules, which verify the proof of presence and the
        // delegation's requirement for it.
        auto state = protocol::LedgerState::from_genesis(provider(), statements.front());
        REQUIRE(state);
        for (std::size_t i = 1; i < statements.size(); ++i) {
            INFO(text(ledger["statements"][i]["name"]));
            const auto at = t0 + 1000 + i;
            const auto valid = state->validate(provider(), statements[i], at);
            INFO((valid ? std::string() : std::string(valid.error().detail)));
            REQUIRE(valid);
            REQUIRE(state->apply(provider(), statements[i], i, at));
        }

        // Proof of presence.
        const auto& presence = ledger["presence"];
        const protocol::SignedStatement& signed_endorsement =
            statements[presence["statement_index"].get<std::size_t>()];
        const protocol::Statement& endorsement = signed_endorsement.statement;
        REQUIRE(endorsement.presence);
        CHECK(to_hex(*protocol::presence_challenge(provider(), hash, endorsement,
                                                   signed_endorsement.kid)) ==
              text(presence["challenge"]));
        const auto credential =
            protocol::decode_presence_credential(hex(text(presence["credential"])));
        REQUIRE(credential);
        CHECK(*protocol::encode_presence_credential(*credential) ==
              hex(text(presence["credential"])));
        const auto check = protocol::verify_presence(
            provider(), hash, endorsement, signed_endorsement.kid, std::vector{*credential});
        REQUIRE(check);
        CHECK(check->user_verified);
        CHECK(check->origin == "http://localhost:43210");

        // Proof of presence with a hardware key (a UKey): no WebAuthn wrapping.
        const auto& hardware = ledger["hardware_presence"];
        const protocol::SignedStatement& signed_approval =
            statements[hardware["statement_index"].get<std::size_t>()];
        REQUIRE(signed_approval.statement.presence);
        CHECK(to_hex(*protocol::presence_challenge(provider(), hash, signed_approval.statement,
                                                   signed_approval.kid)) ==
              text(hardware["challenge"]));
        const auto ukey = protocol::decode_presence_credential(hex(text(hardware["credential"])));
        REQUIRE(ukey);
        CHECK(ukey->method == protocol::PresenceMethod::hardware_key);
        CHECK(ukey->rp_id.empty());
        CHECK(*protocol::encode_presence_credential(*ukey) == hex(text(hardware["credential"])));
        const auto ukey_check =
            protocol::verify_presence(provider(), hash, signed_approval.statement,
                                      signed_approval.kid, std::vector{*credential, *ukey});
        REQUIRE(ukey_check);
        CHECK(ukey_check->method == protocol::PresenceMethod::hardware_key);
        CHECK(ukey_check->label == "test UKey");
        CHECK_FALSE(protocol::verify_presence(provider(), hash, signed_approval.statement,
                                              signed_approval.kid, std::vector{*credential}));

        // The state commitment: the same root and the same proofs.
        const auto leaves = protocol::state_leaves(*state);
        REQUIRE(leaves.size() == ledger["state_proofs"].size());
        const auto root = protocol::state_root(provider(), hash, leaves);
        REQUIRE(root);
        CHECK(to_hex(root->bytes()) == text(ledger["state_root"]));
        for (const auto& expected : ledger["state_proofs"]) {
            const auto id = *protocol::to_id(hex(text(expected["id"])));
            const auto proof = protocol::prove_state(provider(), hash, leaves, id);
            REQUIRE(proof);
            CHECK(static_cast<int>(proof->leaf.kind) == expected["kind"].get<int>());
            CHECK(proof->leaf.history == expected["history"].get<std::vector<std::uint64_t>>());
            std::vector<std::string> siblings;
            for (const auto& s : proof->siblings) {
                siblings.push_back(to_hex(s.bytes()));
            }
            CHECK(siblings == expected["siblings"].get<std::vector<std::string>>());
            CHECK(protocol::verify_state_proof(provider(), hash, *proof, *root));
        }

        // The state commitment, logged right after the statements: signed by the
        // log key, at its own index, committing to the replayed state.
        const auto& logged = ledger["state_commitment"];
        const std::size_t commitment_index = logged["index"].get<std::size_t>();
        CHECK(commitment_index == statements.size());
        const auto logged_entry =
            protocol::decode_log_entry(hex(text(ledger["log_entries"][commitment_index])));
        REQUIRE(logged_entry);
        REQUIRE(logged_entry->is_state_commitment());
        CHECK(*protocol::encode_log_entry(*logged_entry) ==
              hex(text(ledger["log_entries"][commitment_index])));
        const auto commitment =
            protocol::parse_state_commitment(provider(), logged_entry->state_commitment);
        REQUIRE(commitment);
        CHECK(to_hex(commitment->id.bytes()) == text(logged["id"]));
        CHECK(commitment->id == logged_entry->statement_id);
        CHECK(*protocol::encode_state_commitment(commitment->commitment) ==
              *commitment->envelope.payload);
        CHECK(commitment->commitment.state_root == *root);
        CHECK(protocol::check_state_commitment(provider(), *state, *commitment, commitment_index));

        // The checkpoint covers the statements and the commitment.
        const auto checkpoint = protocol::parse_checkpoint(hex(text(ledger["checkpoint"])));
        REQUIRE(checkpoint);
        CHECK(protocol::verify_checkpoint(provider(), *checkpoint, state->log_key()));
        CHECK(checkpoint->checkpoint.tree_size == commitment_index + 1);
        CHECK(*protocol::encode_checkpoint(checkpoint->checkpoint) ==
              *checkpoint->envelope.payload);
        kanhe::merkle::Tree tree(provider(), hash);
        for (const auto& entry : ledger["log_entries"]) {
            REQUIRE(tree.append(hex(text(entry))));
        }
        CHECK(*tree.root() == checkpoint->checkpoint.root);

        // A cosign request, accepted by a witness that last cosigned size 4.
        const Bytes encoded_request = hex(text(ledger["cosign_request"]));
        const auto request = protocol::decode_cosign_request(encoded_request);
        REQUIRE(request);
        CHECK(*protocol::encode_cosign_request(*request) == encoded_request);
        protocol::WitnessedLog witness;
        witness.ledger_id = state->ledger_id();
        witness.log_key = state->log_key();
        witness.tree_hash = hash;
        witness.size = 4;
        witness.root = *tree.root(4);
        CHECK(protocol::check_cosign_request(provider(), witness, *request));
    }
}

TEST_CASE("WebAuthn origins, clientDataJSON tails, and strict DER ECDSA",
          "[protocol][presence][webauthn]") {
    using protocol::origin_matches_rp_id;

    // Valid origins and relying parties.
    CHECK(origin_matches_rp_id("https://example.com", "example.com"));
    CHECK(origin_matches_rp_id("https://sub.a-b.example.com:8443", "example.com"));
    CHECK(origin_matches_rp_id("http://localhost", "localhost"));
    CHECK(origin_matches_rp_id("https://localhost", "localhost"));
    CHECK(origin_matches_rp_id("http://localhost:1", "localhost"));
    CHECK(origin_matches_rp_id("https://localhost:65535", "localhost"));

    // Invalid hostnames, ports, schemes, and paths/queries.
    CHECK_FALSE(origin_matches_rp_id("https://attacker.com/.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://attacker.com?.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://attacker.com#.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://EXAMPLE.COM", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://Sub.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://a..example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://-a.example.com", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://example.com-", "example.com-"));
    CHECK_FALSE(origin_matches_rp_id("https://example.com:0", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://example.com:0443", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("https://example.com:65536", "example.com"));
    CHECK_FALSE(origin_matches_rp_id("http://localhost:0", "localhost"));
    CHECK_FALSE(origin_matches_rp_id("http://localhost:080", "localhost"));
    CHECK_FALSE(origin_matches_rp_id("http://localhost:65536", "localhost"));
    CHECK_FALSE(origin_matches_rp_id("http://sub.localhost", "localhost"));
    CHECK_FALSE(origin_matches_rp_id("https://sub.localhost", "localhost"));
    CHECK_FALSE(origin_matches_rp_id("http://LOCALHOST", "localhost"));

    // Build a valid passkey assertion and test clientDataJSON tails + BER ECDSA rejections.
    auto key = crypto::openssl::KeyPair::generate(crypto::SigAlg::esp256);
    REQUIRE(key);
    const Bytes cred_id(16, 0x42);
    const protocol::PresenceCredential cred{"example.com", cred_id, key->public_key(),
                                            std::string("passkey")};
    const Bytes challenge(32, 0xab);
    const auto rp_hash = provider().digest(crypto::HashAlg::sha256, kanhe::as_bytes("example.com"));
    REQUIRE(rp_hash);
    Bytes auth_data(rp_hash->bytes().begin(), rp_hash->bytes().end());
    auth_data.push_back(0x05); // UP | UV
    auth_data.insert(auth_data.end(), {0, 0, 0, 1});

    auto der_int = [](kanhe::ByteView val) {
        std::size_t start = 0;
        while (start + 1 < val.size() && val[start] == 0) {
            ++start;
        }
        Bytes body(val.begin() + static_cast<std::ptrdiff_t>(start), val.end());
        if ((body[0] & 0x80U) != 0) {
            body.insert(body.begin(), 0x00);
        }
        Bytes out{0x02, static_cast<std::uint8_t>(body.size())};
        out.insert(out.end(), body.begin(), body.end());
        return out;
    };
    auto raw_to_der = [&](kanhe::ByteView raw) {
        Bytes inner = der_int(raw.first(32));
        const Bytes s = der_int(raw.subspan(32));
        inner.insert(inner.end(), s.begin(), s.end());
        Bytes out{0x30, static_cast<std::uint8_t>(inner.size())};
        out.insert(out.end(), inner.begin(), inner.end());
        return out;
    };
    auto make_proof = [&](std::string_view origin, std::string_view tail) {
        const std::string client = "{\"type\":\"webauthn.get\",\"challenge\":\"" +
                                   kanhe::to_base64url(challenge) + "\",\"origin\":\"" +
                                   std::string(origin) + "\"" + std::string(tail);
        const auto ch = provider().digest(crypto::HashAlg::sha256, kanhe::as_bytes(client));
        REQUIRE(ch);
        Bytes msg = auth_data;
        msg.insert(msg.end(), ch->bytes().begin(), ch->bytes().end());
        const auto raw = key->sign(msg);
        REQUIRE(raw);
        const auto client_bytes = kanhe::as_bytes(client);
        return protocol::PresenceProof{
            cred_id, auth_data, Bytes(client_bytes.begin(), client_bytes.end()), raw_to_der(*raw)};
    };

    // Valid tails succeed.
    CHECK(protocol::verify_presence_proof(
        provider(), challenge, make_proof("https://example.com", "}"), std::vector{cred}));
    CHECK(protocol::verify_presence_proof(
        provider(), challenge, make_proof("https://example.com", ",\"crossOrigin\":false}"),
        std::vector{cred}));
    CHECK(protocol::verify_presence_proof(
        provider(), challenge,
        make_proof("https://example.com", ",\"crossOrigin\":false,\"extra\":1}"),
        std::vector{cred}));

    // Malformed tails and spoofed origins fail.
    for (const std::string_view bad_tail : {std::string_view(",\"crossOrigin\":falsehood}"),
                                            std::string_view(",\"crossOrigin\":false }"),
                                            std::string_view(",\"crossOrigin\":false}extra}")}) {
        INFO(bad_tail);
        CHECK_FALSE(protocol::verify_presence_proof(
            provider(), challenge, make_proof("https://example.com", bad_tail), std::vector{cred}));
    }
    CHECK_FALSE(protocol::verify_presence_proof(
        provider(), challenge,
        make_proof("https://attacker.com/.example.com", ",\"crossOrigin\":false}"),
        std::vector{cred}));

    // Non-minimal BER ECDSA signatures fail.
    const protocol::PresenceProof good =
        make_proof("https://example.com", ",\"crossOrigin\":false}");
    {
        // Long-form length 0x81 on a < 128-byte SEQUENCE.
        protocol::PresenceProof ber_seq = good;
        ber_seq.signature.insert(ber_seq.signature.begin() + 1, 0x81);
        CHECK_FALSE(
            protocol::verify_presence_proof(provider(), challenge, ber_seq, std::vector{cred}));
    }
    {
        // Redundant leading 0x00 on the first INTEGER (when high bit of next byte is 0) or extra
        // padding.
        protocol::PresenceProof ber_int = good;
        ber_int.signature[1] = static_cast<std::uint8_t>(ber_int.signature[1] + 1);
        ber_int.signature[3] = static_cast<std::uint8_t>(ber_int.signature[3] + 1);
        ber_int.signature.insert(ber_int.signature.begin() + 4, 0x00);
        CHECK_FALSE(
            protocol::verify_presence_proof(provider(), challenge, ber_int, std::vector{cred}));
    }
}
