// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Spec v0.4 (key rotation) against objects built by an independent Python
// encoder (tools/testvectors/generate.py).

#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/merkle.hpp>
#include <kanhe/core/protocol/keys.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/state_tree.hpp>
#include <kanhe/core/protocol/witness.hpp>
#include <kanhe/crypto/openssl.hpp>

#include "support/vectors.hpp"

namespace protocol = kanhe::protocol;
namespace crypto = kanhe::crypto;
namespace merkle = kanhe::merkle;
using kanhe::Bytes;
using kanhe::to_hex;
using kanhe::test::hex;
using kanhe::test::load_vectors;

namespace {

const crypto::Provider& provider() {
    static const crypto::openssl::Provider instance;
    return instance;
}

constexpr protocol::Timestamp t0 = 1'791'244'800'000;

std::string text(const nlohmann::json& value) {
    return value.get<std::string>();
}

crypto::PublicKey ed25519(const nlohmann::json& key) {
    return {crypto::SigAlg::ed25519, hex(text(key))};
}

} // namespace

TEST_CASE("v0.4 key rotation from an independent encoder", "[protocol][vectors][rotation]") {
    const auto document = load_vectors("protocol-v0.4.json");
    for (const auto& ledger : document["ledgers"]) {
        const auto hash = *crypto::hash_alg_from_cose(ledger["hash"].get<std::int64_t>());
        INFO(crypto::name(hash));

        std::vector<protocol::SignedStatement> statements;
        for (const auto& st : ledger["statements"]) {
            INFO(text(st["name"]));
            auto parsed = protocol::parse_statement(provider(), hex(text(st["encoded"])), hash);
            REQUIRE(parsed);
            CHECK(to_hex(parsed->id.bytes()) == text(st["statement_id"]));
            CHECK(*protocol::encode_payload(parsed->statement) == hex(text(st["payload"])));
            statements.push_back(std::move(*parsed));
        }
        CHECK(statements[2].statement.type() == protocol::StatementType::ledger_rotate_log_key);

        // Replayed under the rules: both rotations, then a statement that only
        // the new root key may sign.
        auto state = protocol::LedgerState::from_genesis(provider(), statements.front());
        REQUIRE(state);
        for (std::size_t i = 1; i < statements.size(); ++i) {
            INFO(text(ledger["statements"][i]["name"]));
            const auto valid = state->validate(provider(), statements[i], t0 + 1000 + i);
            INFO((valid ? std::string() : std::string(valid.error().detail)));
            REQUIRE(valid);
            REQUIRE(state->apply(provider(), statements[i], i, t0 + 1000 + i));
        }
        std::vector<protocol::KeyEpoch> log_keys;
        for (const auto& k : ledger["log_keys"]) {
            log_keys.push_back({k["index"].get<std::uint64_t>(), ed25519(k["key"])});
        }
        std::vector<protocol::KeyEpoch> root_keys;
        for (const auto& k : ledger["root_keys"]) {
            root_keys.push_back({k["index"].get<std::uint64_t>(), ed25519(k["key"])});
        }
        CHECK(std::ranges::equal(state->log_keys(), log_keys));
        CHECK(std::ranges::equal(state->root_keys(), root_keys));

        // The same state root and proofs (the organization's leaf lists both
        // rotations).
        const auto leaves = protocol::state_leaves(*state);
        const auto root = protocol::state_root(provider(), hash, leaves);
        REQUIRE(root);
        CHECK(to_hex(root->bytes()) == text(ledger["state_root"]));
        for (const auto& expected : ledger["state_proofs"]) {
            const auto proof = protocol::prove_state(provider(), hash, leaves,
                                                     *protocol::to_id(hex(text(expected["id"]))));
            REQUIRE(proof);
            CHECK(proof->leaf.history == expected["history"].get<std::vector<std::uint64_t>>());
        }

        // The commitment is the new log key's.
        const auto& c = ledger["state_commitment"];
        const auto commitment =
            protocol::parse_state_commitment(provider(), hex(text(c["encoded"])));
        REQUIRE(commitment);
        CHECK(to_hex(commitment->id.bytes()) == text(c["id"]));
        CHECK(protocol::check_state_commitment(provider(), *state, *commitment,
                                               c["index"].get<std::uint64_t>(), *root));

        // The log, its checkpoints, each under the key in effect at its size.
        merkle::Tree tree(provider(), hash);
        for (const auto& entry : ledger["log_entries"]) {
            REQUIRE(tree.append(hex(text(entry))));
        }
        const auto before = protocol::parse_checkpoint(hex(text(ledger["checkpoint_before"])));
        const auto after = protocol::parse_checkpoint(hex(text(ledger["checkpoint"])));
        REQUIRE(before);
        REQUIRE(after);
        CHECK(*tree.root(before->checkpoint.tree_size) == before->checkpoint.root);
        CHECK(*tree.root() == after->checkpoint.root);
        CHECK(protocol::verify_checkpoint(provider(), *before,
                                          state->log_key_for(before->checkpoint.tree_size)));
        CHECK(protocol::verify_checkpoint(provider(), *after,
                                          state->log_key_for(after->checkpoint.tree_size)));
        CHECK(state->log_key_for(before->checkpoint.tree_size) == log_keys.front().key);
        CHECK_FALSE(protocol::verify_checkpoint(provider(), *after, log_keys.front().key));

        // The cosign request round-trips, and a witness that cosigned size 2
        // from the genesis keys follows both rotations to cosign it.
        const Bytes encoded = hex(text(ledger["cosign_request"]["encoded"]));
        const auto request = protocol::decode_cosign_request(encoded);
        REQUIRE(request);
        CHECK(*protocol::encode_cosign_request(*request) == encoded);
        REQUIRE(request->rotations.size() == 2);
        const auto keys =
            protocol::keys_from_genesis(provider(), hex(text(ledger["log_entries"][0])));
        REQUIRE(keys);
        protocol::WitnessedLog witness;
        witness.ledger_id = keys->ledger_id;
        witness.log_key = keys->log_key();
        witness.root_key = keys->root_key;
        witness.tree_hash = hash;
        witness.size = ledger["cosign_request"]["old_size"].get<std::uint64_t>();
        witness.root = *crypto::Digest::from_bytes(hex(text(ledger["cosign_request"]["old_root"])));
        const auto approved = protocol::check_cosign_request(provider(), witness, *request);
        INFO((approved ? std::string() : std::string(approved.error().detail)));
        REQUIRE(approved);
        CHECK(approved->log.log_key == log_keys.back().key);
        CHECK(approved->log.root_key == root_keys.back().key);
        CHECK(approved->log.last_rotation == root_keys.back().index);
        CHECK(approved->log.size == after->checkpoint.tree_size);
    }
}

TEST_CASE("public key validation and cross-actor presence key uniqueness",
          "[protocol][keys][state]") {
    // Mathematical validation of public keys across supported algorithms.
    Bytes off_curve(65, 0);
    off_curve[0] = 0x04;
    off_curve[32] = 1;
    off_curve[64] = 1;
    const crypto::PublicKey bad_p256{crypto::SigAlg::esp256, off_curve};
    const crypto::PublicKey bad_sm2{crypto::SigAlg::sm2_sm3, off_curve};
    const crypto::PublicKey bad_mldsa{
        crypto::SigAlg::ml_dsa_44,
        Bytes(crypto::public_key_size(crypto::SigAlg::ml_dsa_44) - 1, 0xFF)};
    const crypto::PublicKey weak_ed{crypto::SigAlg::ed25519, Bytes(32, 0xFF)};
    CHECK_FALSE(provider().valid_public_key(bad_p256));
    CHECK_FALSE(provider().valid_public_key(weak_ed));
    if (provider().supports(crypto::SigAlg::sm2_sm3)) {
        CHECK_FALSE(provider().valid_public_key(bad_sm2));
    }
    if (provider().supports(crypto::SigAlg::ml_dsa_44)) {
        const auto mldsa_kp = crypto::openssl::KeyPair::generate(crypto::SigAlg::ml_dsa_44);
        REQUIRE(mldsa_kp);
        CHECK(provider().valid_public_key(mldsa_kp->public_key()));
        CHECK_FALSE(provider().valid_public_key(bad_mldsa));
    }

    const auto root = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto log_kp = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto alice_kp = crypto::openssl::KeyPair::generate(crypto::SigAlg::esp256);
    const auto bob_kp = crypto::openssl::KeyPair::generate(crypto::SigAlg::esp256);
    const auto passkey_kp = crypto::openssl::KeyPair::generate(crypto::SigAlg::esp256);
    REQUIRE(root);
    REQUIRE(log_kp);
    REQUIRE(alice_kp);
    REQUIRE(bob_kp);
    REQUIRE(passkey_kp);
    CHECK(provider().valid_public_key(alice_kp->public_key()));

    std::uint64_t nonce_seq = 1;
    auto next_nonce = [&] {
        protocol::Nonce n{};
        const std::uint64_t v = nonce_seq++;
        for (std::size_t i = 0; i < 8; ++i) {
            n[i] = static_cast<std::uint8_t>((v >> (i * 8)) & 0xFFU);
        }
        return n;
    };

    // Genesis with an off-curve log key (which never signs genesis!) is rejected.
    {
        protocol::Statement bad_gen;
        bad_gen.issued_at = t0;
        bad_gen.nonce = next_nonce();
        bad_gen.body =
            protocol::GenesisBody{crypto::HashAlg::sha256, "Org", root->public_key(), bad_p256};
        const auto signed_bad =
            protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, bad_gen);
        REQUIRE(signed_bad);
        CHECK_FALSE(protocol::LedgerState::from_genesis(provider(), *signed_bad));
        const protocol::LogEntry bad_entry{signed_bad->id, t0, signed_bad->encoded, {}};
        const auto enc = protocol::encode_log_entry(bad_entry);
        REQUIRE(enc);
        CHECK_FALSE(protocol::keys_from_genesis(provider(), *enc));
    }

    // Valid genesis.
    protocol::Statement gen;
    gen.issued_at = t0;
    gen.nonce = next_nonce();
    gen.body = protocol::GenesisBody{crypto::HashAlg::sha256, "Org", root->public_key(),
                                     log_kp->public_key()};
    const auto signed_gen =
        protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, gen);
    REQUIRE(signed_gen);
    auto state = protocol::LedgerState::from_genesis(provider(), *signed_gen);
    REQUIRE(state);
    const protocol::Id ledger_id = state->ledger_id();

    auto sign_org = [&](protocol::Body body) {
        protocol::Statement s;
        s.ledger_id = ledger_id;
        s.actor_id = ledger_id;
        s.issued_at = t0 + 100;
        s.nonce = next_nonce();
        s.body = std::move(body);
        auto out = protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, s);
        REQUIRE(out);
        return *out;
    };

    // Register Alice and enroll her presence passkey.
    const auto reg_alice = sign_org(protocol::ActorRegisterBody{
        protocol::ActorKind::person, "Alice", alice_kp->public_key(), std::nullopt, std::nullopt});
    REQUIRE(state->validate(provider(), reg_alice, t0 + 100));
    REQUIRE(state->apply(provider(), reg_alice, 1, t0 + 100));
    const protocol::Id alice = reg_alice.id;

    const protocol::PresenceCredential cred{"example.com", Bytes(16, 7), passkey_kp->public_key(),
                                            std::string("passkey")};
    const auto set_pres = sign_org(protocol::ActorSetPresenceBody{alice, {cred}});
    REQUIRE(state->validate(provider(), set_pres, t0 + 200));
    REQUIRE(state->apply(provider(), set_pres, 2, t0 + 200));

    // Registering Bob, rotating Alice/Bob, enrolling presence, or rotating log key with off-curve
    // P-256 (or bad ML-DSA) is rejected.
    CHECK_FALSE(
        state->validate(provider(),
                        sign_org(protocol::ActorRegisterBody{protocol::ActorKind::person, "Bad",
                                                             bad_p256, std::nullopt, std::nullopt}),
                        t0 + 300));
    CHECK_FALSE(
        state->validate(provider(),
                        sign_org(protocol::ActorSetPresenceBody{
                            alice, {{"example.com", Bytes(16, 8), bad_p256, std::nullopt}}}),
                        t0 + 300));
    CHECK_FALSE(state->validate(provider(), sign_org(protocol::LedgerRotateLogKeyBody{bad_p256}),
                                t0 + 300));
    CHECK_FALSE(
        state->validate(provider(),
                        sign_org(protocol::ActorRegisterBody{protocol::ActorKind::device, "WeakEd",
                                                             weak_ed, std::nullopt, std::nullopt}),
                        t0 + 300));
    if (provider().supports(crypto::SigAlg::sm2_sm3)) {
        CHECK_FALSE(state->validate(
            provider(),
            sign_org(protocol::ActorRegisterBody{protocol::ActorKind::device, "BadSM2", bad_sm2,
                                                 std::nullopt, std::nullopt}),
            t0 + 300));
    }

    // follow_key_rotation also rejects an off-curve log key rotation.
    {
        const protocol::LogEntry gen_entry{signed_gen->id, t0, signed_gen->encoded, {}};
        auto keys = protocol::keys_from_genesis(provider(), *protocol::encode_log_entry(gen_entry));
        REQUIRE(keys);
        const auto bad_rot = sign_org(protocol::LedgerRotateLogKeyBody{bad_p256});
        const protocol::LogEntry rot_entry{bad_rot.id, t0 + 300, bad_rot.encoded, {}};
        CHECK_FALSE(protocol::follow_key_rotation(provider(), *keys, 3,
                                                  *protocol::encode_log_entry(rot_entry)));
    }

    // Cross-actor presence key uniqueness: Alice's presence key cannot be registered as Bob's
    // signing key, rotated to by Bob, or used as the ledger's log key; and Alice cannot rotate to
    // her own current key.
    CHECK_FALSE(state->validate(
        provider(),
        sign_org(protocol::ActorRegisterBody{protocol::ActorKind::person, "BobWithPresenceKey",
                                             passkey_kp->public_key(), std::nullopt, std::nullopt}),
        t0 + 300));

    const auto reg_bob = sign_org(protocol::ActorRegisterBody{
        protocol::ActorKind::person, "Bob", bob_kp->public_key(), std::nullopt, std::nullopt});
    REQUIRE(state->validate(provider(), reg_bob, t0 + 300));
    REQUIRE(state->apply(provider(), reg_bob, 3, t0 + 300));
    const protocol::Id bob = reg_bob.id;

    CHECK_FALSE(state->validate(
        provider(), sign_org(protocol::ActorRotateKeyBody{bob, passkey_kp->public_key()}),
        t0 + 400));
    CHECK_FALSE(state->validate(
        provider(), sign_org(protocol::ActorRotateKeyBody{alice, alice_kp->public_key()}),
        t0 + 400));
    CHECK_FALSE(state->validate(
        provider(), sign_org(protocol::LedgerRotateLogKeyBody{passkey_kp->public_key()}),
        t0 + 400));
}
