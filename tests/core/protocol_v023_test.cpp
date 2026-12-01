// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Spec v0.23 tests:
//   - Section 5.1 (`approval-file` key 8, `held-statement` key 16,
//     `hold-request` key 5): range openings carried alongside shown fields on
//     registrations with provable values, verified against both commitments and
//     shown fields, and cleared when a held statement finishes.
//   - Section 9 (`state-leaf`): actor leaves listing the grant and revocation
//     of delegations whose approval rules name the actor, and state snapshot
//     round-trips preserving `approver_updates`.
//   - Section 11 Step 7: transitive `involved_objects` over all included
//     statements (supporting signers, delegations, grantors, and agent
//     approvers' responsible people).

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/merkle.hpp>
#include <kanhe/core/protocol/approval_file.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/ranges.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/state_tree.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/ledger.hpp>
#include <kanhe/ledger/storage.hpp>
#include <kanhe/node/approvals.hpp>

namespace {

using namespace kanhe;

const crypto::openssl::Provider& provider() {
    static const crypto::openssl::Provider p;
    return p;
}

const nlohmann::json& vectors() {
    static const nlohmann::json doc = [] {
        std::ifstream in(std::filesystem::path(KANHE_TESTVECTORS_DIR) / "protocol-v0.23.json");
        REQUIRE(in.good());
        std::ostringstream ss;
        ss << in.rdbuf();
        return nlohmann::json::parse(ss.str());
    }();
    return doc;
}

Bytes unhex(const nlohmann::json& j) {
    const auto out = from_hex(j.get<std::string>());
    REQUIRE(out);
    return *out;
}

std::string hex_of(ByteView b) {
    return to_hex(b);
}

std::string hex_of(const protocol::Id& id) {
    return to_hex(id.bytes());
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
        const Bytes raw = unhex(c["encoded"]);
        const auto decoded = protocol::decode_approval_file(provider(), raw);
        INFO((decoded ? std::string() : std::string(decoded.error().detail)));
        REQUIRE(decoded);
        CHECK(hex_of(decoded->statement.id) == c["statement_id"].get<std::string>());
        REQUIRE(decoded->openings.size() == c["openings"].size());
        for (std::size_t i = 0; i < decoded->openings.size(); ++i) {
            CHECK(decoded->openings[i].name == c["openings"][i]["name"].get<std::string>());
            CHECK(hex_of(decoded->openings[i].salt) == c["openings"][i]["salt"].get<std::string>());
            CHECK(decoded->openings[i].x == c["openings"][i]["x"].get<std::int64_t>());
        }
        const auto reencoded = protocol::encode_approval_file(*decoded);
        REQUIRE(reencoded);
        CHECK(*reencoded == raw);
    }

    REQUIRE(af["refused"].size() >= 8);
    for (const auto& c : af["refused"]) {
        INFO(c["name"].get<std::string>() + " (" + c["why"].get<std::string>() + ")");
        CHECK_FALSE(protocol::decode_approval_file(provider(), unhex(c["encoded"])));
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
        const auto entry = protocol::decode_log_entry(unhex(entries[i]));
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
            CHECK(hex_of(leaves[i].id) == want["id"].get<std::string>());
            CHECK(leaves[i].history == want["history"].get<std::vector<std::uint64_t>>());
        }
    }

    const auto commit_entry = protocol::decode_log_entry(unhex(entries[commit_idx]));
    REQUIRE(commit_entry);
    REQUIRE(commit_entry->is_state_commitment());
    const auto commitment =
        protocol::parse_state_commitment(provider(), commit_entry->state_commitment);
    REQUIRE(commitment);
    CHECK(protocol::check_state_commitment(provider(), *state, *commitment, commit_idx));
}

TEST_CASE("v0.23 held statements keep verified openings while open and clear them when finished",
          "[node][approvals][v023]") {
    const auto root = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto log = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto clerk = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto chan = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto lee = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    REQUIRE((root && log && clerk && chan && lee));

    ledger::ManualClock clock{1'801'000'000'000};
    ledger::SeededEntropy entropy{23};
    const auto tmp =
        std::filesystem::temp_directory_path() / ("kanhe-v023-held-" + std::to_string(clock.now()));
    std::filesystem::remove_all(tmp);
    std::filesystem::create_directories(tmp);
    auto fs = ledger::PosixFileSystem::open_directory(tmp);
    REQUIRE(fs);

    protocol::Statement genesis;
    genesis.issued_at = clock.now();
    genesis.nonce = entropy.bytes<16>();
    genesis.body = protocol::GenesisBody{crypto::HashAlg::sha256, "Held Openings Org",
                                         root->public_key(), log->public_key()};
    const auto signed_genesis =
        protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, genesis);
    REQUIRE(signed_genesis);
    auto lg = ledger::Ledger::create(*fs, clock, provider(), signed_genesis->encoded);
    REQUIRE(lg);

    auto submit_org = [&](protocol::Body body) {
        clock.advance(1000);
        protocol::Statement s;
        s.ledger_id = lg->id();
        s.actor_id = lg->id();
        s.issued_at = clock.now();
        s.nonce = entropy.bytes<16>();
        s.body = std::move(body);
        const auto signed_s =
            protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, s);
        REQUIRE(signed_s);
        const auto reg = lg->submit(signed_s->encoded);
        REQUIRE(reg);
        return reg->statement_id;
    };

    const protocol::Id clerk_id = submit_org(protocol::ActorRegisterBody{
        protocol::ActorKind::person, "Clerk", clerk->public_key(), std::nullopt, std::nullopt});
    const protocol::Id chan_id = submit_org(protocol::ActorRegisterBody{
        protocol::ActorKind::person, "Chan", chan->public_key(), std::nullopt, std::nullopt});
    const protocol::Id lee_id = submit_org(protocol::ActorRegisterBody{
        protocol::ActorKind::person, "Lee", lee->public_key(), std::nullopt, std::nullopt});

    protocol::ApprovalRule rule{2, {chan_id, lee_id}, 86'400'000, true};
    std::ranges::sort(rule.approvers, [](const protocol::Id& a, const protocol::Id& b) {
        return std::ranges::lexicographical_compare(a.bytes(), b.bytes());
    });
    protocol::Scope scope;
    scope.statement_types = {protocol::StatementType::record_register};
    scope.approvals = rule;
    const protocol::Id del_id = submit_org(protocol::DelegationGrantBody{clerk_id, scope});

    const std::vector<protocol::RecordField> raw_fields{
        {"salary", entropy.bytes<protocol::salt_size>(), cbor::Value::text("HKD 30,000.00")}};
    const auto committed = protocol::commit_fields(provider(), crypto::HashAlg::sha256, raw_fields);
    REQUIRE(committed);
    const Bytes range_salt(32, 0x42);
    const auto range_comm = protocol::range_commitment(provider(), range_salt, 3'000'000);
    REQUIRE(range_comm);

    protocol::RecordRegisterBody reg_body;
    reg_body.record_type = "example.org.offer/1";
    reg_body.field_root.assign(committed->root.bytes().begin(), committed->root.bytes().end());
    reg_body.field_count = committed->leaves.size();
    reg_body.provable.push_back(
        {"salary", {protocol::ProvableEncoding::Type::money, 2, "HKD"}, *range_comm});

    clock.advance(1000);
    protocol::Statement rec_st;
    rec_st.ledger_id = lg->id();
    rec_st.actor_id = clerk_id;
    rec_st.delegation_id = del_id;
    rec_st.issued_at = clock.now();
    rec_st.nonce = entropy.bytes<16>();
    rec_st.body = reg_body;
    const auto signed_rec =
        protocol::sign_statement(*clerk, provider(), crypto::HashAlg::sha256, rec_st);
    REQUIRE(signed_rec);

    node::ApprovalDesk desk(tmp);

    // Wrong opening commitment is rejected on hold.
    node::HeldStatement bad_cand;
    bad_cand.statement = signed_rec->encoded;
    bad_cand.fields = committed->fields;
    bad_cand.openings = {{"salary", Bytes(32, 0x99), 3'000'000}};
    bad_cand.preparer = "test";
    lg->read_state([&](const protocol::LedgerState& s) {
        CHECK_FALSE(desk.hold(provider(), s, bad_cand, clock.now()));
    });

    // Valid opening is held, round-trips through hold-request & held-statement
    // & held_approval_file, and is wiped when withdrawn into done/.
    node::HeldStatement good_cand;
    good_cand.statement = signed_rec->encoded;
    good_cand.fields = committed->fields;
    good_cand.openings = {{"salary", range_salt, 3'000'000}};
    const auto req_bytes = node::encode_hold_request(good_cand);
    REQUIRE(req_bytes);
    auto decoded_req = node::decode_hold_request(*req_bytes);
    REQUIRE(decoded_req);
    CHECK(decoded_req->openings == good_cand.openings);

    decoded_req->preparer = "test";
    Result<node::HeldProgress> held_res = fail(Errc::unavailable, "unset");
    lg->read_state([&](const protocol::LedgerState& s) {
        held_res = desk.hold(provider(), s, *decoded_req, clock.now());
    });
    REQUIRE(held_res);
    REQUIRE(node::apply_held_changes(tmp, held_res->changes));

    const auto on_disk = node::held_statement(tmp, signed_rec->id, false);
    REQUIRE(on_disk);
    CHECK(on_disk->openings == good_cand.openings);
    const auto af_bytes = node::held_approval_file(provider(), crypto::HashAlg::sha256, *on_disk);
    REQUIRE(af_bytes);
    const auto af = protocol::decode_approval_file(provider(), *af_bytes);
    REQUIRE(af);
    CHECK(af->openings == good_cand.openings);

    const auto withdrawn = desk.withdraw(signed_rec->id, clock.now() + 1000);
    REQUIRE(withdrawn);
    REQUIRE(node::apply_held_changes(tmp, *withdrawn));
    const auto done_disk = node::held_statement(tmp, signed_rec->id, true);
    REQUIRE(done_disk);
    CHECK(done_disk->fields.empty());
    CHECK(done_disk->openings.empty());

    std::filesystem::remove_all(tmp);
}

TEST_CASE("v0.23 ledger export_evidence includes transitive signers, delegations, and protecting "
          "delegations",
          "[ledger][evidence][v023]") {
    const auto root = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto log = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto admin = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto clerk1 = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto clerk2 = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto grantee = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto owner_p = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    const auto bot = crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519);
    REQUIRE((root && log && admin && clerk1 && clerk2 && grantee && owner_p && bot));

    ledger::ManualClock clock{1'801'100'000'000};
    ledger::SeededEntropy entropy{24};
    ledger::MemoryFileSystem fs;

    protocol::Statement genesis;
    genesis.issued_at = clock.now();
    genesis.nonce = entropy.bytes<16>();
    genesis.body = protocol::GenesisBody{crypto::HashAlg::sha256, "Export Transitive Org",
                                         root->public_key(), log->public_key()};
    const auto signed_genesis =
        protocol::sign_statement(*root, provider(), crypto::HashAlg::sha256, genesis);
    REQUIRE(signed_genesis);
    auto lg = ledger::Ledger::create(fs, clock, provider(), signed_genesis->encoded);
    REQUIRE(lg);

    auto submit_as = [&](const crypto::Signer& signer, const protocol::Id& actor_id,
                         std::optional<protocol::Id> del, protocol::Body body,
                         std::optional<protocol::Provenance> prov = std::nullopt,
                         std::span<const Bytes> approvals = {}) {
        clock.advance(1000);
        protocol::Statement s;
        s.ledger_id = lg->id();
        s.actor_id = actor_id;
        s.delegation_id = del;
        s.issued_at = clock.now();
        s.nonce = entropy.bytes<16>();
        s.provenance = std::move(prov);
        s.body = std::move(body);
        const auto signed_s =
            protocol::sign_statement(signer, provider(), crypto::HashAlg::sha256, s);
        REQUIRE(signed_s);
        const auto reg = approvals.empty() ? lg->submit(signed_s->encoded)
                                           : lg->submit(signed_s->encoded, approvals);
        REQUIRE(reg);
        return reg->statement_id;
    };

    const protocol::Id admin_id =
        submit_as(*root, lg->id(), std::nullopt,
                  protocol::ActorRegisterBody{protocol::ActorKind::person, "Admin",
                                              admin->public_key(), std::nullopt, std::nullopt});
    protocol::Scope admin_scope;
    admin_scope.statement_types = {protocol::StatementType::actor_rotate_key};
    const protocol::Id d_admin = submit_as(*root, lg->id(), std::nullopt,
                                           protocol::DelegationGrantBody{admin_id, admin_scope});

    const protocol::Id clerk_id =
        submit_as(*root, lg->id(), std::nullopt,
                  protocol::ActorRegisterBody{protocol::ActorKind::person, "Clerk",
                                              clerk1->public_key(), std::nullopt, std::nullopt});
    const protocol::Id grantee_id =
        submit_as(*root, lg->id(), std::nullopt,
                  protocol::ActorRegisterBody{protocol::ActorKind::person, "Grantee",
                                              grantee->public_key(), std::nullopt, std::nullopt});
    const protocol::Id owner_id =
        submit_as(*root, lg->id(), std::nullopt,
                  protocol::ActorRegisterBody{protocol::ActorKind::person, "Bot Owner",
                                              owner_p->public_key(), std::nullopt, std::nullopt});
    const protocol::Id bot_id =
        submit_as(*root, lg->id(), std::nullopt,
                  protocol::ActorRegisterBody{
                      protocol::ActorKind::agent, "Bot", bot->public_key(), owner_id,
                      protocol::AgentProfile{"test-model", std::nullopt, std::nullopt}});

    // Admin rotates clerk's key BEFORE clerk becomes a protected approver.
    submit_as(*admin, admin_id, d_admin,
              protocol::ActorRotateKeyBody{clerk_id, clerk2->public_key()});

    // Clerk is named in d_protect's approval rule (touching clerk's actor leaf).
    protocol::Scope protect_scope;
    protect_scope.statement_types = {protocol::StatementType::record_register};
    protect_scope.approvals = protocol::ApprovalRule{1, {clerk_id}, 86'400'000, true};
    submit_as(*root, lg->id(), std::nullopt,
              protocol::DelegationGrantBody{grantee_id, protect_scope});

    // Clerk registers a record under a delegation requiring Bot's approval.
    protocol::Scope clerk_scope;
    clerk_scope.statement_types = {protocol::StatementType::record_register};
    clerk_scope.approvals = protocol::ApprovalRule{1, {bot_id}, 86'400'000, true};
    const protocol::Id d_clerk = submit_as(*root, lg->id(), std::nullopt,
                                           protocol::DelegationGrantBody{clerk_id, clerk_scope});

    const auto fields = protocol::commit_fields(
        provider(), crypto::HashAlg::sha256,
        {{"note", entropy.bytes<protocol::salt_size>(), cbor::Value::text("v0.23")}});
    REQUIRE(fields);
    clock.advance(1000);
    protocol::Statement rec_st;
    rec_st.ledger_id = lg->id();
    rec_st.actor_id = clerk_id;
    rec_st.delegation_id = d_clerk;
    rec_st.issued_at = clock.now();
    rec_st.nonce = entropy.bytes<16>();
    rec_st.body = protocol::RecordRegisterBody{
        "example.org.doc/1",
        Bytes(fields->root.bytes().begin(), fields->root.bytes().end()),
        1,
        {},
        std::nullopt,
        std::nullopt,
        {}};
    const auto signed_rec =
        protocol::sign_statement(*clerk2, provider(), crypto::HashAlg::sha256, rec_st);
    REQUIRE(signed_rec);
    const auto bot_approval = protocol::sign_approval(
        *bot, provider(), crypto::HashAlg::sha256,
        protocol::Approval{lg->id(), bot_id, signed_rec->id, clock.now(), std::nullopt});
    REQUIRE(bot_approval);
    const auto reg = lg->submit(signed_rec->encoded, std::span(&bot_approval->encoded, 1));
    REQUIRE(reg);

    // Later revocations of Admin, d_admin, and Bot's responsible person:
    // export_evidence must pull all three in so the bundle verifies completely!
    submit_as(*root, lg->id(), std::nullopt, protocol::DelegationRevokeBody{d_admin, "done"});
    submit_as(*root, lg->id(), std::nullopt, protocol::ActorRevokeBody{admin_id, "left"});
    submit_as(*root, lg->id(), std::nullopt, protocol::ActorRevokeBody{owner_id, "left"});

    REQUIRE(lg->checkpoint(*log));
    const auto bundle = lg->export_evidence(*log, reg->statement_id);
    REQUIRE(bundle);
    const auto encoded_bundle = protocol::encode_bundle(*bundle);
    REQUIRE(encoded_bundle);
    const auto report = protocol::verify_bundle(provider(), *encoded_bundle);
    INFO((report ? std::string() : std::string(report.error().detail)));
    REQUIRE(report);
    CHECK(report->complete);
}
