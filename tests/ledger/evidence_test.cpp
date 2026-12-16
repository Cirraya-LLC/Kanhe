// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <kanhe/core/protocol/access.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/record.hpp>

#include "support/ledger_world.hpp"

using namespace kanhe::test;
using kanhe::as_bytes;
using kanhe::Bytes;
using kanhe::Errc;

namespace {

/// A document registered by the agent, endorsed by bob in three roles,
/// checkpointed, and cosigned by a witness.
struct Scenario {
    World w;
    Cast c = build_cast(w);
    KeyPair witness = key("witness");
    protocol::FieldCommitment fields;
    protocol::Nonce attachment_salt{};
    Bytes attachment = Bytes(as_bytes("%PDF-1.7 inspection report").begin(),
                             as_bytes("%PDF-1.7 inspection report").end());
    protocol::Id record;
    protocol::Id unrelated;

    Scenario() {
        std::vector<protocol::RecordField> values = {
            {"product", w.nonce(), cbor::Value::text("Flange DN50")},
            {"batch", w.nonce(), cbor::Value::text("B-2026-1006")},
            {"result", w.nonce(), cbor::Value::text("pass")},
        };
        fields = *protocol::commit_fields(provider(), w.hash(), values);
        attachment_salt = w.nonce();
        const auto commitment =
            protocol::attachment_commitment(provider(), w.hash(), attachment_salt, attachment);
        REQUIRE(commitment);

        protocol::RecordRegisterBody body{
            document_type,
            Bytes(fields.root.bytes().begin(), fields.root.bytes().end()),
            fields.leaves.size(),
            {protocol::Attachment{"report.pdf", "application/pdf", attachment.size(),
                                  Bytes(commitment->bytes().begin(), commitment->bytes().end())}},
            cbor::Value::map({{cbor::Value::text("product"), cbor::Value::text("Flange DN50")}}),
            std::nullopt,
            {}};
        auto s = w.statement(c.agent_id, c.agent_delegation, body);
        s.provenance = provenance();
        record = w.ok(c.agent, s);

        // An unrelated record, which the bundle must not include.
        unrelated = w.ok(w.org(), w.statement(w.org_id(), std::nullopt, w.record_body("other/1")));

        w.ok(c.bob, w.statement(c.bob_id, c.bob_delegation,
                                protocol::RecordEndorseBody{record, "inspector"}));
        w.ok(c.bob, w.statement(c.bob_id, c.bob_delegation,
                                protocol::RecordEndorseBody{record, "approver"}));
        w.ok(c.bob, w.statement(c.bob_id, c.bob_delegation,
                                protocol::RecordEndorseBody{record, "witness"}));
        REQUIRE(w.ledger().checkpoint(w.log_key()));
    }

    protocol::EvidenceBundle bundle() {
        auto exported = w.ledger().export_evidence(w.log_key(), record);
        REQUIRE(exported);
        auto cosignature = protocol::cosign_checkpoint(witness, provider(),
                                                       w.ledger().latest_checkpoint()->checkpoint);
        REQUIRE(cosignature);
        exported->cosignatures.push_back(cosignature->encoded);
        exported->disclosures.push_back(
            *protocol::disclose_field(provider(), w.hash(), fields, "result"));
        exported->attachments.push_back(protocol::AttachmentOpening{"report.pdf", attachment_salt});
        return *exported;
    }

    protocol::VerifyOptions options() {
        protocol::VerifyOptions o;
        o.expected_ledger = w.ledger().id();
        o.trusted_witnesses.push_back(witness.public_key());
        o.attachment_contents["report.pdf"] = attachment;
        return o;
    }
};

Bytes encode(const protocol::EvidenceBundle& bundle) {
    auto bytes = protocol::encode_bundle(bundle);
    REQUIRE(bytes);
    return *bytes;
}

Errc verify_error(const protocol::EvidenceBundle& bundle, const protocol::VerifyOptions& options) {
    const auto report = protocol::verify_bundle(provider(), encode(bundle), options);
    REQUIRE_FALSE(report);
    return report.error().code;
}

} // namespace

TEST_CASE("an evidence bundle verifies offline into a full report", "[evidence]") {
    Scenario s;
    const protocol::EvidenceBundle bundle = s.bundle();
    const Bytes bytes = encode(bundle);

    const auto decoded = protocol::decode_bundle(bytes);
    REQUIRE(decoded);
    CHECK(*decoded == bundle);

    const auto report = protocol::verify_bundle(provider(), bytes, s.options());
    INFO((report.has_value() ? std::string() : std::string(report.error().detail)));
    REQUIRE(report);
    CHECK(report->organization == "Test Org");
    CHECK(report->ledger_id == s.w.ledger().id());
    CHECK(report->record_type == document_type);
    CHECK(report->state == "registered");
    CHECK_FALSE(report->revoked);
    CHECK(report->trusted_cosignatures == 1);
    CHECK(report->untrusted_cosignatures == 0);

    REQUIRE(report->events.size() == 4);
    const protocol::RecordEvent& issued = report->events[0];
    CHECK(issued.type == StatementType::record_register);
    CHECK(issued.actor.kind == protocol::ActorKind::agent);
    CHECK(issued.actor.responsible == "actor");
    REQUIRE(issued.provenance);
    CHECK(issued.provenance->model == "claude-opus-5-5");
    REQUIRE(issued.authority.size() == 2); // alice, then the organization
    CHECK(issued.authority[0].id == s.c.alice_id);
    CHECK_FALSE(issued.authority[1].kind.has_value());
    CHECK(report->events[1].type == StatementType::record_endorse);
    CHECK(report->events[1].detail == "inspector");
    CHECK(report->events[2].detail == "approver");
    CHECK(report->events[3].detail == "witness");

    REQUIRE(report->disclosed_fields.size() == 1);
    CHECK(report->disclosed_fields[0].name == "result");
    CHECK(*report->disclosed_fields[0].value.as_text() == "pass");
    REQUIRE(report->attachments.size() == 1);
    CHECK(report->attachments[0].status == protocol::AttachmentStatus::verified);

    // The bundle carries what the record depends on, and nothing unrelated.
    for (const auto& e : bundle.entries) {
        CHECK(protocol::decode_log_entry(e.entry)->statement_id != s.unrelated);
    }
}

TEST_CASE("a mechanism type's transition shows in its evidence", "[evidence]") {
    // An access request, withdrawn: record-transition stays for the
    // protocol's own types.
    World w;
    const protocol::Id request =
        w.ok(w.org(), w.statement(w.org_id(), std::nullopt,
                                  w.record_body(std::string(protocol::access_request_type))));
    w.ok(w.org(), w.statement(w.org_id(), std::nullopt,
                              protocol::RecordTransitionBody{request, "requested", "withdrawn"}));
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    const auto exported = w.ledger().export_evidence(w.log_key(), request);
    REQUIRE(exported);
    protocol::VerifyOptions options;
    options.expected_ledger = w.ledger().id();
    const auto report = protocol::verify_bundle(provider(), encode(*exported), options);
    REQUIRE(report);
    CHECK(report->state == "withdrawn");
    REQUIRE(report->events.size() == 2);
    CHECK(report->events[1].type == StatementType::record_transition);
    CHECK(report->events[1].detail == "requested -> withdrawn");
}

TEST_CASE("evidence verification catches tampering and omissions", "[evidence]") {
    Scenario s;
    const protocol::EvidenceBundle good = s.bundle();
    const protocol::VerifyOptions options = s.options();
    REQUIRE(protocol::verify_bundle(provider(), encode(good), options));

    SECTION("any altered entry") {
        for (std::size_t i = 0; i < good.entries.size(); ++i) {
            auto bad = good;
            bad.entries[i].entry[bad.entries[i].entry.size() / 2] ^= 1;
            CHECK_FALSE(protocol::verify_bundle(provider(), encode(bad), options));
        }
    }
    SECTION("a shared root still needs every distinct receipt seal") {
        auto bad = good;
        REQUIRE(bad.entries.size() > 1);
        const auto first = protocol::parse_receipt(bad.entries.front().receipt);
        const auto last = protocol::parse_receipt(bad.entries.back().receipt);
        REQUIRE(first);
        REQUIRE(last);
        REQUIRE(first->envelope.protected_bytes == last->envelope.protected_bytes);
        REQUIRE(first->envelope.signature == last->envelope.signature);
        protocol::ReceiptSeal seal{last->envelope.protected_bytes, last->envelope.signature};
        SECTION("same header with a different signature") {
            seal.signature.back() ^= 1;
        }
        SECTION("same signature with a different key identifier") {
            const auto checkpoint = protocol::parse_checkpoint(good.checkpoint);
            REQUIRE(checkpoint);
            const auto other = protocol::seal_receipts(s.witness, provider(), last->tree_hash,
                                                       checkpoint->checkpoint.root);
            REQUIRE(other);
            seal.protected_bytes = other->protected_bytes;
        }
        auto receipt = protocol::issue_receipt(seal, last->proof);
        REQUIRE(receipt);
        bad.entries.back().receipt = std::move(*receipt);
        const auto report = protocol::verify_bundle(provider(), encode(bad), options);
        REQUIRE_FALSE(report);
        CHECK(report.error().detail == "a receipt is not signed by the ledger's log key");
    }
    SECTION("a missing dependency") {
        // Drop the delegation that authorized the agent (granted by alice).
        auto bad = good;
        const auto agent_grant = std::ranges::find_if(bad.entries, [&](const auto& e) {
            return protocol::decode_log_entry(e.entry)->statement_id == s.c.agent_delegation;
        });
        REQUIRE(agent_grant != bad.entries.end());
        bad.entries.erase(agent_grant);
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
    SECTION("entries out of order") {
        auto bad = good;
        std::swap(bad.entries[1], bad.entries[2]);
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
    SECTION("a different ledger") {
        auto other = options;
        other.expected_ledger = s.c.alice_id;
        CHECK(verify_error(good, other) == Errc::verification_failed);
    }
    SECTION("a forged disclosure") {
        auto bad = good;
        auto field = *protocol::decode_field(bad.disclosures[0].leaf);
        field.value = cbor::Value::text("fail");
        bad.disclosures[0].leaf = *protocol::encode_field(field);
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
    SECTION("a mismatched attachment is reported, not hidden") {
        auto other = options;
        other.attachment_contents["report.pdf"] = Bytes{'x'};
        const auto report = protocol::verify_bundle(provider(), encode(good), other);
        REQUIRE(report);
        CHECK(report->attachments[0].status == protocol::AttachmentStatus::mismatch);
        other.attachment_contents.clear();
        CHECK(protocol::verify_bundle(provider(), encode(good), other)->attachments[0].status ==
              protocol::AttachmentStatus::not_provided);
    }
    SECTION("cosignatures by unknown witnesses are only counted") {
        auto other = options;
        other.trusted_witnesses.clear();
        const auto report = protocol::verify_bundle(provider(), encode(good), other);
        REQUIRE(report);
        CHECK(report->trusted_cosignatures == 0);
        CHECK(report->untrusted_cosignatures == 1);
    }
    SECTION("a witness counts once, however many cosignatures it gave") {
        auto repeated = good;
        repeated.cosignatures.push_back(good.cosignatures.front());
        const auto checkpoint = protocol::parse_checkpoint(good.checkpoint);
        // Ed25519 is deterministic, so a second distinct cosignature needs a
        // randomized scheme: re-key the witness with ECDSA.
        const auto ecdsa = crypto::openssl::KeyPair::generate(crypto::SigAlg::esp256);
        REQUIRE(ecdsa);
        auto twice = good;
        twice.cosignatures = {
            protocol::cosign_checkpoint(*ecdsa, provider(), checkpoint->checkpoint)->encoded,
            protocol::cosign_checkpoint(*ecdsa, provider(), checkpoint->checkpoint)->encoded};
        REQUIRE(twice.cosignatures[0] != twice.cosignatures[1]);
        auto with_ecdsa = options;
        with_ecdsa.trusted_witnesses = {ecdsa->public_key(), ecdsa->public_key()};

        const auto report = protocol::verify_bundle(provider(), encode(repeated), options);
        REQUIRE(report);
        CHECK(report->trusted_cosignatures == 1);
        const auto twice_report = protocol::verify_bundle(provider(), encode(twice), with_ecdsa);
        REQUIRE(twice_report);
        CHECK(twice_report->trusted_cosignatures == 1);
        CHECK(twice_report->untrusted_cosignatures == 0);
    }
    SECTION("a trusted witness's repeated cosignature verifies too") {
        // The same witness again, its signature broken: counting once does
        // not mean checking once (step 6).
        auto bad = good;
        Bytes broken = good.cosignatures.front();
        broken.back() = static_cast<std::uint8_t>(broken.back() ^ 1U);
        bad.cosignatures.push_back(broken);
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
    SECTION("a checkpoint that does not match the receipts") {
        // A newer checkpoint than the one the receipts were issued against.
        s.w.ok(s.w.org(), s.w.statement(s.w.org_id(), std::nullopt, s.w.record_body("other/1")));
        auto newer = s.w.ledger().checkpoint(s.w.log_key());
        REQUIRE(newer);
        auto bad = good;
        bad.checkpoint = newer->encoded;
        bad.cosignatures.clear();
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
    SECTION("a checkpoint signed by another key") {
        auto bad = good;
        const auto checkpoint = protocol::parse_checkpoint(good.checkpoint);
        bad.checkpoint =
            protocol::sign_checkpoint(s.witness, provider(), checkpoint->checkpoint)->encoded;
        CHECK(verify_error(bad, options) == Errc::verification_failed);
    }
}

TEST_CASE("export needs a checkpoint covering the record", "[evidence]") {
    World w;
    Cast c = build_cast(w);
    const protocol::Id record = w.ok(c.agent, agent_record(w, c, document_type));
    CHECK(w.ledger().export_evidence(w.log_key(), record).error().code == Errc::not_found);
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    CHECK(w.ledger().export_evidence(w.log_key(), record));
    CHECK(w.ledger().export_evidence(w.org(), record).error().code == Errc::invalid_argument);
    CHECK(w.ledger().export_evidence(w.log_key(), c.alice_id).error().code == Errc::not_found);
}

TEST_CASE("a new version's registration is in the old version's evidence", "[evidence]") {
    World w;
    Cast c = build_cast(w);
    // The agent may register documents only; alice documents and notes.
    const protocol::Id v1 = w.ok(c.agent, agent_record(w, c, document_type));
    const protocol::Id note =
        w.ok(c.alice, w.statement(c.alice_id, c.alice_delegation, w.record_body(note_type)));
    auto newer = agent_record(w, c, document_type);
    std::get<protocol::RecordRegisterBody>(newer.body).supersedes = v1;
    const protocol::Id v2 = w.ok(c.agent, newer);
    REQUIRE(w.ledger().checkpoint(w.log_key()));

    // The agent's scope does not cover notes, so it cannot retire one.
    auto over_note = agent_record(w, c, document_type);
    std::get<protocol::RecordRegisterBody>(over_note.body).supersedes = note;
    const auto refused = w.submit(c.agent, over_note);
    REQUIRE_FALSE(refused);
    CHECK(std::string(refused.error().detail).find("type of the record it supersedes") !=
          std::string::npos);

    // The old version's bundle holds the new one's registration, and its
    // report says so, complete.
    auto old_bundle = w.ledger().export_evidence(w.log_key(), v1);
    REQUIRE(old_bundle);
    const auto old_report = protocol::verify_bundle(provider(), encode(*old_bundle), {});
    INFO((old_report ? std::string() : std::string(old_report.error().detail)));
    REQUIRE(old_report);
    CHECK(old_report->complete);
    CHECK_FALSE(old_report->supersedes);
    REQUIRE(old_report->superseded_by);
    CHECK(*old_report->superseded_by == v2);
    REQUIRE(old_report->events.size() == 2);
    CHECK_FALSE(old_report->events[0].new_version);
    REQUIRE(old_report->events[1].new_version);
    CHECK(*old_report->events[1].new_version == v2);
    CHECK(old_report->events[1].detail == document_type);

    // Leaving it out is caught: the old version's history is not complete.
    auto omitted = *old_bundle;
    std::erase_if(omitted.entries, [&](const protocol::EvidenceEntry& e) {
        return protocol::decode_log_entry(e.entry)->statement_id == v2;
    });
    REQUIRE(omitted.entries.size() + 1 == old_bundle->entries.size());
    CHECK(verify_error(omitted, {}) == Errc::verification_failed);

    // The new version's bundle does not hold the old version, and verifies.
    auto new_bundle = w.ledger().export_evidence(w.log_key(), v2);
    REQUIRE(new_bundle);
    CHECK(std::ranges::none_of(new_bundle->entries, [&](const protocol::EvidenceEntry& e) {
        return protocol::decode_log_entry(e.entry)->statement_id == v1;
    }));
    const auto new_report = protocol::verify_bundle(provider(), encode(*new_bundle), {});
    INFO((new_report ? std::string() : std::string(new_report.error().detail)));
    REQUIRE(new_report);
    CHECK(new_report->complete);
    REQUIRE(new_report->supersedes);
    CHECK(*new_report->supersedes == v1);
    CHECK_FALSE(new_report->superseded_by);
    CHECK(new_report->events.size() == 1);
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
