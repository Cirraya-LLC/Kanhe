// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/crypto.hpp>
#include <kanhe/core/error.hpp>
#include <kanhe/core/protocol/approvals.hpp>
#include <kanhe/core/protocol/claims.hpp>
#include <kanhe/core/protocol/common.hpp>
#include <kanhe/core/protocol/contracts.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/memberships.hpp>
#include <kanhe/core/protocol/network.hpp>
#include <kanhe/core/protocol/presence.hpp>
#include <kanhe/core/protocol/ranges.hpp>
#include <kanhe/core/protocol/record.hpp>
#include <kanhe/core/protocol/scripts.hpp>
#include <kanhe/core/protocol/state_tree.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/core/protocol/witness.hpp>

/// Evidence bundles: everything needed to verify a record offline, without
/// contacting or trusting the ledger's database. See `evidence-bundle` in
/// spec/kanhe.cddl.
namespace kanhe::protocol {

inline constexpr std::uint64_t evidence_bundle_version = 1;

struct EvidenceEntry {
    /// An encoded log entry.
    Bytes entry;
    /// Its RFC 9942 receipt.
    Bytes receipt;

    friend bool operator==(const EvidenceEntry&, const EvidenceEntry&) = default;
};

struct AttachmentOpening {
    std::string name;
    /// 16 or 32 bytes (v0.21).
    Salt salt;

    friend bool operator==(const AttachmentOpening&, const AttachmentOpening&) = default;
};

/// A checkpoint at or before the bundle's, with time-stamp tokens over its
/// payload (v0.11): a time-stamp authority's word on when the entries below
/// its size existed.
struct Anchor {
    /// The signed checkpoint.
    Bytes checkpoint;
    /// RFC 3161 TimeStampTokens (DER) whose message imprint is the ledger's
    /// hash of the checkpoint's payload, the bytes witnesses cosign.
    std::vector<Bytes> timestamps;
    /// The RFC 9162 consistency proof from its size to the size of the
    /// bundle's checkpoint; empty when the two are the same checkpoint.
    std::vector<crypto::Digest> consistency;
    /// Open-network witnesses' cosignatures of the checkpoint's note (v0.13;
    /// spec section 10.2). An anchor holds tokens, these, or both.
    std::vector<network::NoteSignature> network_cosignatures;

    friend bool operator==(const Anchor&, const Anchor&) = default;
};

/// How much later than a trusted time-stamp authority's time (plus the
/// accuracy it states) the ledger may date what that authority saw: the
/// ledger's clock and the authority's may disagree by this much (v0.11).
inline constexpr Timestamp timestamp_clock_slack = 60'000;

/// A renewal (v0.21, spec section 11.1): a newer attestation of the same
/// ledger's tree, at a size no smaller than the previous checkpoint's (the
/// bundle's for the first renewal, the one before it for the others),
/// proven consistent with it, with the rotations of the root key and the
/// log key in between, followed as a witness follows them. It holds nothing
/// private, so whoever holds a bundle may append one. It adds integrity and
/// time; what the bundle shows stays as of the bundle's own checkpoint. See
/// `renewal` in spec/kanhe.cddl.
struct Renewal {
    /// The signed checkpoint at size M (COSE_Sign1).
    Bytes checkpoint;
    /// The RFC 9162 consistency proof from the previous size to M, 1 to 65
    /// hashes; empty when the sizes are equal.
    std::vector<crypto::Digest> consistency;
    /// Every rotation of the organization's root key or the ledger's log key
    /// at an index from the previous size to M - 1, ascending, each with its
    /// inclusion path in M's tree; at most 4,096.
    std::vector<KeyRotationProof> rotations;
    /// Witnesses' cosignatures of the checkpoint (COSE, dated or not).
    std::vector<Bytes> cosignatures;
    /// RFC 3161 tokens over the checkpoint's payload.
    std::vector<Bytes> timestamps;
    /// Open-network witnesses' cosignatures of its note; never an SM3
    /// ledger's. A renewal holds cosignatures, tokens, these, or several.
    std::vector<network::NoteSignature> network_cosignatures;

    friend bool operator==(const Renewal&, const Renewal&) = default;
};

/// At most this many renewals a bundle carries (key 11).
inline constexpr std::size_t max_renewals = 64;

/// The standalone renewal that a ledger's server answers (GET /v1/renewal,
/// spec section 16), with every bound of the CDDL checked both ways.
[[nodiscard]] Result<Bytes> encode_renewal(const Renewal& renewal);
[[nodiscard]] Result<Renewal> decode_renewal(ByteView encoded);

struct EvidenceBundle {
    /// The record this bundle is about.
    Id record;
    /// Ascending log index. The first is genesis; the rest are the record's
    /// statements and every statement they depend on.
    std::vector<EvidenceEntry> entries;
    /// The signed checkpoint every receipt is anchored to.
    Bytes checkpoint;
    std::vector<Bytes> cosignatures;
    std::vector<FieldDisclosure> disclosures;
    std::vector<AttachmentOpening> attachments;
    /// Proofs against the checkpoint's state root of the complete history of
    /// every object involved (see `involved_objects`).
    std::vector<StateProof> state_proofs;
    /// Time-stamped checkpoints at or before `checkpoint` (v0.11).
    std::vector<Anchor> anchors;
    /// Membership proofs (v0.16): encoded bundles of memberships, on trust
    /// nodes' ledgers, that name this bundle's ledger; at most 16.
    std::vector<Bytes> memberships;
    /// Source proofs (v0.18): encoded bundles, each the complete evidence of
    /// one of the record's sources on another ledger; at most 64.
    std::vector<Bytes> source_proofs;
    /// Renewals (v0.21), in order: newer attestations of the tree, at or
    /// after `checkpoint`; at most 64.
    std::vector<Renewal> renewals;
    /// Range proofs (key 12, v0.22), in order: each that a provable value of
    /// the record lies within bounds, each field once; at most 16. Only a
    /// record's bundle carries them.
    std::vector<RangeProof> range_proofs = {};

    friend bool operator==(const EvidenceBundle&, const EvidenceBundle&) = default;
};

[[nodiscard]] Result<Bytes> encode_bundle(const EvidenceBundle& bundle);
/// Verifiers refuse larger bundles: verification costs grow with the size.
inline constexpr std::size_t max_bundle_size = std::size_t{64} << 20;

[[nodiscard]] Result<EvidenceBundle> decode_bundle(ByteView encoded);

/// The ledger a bundle claims to come from (its genesis entry's id),
/// without verifying anything: to pick the ledger to pin, then verify once.
[[nodiscard]] Result<Id> bundle_ledger_id(ByteView encoded);

/// Signature checks made ahead of time (say, on other threads) or remembered
/// from earlier verifications. A verification given one asks it before each
/// signature it would check, and takes its answer instead of checking: an
/// answer must be what `crypto::Provider::verify` returns for exactly that
/// algorithm, key, message, and signature, all compared byte for byte (a
/// signature check is a function of these four alone). One shared by
/// verifications that run at once must be safe to call from their threads.
class SignatureChecks {
public:
    virtual ~SignatureChecks() = default;
    /// The outcome of checking `signature` over `message` with `key`, if this
    /// knows it. Asked only with a well-formed key and signature (see
    /// `crypto::Provider::verify`).
    [[nodiscard]] virtual std::optional<Status> find(const crypto::PublicKey& key, ByteView message,
                                                     ByteView signature) = 0;
    /// Told each signature the verification checked itself, and the outcome.
    virtual void checked(const crypto::PublicKey& key, ByteView message, ByteView signature,
                         const Status& outcome) = 0;

protected:
    SignatureChecks() = default;
    SignatureChecks(const SignatureChecks&) = default;
    SignatureChecks(SignatureChecks&&) = default;
    SignatureChecks& operator=(const SignatureChecks&) = default;
    SignatureChecks& operator=(SignatureChecks&&) = default;
};

/// A provider that asks `checks` before checking a signature with `provider`
/// and tells it every outcome it checked; hashing is `provider`'s. Keys and
/// signatures `crypto::Provider::verify` refuses unseen are refused as
/// before, without asking.
class CheckedProvider final : public crypto::Provider {
public:
    CheckedProvider(const crypto::Provider& provider, SignatureChecks& checks) noexcept
        : provider_(provider), checks_(checks) {}

    [[nodiscard]] bool supports(crypto::HashAlg alg) const noexcept override {
        return provider_.supports(alg);
    }
    [[nodiscard]] bool supports(crypto::SigAlg alg) const noexcept override {
        return provider_.supports(alg);
    }

private:
    [[nodiscard]] Result<crypto::Digest> do_digest(crypto::HashAlg alg,
                                                   std::span<const ByteView> parts) const override;
    [[nodiscard]] Status do_verify(const crypto::PublicKey& key, ByteView message,
                                   ByteView signature) const override;
    [[nodiscard]] bool do_valid_public_key(const crypto::PublicKey& key) const override;
    [[nodiscard]] Result<crypto::TimestampToken>
    do_read_timestamp(ByteView token, std::span<const Bytes> trusted_roots) const override;

    const crypto::Provider& provider_;
    SignatureChecks& checks_;
};

/// A trust node the verifier believes (v0.16): its ledger, and the name the
/// verifier gives it, which reports use (never one the evidence gives).
struct TrustNode {
    Id ledger;
    std::string name;

    friend bool operator==(const TrustNode&, const TrustNode&) = default;
};

/// An algorithm the verifier distrusts from a date (v0.21, spec section
/// 11.1): its attestations are relied on for nothing, and every signature
/// by it that the evidence relies on must be in a tree that a dated
/// attestation by another algorithm, dated before `after`, attested.
struct Distrust {
    crypto::SignatureFamily algorithm = crypto::SignatureFamily::other;
    /// 00:00 UTC of the date, in Unix milliseconds.
    Timestamp after = 0;

    friend bool operator==(const Distrust&, const Distrust&) = default;
};

/// Reads `ALG@YYYY-MM-DD` options, as `--distrust` takes them: ALG one of
/// ed25519, ecdsa, sm2, rsa, ml-dsa-44, ml-dsa-65, ml-dsa-87, or classical
/// (ed25519, ecdsa, sm2, rsa, and other), a real date from 1970 on. Returns
/// them in the spec's order of algorithms. Fails with Errc::invalid_argument
/// (a usage error) for anything else, and for an algorithm named twice,
/// directly or through classical.
[[nodiscard]] Result<std::vector<Distrust>> parse_distrust(std::span<const std::string> options);

struct VerifyOptions {
    /// If set, the bundle must come from this ledger. Verifiers learn the
    /// expected ledger out of band (for example from a QR code or a contract).
    std::optional<Id> expected_ledger;
    /// Witness keys the verifier trusts. Cosignatures by other keys are
    /// counted but not relied on.
    std::vector<crypto::PublicKey> trusted_witnesses;
    /// Root certificates (DER) of the time-stamp authorities the verifier
    /// trusts (v0.11). Tokens that chain to no such root are counted but not
    /// relied on.
    std::vector<Bytes> trusted_timestamp_roots;
    /// Open-network witnesses the verifier trusts, by their verifier keys
    /// (v0.13). Their cosignatures count as its own witnesses' do.
    std::vector<network::VerifierKey> trusted_network_witnesses;
    /// Trust nodes the verifier believes (v0.16). Memberships from other
    /// ledgers are reported and relied on for nothing.
    std::vector<TrustNode> trust_nodes;
    /// Attachment contents to check, by attachment name.
    std::map<std::string, Bytes> attachment_contents;
    /// Signatures checked ahead of time or remembered, asked before each
    /// signature (see `SignatureChecks`): none by default, so every
    /// signature is checked here, one after another.
    SignatureChecks* signatures = nullptr;
    /// Modules loaded before, asked before each contract's code is loaded
    /// (see `ModuleCache`): none by default.
    ModuleCache* modules = nullptr;
    /// Algorithms the verifier distrusts (v0.21), each once, as
    /// `parse_distrust` gives them; on every bundle verified with these
    /// options, nested ones included (memberships, sources, consents).
    std::vector<Distrust> distrust = {};
    /// System 1's arithmetic (v0.22, spec section 11.3): range proofs are
    /// checked with it. Empty by default: they are then reported as not
    /// checked, and relied on for nothing.
    RangeVerifier range_verifier = {};
    /// A context the verifier requires (v0.22, `--range-context`): a fresh
    /// challenge it gave the prover, 1 to 64 bytes. Every range proof of the
    /// bundle must then carry exactly it. Not applied to nested bundles.
    std::optional<Bytes> range_context = {};
};

struct ActorSummary {
    Id id;
    /// nullopt for the organization.
    std::optional<ActorKind> kind;
    std::string name;
    std::optional<AgentProfile> agent;
    /// For agents: the accountable person's name.
    std::optional<std::string> responsible;
    /// Revoked as of the checkpoint (known for certain only in a complete
    /// report).
    bool revoked = false;

    friend bool operator==(const ActorSummary&, const ActorSummary&) = default;
};

/// A request (v0.8) as an instance's evidence shows it, derived by replaying
/// the calls in the bundle.
struct RequestReport {
    Id id;
    /// The instance it belongs to.
    Id instance;
    /// The call that made it (log index), and its index in that call's
    /// accept key 7.
    std::uint64_t call = 0;
    std::uint32_t position = 0;
    std::string kind;
    cbor::Value params;
    Timestamp deadline = 0;
    std::string reply;
    /// Its call's registration time.
    Timestamp asked_at = 0;
    /// Set if an answer in the bundle closed it: its status, log index, and
    /// registration time. For a child's ancestors, a later answer may be
    /// left out of the bundle, so only an instance's own requests are known
    /// to be open.
    std::optional<AnswerStatus> status;
    std::optional<std::uint64_t> answered_by;
    Timestamp answered_at = 0;
    /// The answer's registration time minus the deadline, when positive.
    Timestamp late_by = 0;
    /// Open, and the checkpoint's time has reached its deadline.
    bool overdue = false;

    friend bool operator==(const RequestReport&, const RequestReport&) = default;
};

/// An approval an event carried (spec v0.20), as the replay checked it.
struct ApprovalReport {
    ActorSummary approver;
    /// When the approver approved it, as the approver claims.
    Timestamp approved_at = 0;
    /// How the approver proved presence; nullopt: not in person.
    std::optional<PresenceCheck> presence;

    friend bool operator==(const ApprovalReport&, const ApprovalReport&) = default;
};

/// An approval rule an event met (spec v0.20): "k of n named, within D".
struct ApprovalRuleReport {
    RuleSource source = RuleSource::delegation;
    /// The delegation whose rule it is (RuleSource::delegation).
    std::optional<Id> delegation;
    ApprovalRule rule;
    /// The actors it names, in its order.
    std::vector<ActorSummary> approvers;
    /// Those whose approvals counted for it, ascending, and whether the
    /// signer counted (it is then among them).
    std::vector<Id> counted;
    bool signer_counted = false;

    friend bool operator==(const ApprovalRuleReport&, const ApprovalRuleReport&) = default;
};

/// A guardian setting (spec v0.20), as the organization's history shows it.
struct GuardianReport {
    std::uint64_t index = 0;
    Timestamp registered_at = 0;
    /// The guardians and their rule; nullopt: the setting removed them.
    std::optional<ApprovalRule> rule;
    std::vector<ActorSummary> guardians;
    /// The types of the organization's statements they guard; nullopt:
    /// every statement (some are guarded whatever it lists).
    std::optional<std::vector<StatementType>> guarded;
    /// The rules the setting met (the guardians before it, and those it
    /// names) and the approvals it carried.
    std::vector<ApprovalRuleReport> approval_rules;
    std::vector<ApprovalReport> approvals;

    friend bool operator==(const GuardianReport&, const GuardianReport&) = default;
};

struct RecordEvent {
    std::uint64_t index = 0;
    Timestamp registered_at = 0;
    Timestamp issued_at = 0;
    StatementType type = StatementType::record_register;
    ActorSummary actor;
    /// Who authorized the actor, nearest grantor first. Empty when the
    /// organization acted itself.
    std::vector<ActorSummary> authority;
    std::optional<Provenance> provenance;
    /// Set if a person proved presence for this event (machine by default:
    /// an event without it was signed with a key, nothing more).
    std::optional<PresenceCheck> presence;
    /// Endorsement role, or "from -> to" for a transition, or the revocation
    /// reason, or the contract function's name.
    std::string detail;
    /// For a contract call: the call, and what the contract made of it.
    std::optional<ContractCallBody> contract_call;
    std::optional<ContractAccept> outcome;
    /// For a contract call that created instances (v0.7): their ids, in the
    /// order of the outcome's children.
    std::vector<Id> children;
    /// For a contract call that made requests (v0.8): their ids, in the order
    /// of the outcome's requests.
    std::vector<Id> requests;
    /// For an answer (v0.8): the request it answered (closed by it), with
    /// the answer's status and how late it was.
    std::optional<RequestReport> answered;
    /// For the registration of a new version that superseded the record
    /// (v0.10): that record's id (`detail` is its type).
    std::optional<Id> new_version;
    /// The time by which a trusted time-stamp authority saw a checkpoint
    /// covering this event (v0.11), the earliest if several did: its time
    /// plus the accuracy it states.
    std::optional<Timestamp> existed_by;
    /// The approval rules this event met, and the approvals it carried, in
    /// its log entry's order (v0.20). Empty when none applied.
    std::vector<ApprovalRuleReport> approval_rules = {};
    std::vector<ApprovalReport> approvals = {};

    friend bool operator==(const RecordEvent&, const RecordEvent&) = default;
};

/// An ancestor of a child instance (v0.7), as the child's evidence shows it:
/// up to the call that created the next generation, and no further.
struct AncestorReport {
    Id id;
    std::uint32_t depth = 0;
    /// Its parent and its position among that call's children, if a call
    /// made it a child too.
    std::optional<Id> parent;
    std::uint32_t position = 0;
    /// The call that created it, and its call that created the next
    /// generation.
    std::uint64_t created_by = 0;
    std::uint64_t until = 0;
    /// Its calls from `created_by` to `until`, as positions in the report's
    /// `events`.
    std::vector<std::size_t> events;

    friend bool operator==(const AncestorReport&, const AncestorReport&) = default;
};

/// A contract instance as of the checkpoint (spec section 15).
struct InstanceReport {
    Id contract;
    std::optional<std::string> contract_name;
    std::string language;
    std::string compiler;
    /// The deploy's code, interface, and source (if it carried one), so that
    /// a verifier can rebuild the code from the source and compare (for Bo,
    /// a `bo-source` bundle).
    Bytes code;
    std::map<std::string, FunctionKind> interface;
    std::optional<Bytes> source;
    /// The contract creates no more instances (known for certain only in a
    /// complete report).
    bool contract_retired = false;
    std::uint64_t head = 0;
    cbor::Encoded state;
    std::optional<std::string> status;
    Parties parties;
    bool final = false;
    /// The call that created it: a creation, or its parent's call (v0.7).
    std::uint64_t created_by = 0;
    /// For a child (v0.7): its parent, its position among the children of
    /// the call that created it, its depth (0 without a parent), and its
    /// ancestors, oldest first.
    std::optional<Id> parent;
    std::uint32_t position = 0;
    std::uint32_t depth = 0;
    std::vector<AncestorReport> ancestors;
    /// The report's `events` are the ancestors' calls, then the instance's
    /// own from this position on (the call that created it, first).
    std::size_t first_own_event = 0;
    /// Its own requests (v0.8), in the order its calls made them, each open
    /// or closed as of the checkpoint (the bundle is complete: every answer
    /// is in it). An ancestor's requests are not the instance's.
    std::vector<RequestReport> requests;

    /// Its open requests, as positions in `requests`; and those of them that
    /// are overdue at the checkpoint's time.
    [[nodiscard]] std::vector<std::size_t> open_requests() const;
    [[nodiscard]] std::vector<std::size_t> overdue_requests() const;

    friend bool operator==(const InstanceReport&, const InstanceReport&) = default;
};

enum class AttachmentStatus : std::uint8_t {
    verified,
    mismatch,
    not_provided,
};

struct AttachmentCheck {
    std::string name;
    std::string media_type;
    std::uint64_t size = 0;
    AttachmentStatus status = AttachmentStatus::not_provided;

    friend bool operator==(const AttachmentCheck&, const AttachmentCheck&) = default;
};

/// A time-stamp token in the bundle, as checked (v0.11).
struct TimestampCheck {
    /// The tree size of the checkpoint it stamps.
    std::uint64_t size = 0;
    /// The authority's time and the accuracy it states (milliseconds).
    Timestamp time = 0;
    std::uint64_t accuracy = 0;
    /// The authority, as its signing certificate names it.
    std::string authority;
    /// It chains to a root the verifier trusts.
    bool trusted = false;

    friend bool operator==(const TimestampCheck&, const TimestampCheck&) = default;
};

/// An open-network witness's cosignature an anchor carries (v0.13).
struct NetworkCosignatureCheck {
    /// The witness, as its cosignature names it.
    std::string witness;
    /// The tree size it cosigned, and its time (POSIX seconds).
    std::uint64_t size = 0;
    std::uint64_t time = 0;
    /// By a witness the verifier trusts, and verified.
    bool trusted = false;

    friend bool operator==(const NetworkCosignatureCheck&,
                           const NetworkCosignatureCheck&) = default;
};

/// A time an attestation states (v0.21), to the millisecond: a network
/// witness's or a dated cosignature's is any 64-bit count of seconds, more
/// than milliseconds hold, so times are kept as seconds and milliseconds and
/// compared as exact numbers.
struct AttestedTime {
    std::uint64_t seconds = 0;
    std::uint16_t millis = 0;

    [[nodiscard]] static AttestedTime from_millis(Timestamp ms) noexcept {
        return {ms / 1000, static_cast<std::uint16_t>(ms % 1000)};
    }

    friend auto operator<=>(const AttestedTime&, const AttestedTime&) = default;
};

/// What attests a checkpoint (v0.21, spec section 11.1).
enum class AttestationKind : std::uint8_t {
    witness,         ///< a witness's COSE cosignature, dated or not
    timestamp,       ///< a time-stamp authority's token
    network_witness, ///< an open-network witness's cosignature of its note
    log_key,         ///< its own signature, in a ledger of post-quantum keys alone
};
/// "witness", "timestamp", "network-witness", or "log-key".
[[nodiscard]] std::string_view attestation_kind_name(AttestationKind kind) noexcept;

/// One attestation of a checkpoint the bundle holds (v0.21): its own
/// cosignatures, its anchors' tokens and network cosignatures, and its
/// renewals' three kinds.
struct AttestationReport {
    AttestationKind kind = AttestationKind::witness;
    /// A witness's kid (hex), an authority's name (as its signing
    /// certificate names it), a network witness's name, a log key's kid.
    std::string by;
    /// Its signature's algorithm; a token's second, its signing
    /// certificate's own signature's.
    crypto::SignatureFamily algorithm = crypto::SignatureFamily::other;
    std::optional<crypto::SignatureFamily> certificate_algorithm;
    /// Its time: a token's, a network cosignature's T, a dated
    /// cosignature's iat; nullopt for an undated cosignature. And the time
    /// it is dated by: a token's time plus its accuracy, the others' time.
    std::optional<AttestedTime> time;
    std::optional<AttestedTime> dated_by;
    /// The checkpoint it attests, and the anchor or renewal that carries it
    /// (numbered from 1), or neither for the bundle's own.
    std::uint64_t checkpoint_size = 0;
    std::optional<std::size_t> anchor;
    std::optional<std::size_t> renewal;

    friend bool operator==(const AttestationReport&, const AttestationReport&) = default;
};

/// A renewal as checked (v0.21): its checkpoint, the log key that signed it,
/// how many rotations of each key it carries, and its witnesses (each
/// once, network ones among them) and tokens, as the bundle's own.
struct RenewalReport {
    Checkpoint checkpoint;
    crypto::PublicKey log_key;
    std::size_t log_key_rotations = 0;
    std::size_t root_key_rotations = 0;
    std::size_t trusted_cosignatures = 0;
    std::size_t untrusted_cosignatures = 0;
    std::vector<NetworkCosignatureCheck> network_cosignatures;
    std::vector<TimestampCheck> timestamps;

    friend bool operator==(const RenewalReport&, const RenewalReport&) = default;
};

/// Without a post-quantum attestation, a report advises renewing before
/// 2030-01-01T00:00:00Z (v0.21): NIST IR 8547 deprecates the classical
/// algorithms after 2030. A fixed date, never the verifier's clock.
inline constexpr Timestamp renew_before = 1'893'456'000'000;

/// The bundle's long-term status (v0.21, spec section 11.1): the latest
/// checkpoint that covers it (its own, or a renewal's) with a post-quantum
/// attestation the verifier relies on, and those attestations, each
/// attester once; or none. Advice: it changes no verdict.
struct LongTermStatus {
    std::optional<Checkpoint> checkpoint;
    /// Its renewal's number from 1; nullopt for the bundle's own.
    std::optional<std::size_t> renewal;
    /// Cosignatures, tokens, network cosignatures, then the log key.
    std::vector<AttestationReport> attested_by;

    [[nodiscard]] bool post_quantum() const noexcept { return checkpoint.has_value(); }

    friend bool operator==(const LongTermStatus&, const LongTermStatus&) = default;
};

/// An attestation the verifier would trust, set aside for an algorithm it
/// distrusts (v0.21): `algorithm` is that one (a token's signature's first).
struct SetAsideAttestation {
    AttestationReport attestation;
    crypto::SignatureFamily algorithm = crypto::SignatureFamily::other;

    friend bool operator==(const SetAsideAttestation&, const SetAsideAttestation&) = default;
};

/// What a signature the evidence relies on signed (v0.21, spec section 11.1).
enum class SignedObject : std::uint8_t {
    statement,
    presence,
    approval,
    approval_presence,
    state_commitment,
    receipt,
    checkpoint,
    anchor,
    renewal,
    rotation,
};
/// "statement", "presence", "approval", "approval-presence",
/// "state-commitment", "receipt", "checkpoint", "anchor", "renewal", or
/// "rotation".
[[nodiscard]] std::string_view signed_object_name(SignedObject signed_object) noexcept;

/// A signature by a distrusted algorithm that the evidence relies on, and
/// the dated attestation before the algorithm's date that covers it: the
/// earliest, the first in the bundle's order among equal times (v0.21).
struct DistrustedSignature {
    SignedObject signed_object = SignedObject::statement;
    /// The entry's log index (an entry's signatures and a renewal's
    /// rotations); the tree head's size (a receipt, a checkpoint, an anchor,
    /// a renewal); the approver; the anchor's and the renewal's numbers.
    std::optional<std::uint64_t> index;
    std::optional<std::uint64_t> tree_size;
    std::optional<Id> approver;
    std::optional<std::size_t> anchor;
    std::optional<std::size_t> renewal;
    crypto::SignatureFamily algorithm = crypto::SignatureFamily::other;
    AttestationReport covered_by;

    friend bool operator==(const DistrustedSignature&, const DistrustedSignature&) = default;
};

/// At most this many source proofs a bundle carries (v0.18).
inline constexpr std::size_t max_source_proofs = 64;

/// Where a source stood at a time (v0.18, section 11, step 10).
enum class SourceStatus : std::uint8_t {
    not_yet, ///< not registered yet then
    live,
    revoked,
    replaced, ///< superseded by a newer version
};
[[nodiscard]] std::string_view source_status_name(SourceStatus status) noexcept;
/// Where a record stood at `t`, from when it was registered, revoked, and
/// replaced (nullopt if never): not yet registered before its registration;
/// else revoked, if it was at or before `t`; else replaced, likewise; else
/// live.
[[nodiscard]] SourceStatus source_status_at(Timestamp registered, std::optional<Timestamp> revoked,
                                            std::optional<Timestamp> replaced,
                                            Timestamp t) noexcept;

/// A script the record's events name (v0.18), as the bundle shows it.
struct ScriptReport {
    Id id;
    Script script;
    /// Who approved it (a person), how they proved presence, and when.
    ActorSummary approved_by;
    std::optional<PresenceCheck> presence;
    Timestamp approved_at = 0;
    /// Revoked since: the approval withdrawn (known for certain only in a
    /// complete report).
    std::optional<Timestamp> withdrawn_at;

    friend bool operator==(const ScriptReport&, const ScriptReport&) = default;
};

/// A source the record's registration names (v0.18).
struct SourceReport {
    Source source;
    /// On this ledger: its statements are in the bundle.
    bool local = false;
    /// Its evidence is here: always for a local source; for another
    /// ledger's, when the bundle carries its source proof.
    bool provided = false;
    std::string type;
    /// Another ledger's organization, as its proof's genesis names it, and
    /// the trust node (the verifier's name for it) a trusted membership
    /// proof in it vouches by.
    std::optional<std::string> organization;
    std::optional<std::string> trust_node;
    /// Where it stood when the record was registered, and at the checkpoint
    /// (a source on another ledger: its proof's), with those times.
    Timestamp record_time = 0;
    SourceStatus at_record = SourceStatus::live;
    Timestamp checkpoint_time = 0;
    SourceStatus at_checkpoint = SourceStatus::live;
    /// When it was revoked or replaced, and by which newer version.
    std::optional<Timestamp> changed_at;
    std::optional<Id> replaced_by;

    friend bool operator==(const SourceReport&, const SourceReport&) = default;
};

/// A range proof as checked (v0.22, spec section 11.3), in the bundle's
/// order: its field, its bounds as written (nullopt when absent), its
/// statement in words, its context, its system, and whether its arithmetic
/// was checked (false: not checked, relied on for nothing).
struct RangeProofReport {
    std::string field;
    std::optional<cbor::Value> low, high;
    std::string text;
    std::optional<Bytes> context;
    std::uint64_t system = range_system_longfellow;
    bool verified = false;

    friend bool operator==(const RangeProofReport&, const RangeProofReport&) = default;
};

struct EvidenceReport {
    Id ledger_id;
    std::string organization;
    crypto::HashAlg hash = crypto::HashAlg::sha256;
    Checkpoint checkpoint;
    /// The log key that signed the checkpoint, and how many times the log
    /// and root keys had been rotated before it.
    crypto::PublicKey log_key;
    std::size_t log_key_rotations = 0;
    std::size_t root_key_rotations = 0;
    /// Witnesses, each counted once: the ledger's own kind (COSE
    /// cosignatures of the checkpoint) and open-network ones (v0.13).
    std::size_t trusted_cosignatures = 0;
    std::size_t untrusted_cosignatures = 0;
    /// The anchors' open-network cosignatures, in the bundle's order.
    std::vector<NetworkCosignatureCheck> network_cosignatures;
    /// The bundle's time-stamp tokens (v0.11), in its order, and how many
    /// authorities it holds a trusted token of (each counted once).
    std::vector<TimestampCheck> timestamps;
    std::size_t trusted_timestamp_authorities = 0;

    /// The record, or the instance, the bundle is about.
    Id record;
    /// Empty for an instance.
    std::string record_type;
    std::string state;
    bool revoked = false;
    std::optional<cbor::Value> metadata;
    /// Versions (v0.10): the record this one supersedes (its own bundle
    /// shows the link), and the newer version that superseded it, which a
    /// complete report proves was not left out (its event is among
    /// `events`).
    std::optional<Id> supersedes;
    std::optional<Id> superseded_by;
    /// A claim (v0.14): its terms in words, and its source as the bundle
    /// proves it (none of the source's fields).
    struct ClaimReport {
        Claim claim;
        std::string text;
        std::string source_type;
        /// "live", "revoked", or "replaced".
        std::string source_status;
        /// The checkpoint's time is past the claim's `until`.
        bool lapsed = false;

        friend bool operator==(const ClaimReport&, const ClaimReport&) = default;
    };
    std::optional<ClaimReport> claim;
    /// A membership proof (v0.16): the trust node, the membership, and where
    /// it stood when the bundle's record was registered (an instance's
    /// creating call) and at the proof's checkpoint.
    struct MembershipReport {
        /// The trust node's ledger; trusted if on the verifier's list, which
        /// gives its name.
        Id trust_node;
        bool trusted = false;
        std::string trust_node_name;
        /// The membership record, and when the trust node registered it.
        Id record;
        Timestamp registered_at = 0;
        Membership membership;
        Timestamp record_time = 0;
        Standing at_record = Standing::not_yet;
        Timestamp checkpoint_time = 0;
        Standing at_checkpoint = Standing::not_yet;

        friend bool operator==(const MembershipReport&, const MembershipReport&) = default;
    };
    /// In the bundle's order.
    std::vector<MembershipReport> memberships;
    /// The scripts the record's events name, each once, first named first;
    /// and the sources its registration names, in its order (v0.18).
    std::vector<ScriptReport> scripts;
    std::vector<SourceReport> sources;
    /// Every guardian setting below the checkpoint, oldest first, and the
    /// one in effect at the checkpoint if it names guardians, as a position
    /// among them (v0.20). A complete report shows them all: they are in
    /// the organization's history.
    std::vector<GuardianReport> guardian_settings;
    std::optional<std::size_t> guardians;
    /// If the bundle is about a contract instance.
    std::optional<InstanceReport> instance;
    /// The record's events, or the instance's calls (for a child, its
    /// ancestors' first), oldest first.
    std::vector<RecordEvent> events;
    std::vector<RecordField> disclosed_fields;
    std::vector<AttachmentCheck> attachments;
    /// The bundle proved, against the state commitment in the log, that it
    /// holds the complete history of the record and of everyone involved:
    /// nothing, such as a later revocation, was left out.
    bool complete = false;
    /// That state commitment (the last entry the checkpoint covers).
    std::optional<StateCommitment> state_commitment;
    /// The renewals (v0.21), in order, and the bundle's long-term status.
    /// Their witnesses and trusted authorities count in the totals above,
    /// their trusted tokens in each event's `existed_by`; their network
    /// cosignatures and tokens are theirs, not in the lists above.
    std::vector<RenewalReport> renewals;
    LongTermStatus long_term;
    /// The algorithms the verifier distrusts (v0.21), in the spec's order;
    /// the attestations set aside for them, in the bundle's order (its own
    /// cosignatures, each anchor's, each renewal's); and every signature by
    /// them the evidence relies on, each with what covers it.
    std::vector<Distrust> distrust;
    std::vector<SetAsideAttestation> set_aside;
    std::vector<DistrustedSignature> distrusted;
    /// The record's provable values (v0.22), in its registration's key 8
    /// order (empty for an instance), and the bundle's range proofs as
    /// checked, in its order. That each commitment is its field's value is
    /// the issuer's word.
    std::vector<ProvableValue> provable = {};
    std::vector<RangeProofReport> range_proofs = {};

    friend bool operator==(const EvidenceReport&, const EvidenceReport&) = default;
};

/// The objects whose complete history a bundle about `record` must prove:
/// the record (or instance, and then its contract), its `related` records
/// (`related_records` of its own events: a claim's source, v0.14; its local
/// sources and the scripts its events name, v0.18), and for each of its
/// events (`events`, the statements in its history; for a child instance,
/// its ancestors' calls first, see `instance_events`; then each related
/// record's statements) the signer, an agent signer's accountable person,
/// and every delegation in the chain with its grantor. In first-seen order.
/// Never an instance's ancestors (v0.7).
[[nodiscard]] std::vector<Id> involved_objects(const LedgerState& state, const Id& record,
                                               std::span<const Statement> events,
                                               std::span<const Id> related);
/// The same, with the approvers of those events (spec v0.20): every actor
/// whose approval one of them carries is involved, so that a revocation or
/// key change before it was used cannot be left out.
[[nodiscard]] std::vector<Id> involved_objects(const LedgerState& state, const Id& record,
                                               std::span<const Statement> events,
                                               std::span<const Id> related,
                                               std::span<const Id> approvers);

/// The approvers of a log entry's approvals (spec v0.20), in its order;
/// approvals that do not parse are skipped (replay refuses them).
[[nodiscard]] std::vector<Id> approvers_of(const LogEntry& entry);

/// Verifies a bundle completely: every receipt against the signed checkpoint,
/// every included statement replayed under the ledger rules, every disclosed
/// field and provided attachment against the record's commitments.
///
/// If the checkpoint's last entry is a state commitment, the bundle must also
/// prove the complete history of every involved object against it, so nothing
/// can have been left out; the report then says it is complete. Without one
/// (ledgers from before state commitments), omissions cannot be ruled out.
[[nodiscard]] Result<EvidenceReport>
verify_bundle(const crypto::Provider& provider, ByteView bundle, const VerifyOptions& options = {});

} // namespace kanhe::protocol
