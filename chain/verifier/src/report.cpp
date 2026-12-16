// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <span>

#include <kanhe/verifier/report.hpp>

namespace kanhe::verifier {

namespace {

std::string hex_id(const protocol::Id& id) {
    return to_hex(id.bytes());
}

std::string short_id(const protocol::Id& id) {
    return hex_id(id).substr(0, 12);
}

Json optional_text(const std::optional<std::string>& text) {
    return text ? Json(*text) : Json(nullptr);
}

Json actor_json(const protocol::ActorSummary& actor) {
    Json out{{"id", hex_id(actor.id)}, {"kind", kind_text(actor.kind)}, {"name", actor.name}};
    if (actor.agent) {
        out["model"] = optional_text(actor.agent->model);
        out["model_version"] = optional_text(actor.agent->model_version);
    }
    if (actor.responsible) {
        out["responsible"] = *actor.responsible;
    }
    out["revoked"] = actor.revoked;
    return out;
}

std::string_view attachment_status(protocol::AttachmentStatus status) {
    switch (status) {
    case protocol::AttachmentStatus::verified:
        return "verified";
    case protocol::AttachmentStatus::mismatch:
        return "mismatch";
    case protocol::AttachmentStatus::not_provided:
        return "not-provided";
    }
    return "unknown";
}

std::string event_line(const protocol::RecordEvent& event) {
    std::string actor = "\"" + event.actor.name + "\" [" + kind_label(event.actor.kind) +
                        (event.actor.revoked ? ", since revoked" : "");
    if (event.actor.kind == protocol::ActorKind::agent) {
        if (event.provenance && event.provenance->model) {
            actor += ": " + *event.provenance->model;
        }
        if (event.actor.responsible) {
            actor += "; responsible: " + *event.actor.responsible;
        }
        if (event.provenance && !event.provenance->tools.empty()) {
            std::string tools;
            for (const protocol::ToolPin& tool : event.provenance->tools) {
                tools += (tools.empty() ? "" : ", ") + tool.name;
            }
            actor += "; via " + tools;
        }
    }
    if (event.actor.kind == protocol::ActorKind::person) {
        // Machine by default: only a proof of presence shows a person acted.
        actor += !event.presence ? "; presence not proven"
                 : event.presence->method == protocol::PresenceMethod::hardware_key
                     ? "; present: hardware key"
                     : (event.presence->user_verified ? "; present: passkey, user verified"
                                                      : "; present: passkey");
    }
    actor += "]";
    switch (event.type) {
    case protocol::StatementType::record_register:
        if (event.new_version) {
            return "superseded by a new version (" + event.detail + ", id " +
                   short_id(*event.new_version) + ") registered by " + actor;
        }
        return "registered by " + actor;
    case protocol::StatementType::record_endorse:
        return "endorsed as " + event.detail + " by " + actor;
    case protocol::StatementType::record_transition:
        return "moved " + event.detail + " by " + actor;
    case protocol::StatementType::record_revoke:
        return "revoked by " + actor + (event.detail.empty() ? "" : " (" + event.detail + ")");
    case protocol::StatementType::contract_call:
        if (event.contract_call) {
            const protocol::ContractCallBody& c = *event.contract_call;
            return (c.instance ? "call " : "create with ") + c.function + " by " + actor;
        }
        return "contract call by " + actor;
    default:
        return std::string(protocol::name(event.type)) + " by " + actor;
    }
}

} // namespace

namespace {

/// A UTC time of `seconds` since the epoch, its date by H. Hinnant's
/// days-to-civil algorithm on 64-bit integers: right for any time a
/// witness or a ledger can state, years past 9999 in full.
struct Civil {
    std::uint64_t year;
    unsigned month, day, hour, minute, second;
};

Civil civil(std::uint64_t seconds) {
    const std::uint64_t days = seconds / 86'400;
    const std::uint64_t rest = seconds % 86'400;
    const std::uint64_t z = days + 719'468;
    const std::uint64_t era = z / 146'097;
    const std::uint64_t doe = z - era * 146'097;
    const std::uint64_t yoe = (doe - doe / 1460 + doe / 36'524 - doe / 146'096) / 365;
    const std::uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const std::uint64_t mp = (5 * doy + 2) / 153;
    const auto day = static_cast<unsigned>(doy - (153 * mp + 2) / 5 + 1);
    const auto month = static_cast<unsigned>(mp < 10 ? mp + 3 : mp - 9);
    return {yoe + era * 400 + (month <= 2 ? 1 : 0),
            month,
            day,
            static_cast<unsigned>(rest / 3600),
            static_cast<unsigned>(rest / 60 % 60),
            static_cast<unsigned>(rest % 60)};
}

} // namespace

std::string format_time(protocol::Timestamp ms) {
    return format_time_seconds(ms / 1000);
}

std::string format_time_seconds(std::uint64_t seconds) {
    const Civil c = civil(seconds);
    return std::format("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", c.year, c.month, c.day, c.hour,
                       c.minute, c.second);
}

std::string iso_time(protocol::Timestamp ms) {
    return iso_time_seconds(ms / 1000, static_cast<unsigned>(ms % 1000));
}

std::string iso_time_seconds(std::uint64_t seconds, unsigned millis) {
    const Civil c = civil(seconds);
    return std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", c.year, c.month, c.day, c.hour,
                       c.minute, c.second, millis);
}

std::string kind_text(const std::optional<protocol::ActorKind>& kind) {
    if (!kind) {
        return "organization";
    }
    switch (*kind) {
    case protocol::ActorKind::person:
        return "person";
    case protocol::ActorKind::agent:
        return "agent";
    case protocol::ActorKind::device:
        return "device";
    }
    return "unknown";
}

std::string kind_label(const std::optional<protocol::ActorKind>& kind) {
    return kind == protocol::ActorKind::agent ? "AI agent" : kind_text(kind);
}

std::string display_value(const cbor::Value& value) {
    if (const std::string* text = value.as_text()) {
        return *text;
    }
    return cbor::diagnostic(value);
}

Json cbor_json(const cbor::Value& value) {
    if (const std::string* text = value.as_text()) {
        return *text;
    }
    if (const auto number = value.as_int64()) {
        return *number;
    }
    if (const auto number = value.as_uint64()) {
        return *number;
    }
    if (const auto flag = value.as_bool()) {
        return *flag;
    }
    if (value.is_null()) {
        return nullptr;
    }
    if (const cbor::Map* map = value.as_map();
        map != nullptr && std::ranges::all_of(*map, [](const cbor::MapEntry& e) {
            return e.key.as_text() != nullptr;
        })) {
        Json out = Json::object();
        for (const cbor::MapEntry& entry : *map) {
            out[*entry.key.as_text()] = cbor_json(entry.value);
        }
        return out;
    }
    if (const cbor::Array* array = value.as_array()) {
        Json out = Json::array();
        for (const cbor::Value& item : *array) {
            out.push_back(cbor_json(item));
        }
        return out;
    }
    return cbor::diagnostic(value);
}

Json provenance_json(const protocol::Provenance& p) {
    Json tools = Json::array();
    for (const protocol::ToolPin& tool : p.tools) {
        tools.push_back({{"name", tool.name}, {"digest", to_hex(tool.digest)}});
    }
    return {{"model", optional_text(p.model)},
            {"model_version", optional_text(p.model_version)},
            {"input_commitment",
             p.input_commitment ? Json(to_hex(*p.input_commitment)) : Json(nullptr)},
            {"tools", std::move(tools)},
            {"script", p.script ? Json(hex_id(*p.script)) : Json(nullptr)}};
}

Json checkpoint_json(const protocol::Checkpoint& c) {
    return {{"ledger_id", hex_id(c.ledger_id)},
            {"tree_hash", crypto::name(c.tree_hash)},
            {"tree_size", c.tree_size},
            {"root", to_hex(c.root.bytes())},
            {"timestamp", iso_time(c.timestamp)}};
}

bool has_attachment_mismatch(const protocol::EvidenceReport& report) {
    return std::ranges::any_of(report.attachments, [](const protocol::AttachmentCheck& a) {
        return a.status == protocol::AttachmentStatus::mismatch;
    });
}

namespace {

/// Open-network witnesses' cosignatures (v0.13), each with the size it saw
/// and its time.
Json network_json(std::span<const protocol::NetworkCosignatureCheck> cosignatures) {
    Json network = Json::array();
    for (const protocol::NetworkCosignatureCheck& n : cosignatures) {
        network.push_back({{"witness", n.witness},
                           {"size", n.size},
                           {"time", iso_time_seconds(n.time)},
                           {"trusted", n.trusted}});
    }
    return network;
}

/// Time-stamp tokens (v0.11), in their order.
Json tokens_json(std::span<const protocol::TimestampCheck> timestamps) {
    Json tokens = Json::array();
    for (const protocol::TimestampCheck& t : timestamps) {
        tokens.push_back({{"checkpoint_size", t.size},
                          {"time", iso_time(t.time)},
                          {"accuracy_ms", t.accuracy},
                          {"authority", t.authority},
                          {"trusted", t.trusted}});
    }
    return tokens;
}

/// The witnesses, each counted once across the bundle, its anchors, and its
/// renewals (v0.21), and the anchors' open-network cosignatures.
Json witnesses_json(const protocol::EvidenceReport& r) {
    return {{"trusted", r.trusted_cosignatures},
            {"untrusted", r.untrusted_cosignatures},
            {"network", network_json(r.network_cosignatures)}};
}

std::string witnesses_text(const protocol::EvidenceReport& r) {
    std::string out =
        std::format("  Witnesses    {} trusted{}\n", r.trusted_cosignatures,
                    r.untrusted_cosignatures == 0
                        ? std::string()
                        : std::format(" ({} more from witnesses you do not trust, not checked)",
                                      r.untrusted_cosignatures));
    for (const protocol::NetworkCosignatureCheck& n : r.network_cosignatures) {
        out += std::format("               {} saw size {} at {} ({}network witness)\n", n.witness,
                           n.size, format_time_seconds(n.time),
                           n.trusted ? "a trusted " : "an untrusted ");
    }
    return out;
}

/// The anchors' time-stamp tokens (v0.11), and when the subject existed by.
Json timestamps_json(const protocol::EvidenceReport& r) {
    const std::optional<protocol::Timestamp> existed_by =
        r.events.empty() ? std::nullopt : r.events.front().existed_by;
    return {{"trusted_authorities", r.trusted_timestamp_authorities},
            {"existed_by", existed_by ? Json(iso_time(*existed_by)) : Json(nullptr)},
            {"tokens", tokens_json(r.timestamps)}};
}

// ---------------------------------------------------------------------------
// Long-term evidence (spec v0.21, section 11.1)
// ---------------------------------------------------------------------------

Json attested_time_json(const std::optional<protocol::AttestedTime>& time) {
    return time ? Json(iso_time_seconds(time->seconds, time->millis)) : Json(nullptr);
}

template <class Number>
Json optional_number(const std::optional<Number>& n) {
    return n ? Json(*n) : Json(nullptr);
}

/// Each renewal, in order: its checkpoint, the log key that signed it, the
/// rotations it carries, and its witnesses and tokens, as the bundle's own.
Json renewals_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const protocol::RenewalReport& n : r.renewals) {
        out.push_back(
            {{"tree_size", n.checkpoint.tree_size},
             {"root", to_hex(n.checkpoint.root.bytes())},
             {"timestamp", iso_time(n.checkpoint.timestamp)},
             {"log_key",
              {{"algorithm", crypto::name(n.log_key.algorithm)}, {"key", to_hex(n.log_key.bytes)}}},
             {"log_key_rotations", n.log_key_rotations},
             {"root_key_rotations", n.root_key_rotations},
             {"witnesses",
              {{"trusted", n.trusted_cosignatures},
               {"untrusted", n.untrusted_cosignatures},
               {"network", network_json(n.network_cosignatures)}}},
             {"timestamps", tokens_json(n.timestamps)}});
    }
    return out;
}

/// The long-term status: the latest covering checkpoint with a
/// post-quantum attestation, and those attestations; or none, and the date
/// to renew before.
Json long_term_json(const protocol::EvidenceReport& r) {
    const protocol::LongTermStatus& s = r.long_term;
    if (!s.post_quantum()) {
        return {{"post_quantum", false},
                {"checkpoint", nullptr},
                {"attested_by", Json::array()},
                {"renew_before", iso_time(protocol::renew_before)}};
    }
    Json attested = Json::array();
    for (const protocol::AttestationReport& a : s.attested_by) {
        attested.push_back({{"kind", protocol::attestation_kind_name(a.kind)},
                            {"by", a.by},
                            {"algorithm", crypto::name(a.algorithm)},
                            {"time", attested_time_json(a.time)}});
    }
    return {{"post_quantum", true},
            {"checkpoint",
             {{"tree_size", s.checkpoint->tree_size},
              {"timestamp", iso_time(s.checkpoint->timestamp)},
              {"renewal", optional_number(s.renewal)}}},
            {"attested_by", std::move(attested)},
            {"renew_before", nullptr}};
}

Json attestation_place_json(const protocol::AttestationReport& a) {
    return {{"kind", protocol::attestation_kind_name(a.kind)},
            {"by", a.by},
            {"checkpoint_size", a.checkpoint_size},
            {"anchor", optional_number(a.anchor)},
            {"renewal", optional_number(a.renewal)}};
}

/// The algorithms distrusted, the attestations set aside, and each
/// signature by a distrusted algorithm with what covers it; null when the
/// verifier distrusts none.
Json distrust_json(const protocol::EvidenceReport& r) {
    if (r.distrust.empty()) {
        return nullptr;
    }
    Json algorithms = Json::array();
    for (const protocol::Distrust& d : r.distrust) {
        algorithms.push_back(
            {{"algorithm", crypto::name(d.algorithm)}, {"after", iso_time(d.after)}});
    }
    Json set_aside = Json::array();
    for (const protocol::SetAsideAttestation& a : r.set_aside) {
        Json item = attestation_place_json(a.attestation);
        item["algorithm"] = crypto::name(a.algorithm);
        set_aside.push_back(std::move(item));
    }
    Json signatures = Json::array();
    for (const protocol::DistrustedSignature& d : r.distrusted) {
        Json covered = attestation_place_json(d.covered_by);
        covered["time"] = attested_time_json(d.covered_by.dated_by);
        signatures.push_back({{"signed", protocol::signed_object_name(d.signed_object)},
                              {"index", d.index ? Json(*d.index) : Json(nullptr)},
                              {"tree_size", d.tree_size ? Json(*d.tree_size) : Json(nullptr)},
                              {"approver", d.approver ? Json(hex_id(*d.approver)) : Json(nullptr)},
                              {"anchor", optional_number(d.anchor)},
                              {"renewal", optional_number(d.renewal)},
                              {"algorithm", crypto::name(d.algorithm)},
                              {"covered_by", std::move(covered)}});
    }
    return {{"algorithms", std::move(algorithms)},
            {"set_aside", std::move(set_aside)},
            {"signatures", std::move(signatures)}};
}

/// The date of a time, YYYY-MM-DD.
std::string date_text(protocol::Timestamp ms) {
    return iso_time(ms).substr(0, 10);
}

/// The report's lines on renewals, the long-term status, and distrusted
/// algorithms (v0.21).
std::string long_term_text(const protocol::EvidenceReport& r) {
    std::string out;
    for (std::size_t i = 0; i < r.renewals.size(); ++i) {
        const protocol::RenewalReport& n = r.renewals[i];
        const auto trusted_tokens = static_cast<std::size_t>(std::ranges::count_if(
            n.timestamps, [](const protocol::TimestampCheck& t) { return t.trusted; }));
        out += std::format("  Renewed      ({}) size {}, signed {} by its {} log key{}\n", i + 1,
                           n.checkpoint.tree_size, format_time(n.checkpoint.timestamp),
                           crypto::name(n.log_key.algorithm),
                           n.log_key_rotations + n.root_key_rotations == 0
                               ? std::string()
                               : std::format(", after {} log key and {} root key rotation(s)",
                                             n.log_key_rotations, n.root_key_rotations));
        out += std::format("               {} trusted witness(es), {} trusted time-stamp(s)\n",
                           n.trusted_cosignatures, trusted_tokens);
    }
    const protocol::LongTermStatus& s = r.long_term;
    if (!s.post_quantum()) {
        out += std::format("  Renew before {}: no post-quantum attestation covers this evidence\n",
                           date_text(protocol::renew_before));
        out += "               (it rests on classical signatures; NIST IR 8547)\n";
    } else {
        std::string by;
        for (const protocol::AttestationReport& a : s.attested_by) {
            const std::string who =
                a.kind == protocol::AttestationKind::witness   ? "witness " + a.by.substr(0, 12)
                : a.kind == protocol::AttestationKind::log_key ? "its log key " + a.by.substr(0, 12)
                : a.kind == protocol::AttestationKind::timestamp ? "time-stamp authority " + a.by
                                                                 : "network witness " + a.by;
            by += (by.empty() ? "" : ", ") + who + " (" + std::string(crypto::name(a.algorithm)) +
                  ")";
        }
        out += std::format("  Post-quantum since {}: {}, size {}\n",
                           format_time(s.checkpoint->timestamp),
                           s.renewal ? std::format("renewal {}", *s.renewal)
                                     : std::string("the bundle's checkpoint"),
                           s.checkpoint->tree_size);
        out += "               attested by " + by + "\n";
    }
    for (const protocol::Distrust& d : r.distrust) {
        const auto count = static_cast<std::size_t>(std::ranges::count(
            r.distrusted, d.algorithm, &protocol::DistrustedSignature::algorithm));
        out += std::format("  Distrusted   {} from {}: {} signature(s), each in a tree attested "
                           "before then\n",
                           crypto::name(d.algorithm), date_text(d.after), count);
    }
    for (const protocol::SetAsideAttestation& a : r.set_aside) {
        out += std::format("               set aside: {} {} (size {}, {}): relied on for nothing\n",
                           protocol::attestation_kind_name(a.attestation.kind),
                           a.attestation.by.substr(0, 24), a.attestation.checkpoint_size,
                           crypto::name(a.algorithm));
    }
    return out;
}

/// The report's time-stamp lines: the trusted authorities' tokens, then
/// when the record or instance existed by. Nothing without tokens.
std::string timestamps_text(const protocol::EvidenceReport& r) {
    if (r.timestamps.empty()) {
        return {};
    }
    const auto untrusted = static_cast<std::size_t>(std::ranges::count_if(
        r.timestamps, [](const protocol::TimestampCheck& t) { return !t.trusted; }));
    std::string out = std::format(
        "  Time-stamps  {} trusted authorit{}{}\n", r.trusted_timestamp_authorities,
        r.trusted_timestamp_authorities == 1 ? "y" : "ies",
        untrusted == 0 ? std::string()
                       : std::format(" ({} more token(s) from authorities you do not trust, not "
                                     "relied on)",
                                     untrusted));
    for (const protocol::TimestampCheck& t : r.timestamps) {
        if (t.trusted) {
            out += std::format("               {} saw checkpoint size {} at {} (+/- {} ms)\n",
                               t.authority, t.size, format_time(t.time), t.accuracy);
        }
    }
    if (!r.events.empty() && r.events.front().existed_by) {
        out += std::format("  Existed by   {}, as a time-stamp authority you trust saw it\n",
                           format_time(*r.events.front().existed_by));
    }
    return out;
}

} // namespace

namespace {

/// A standing for JSON (v0.16): one word.
/// An encoding (v0.22) as the JSON report gives it: {type, scale,
/// currency}, the scale null for a date, the currency null but for money.
Json encoding_json(const protocol::ProvableEncoding& e) {
    using Type = protocol::ProvableEncoding::Type;
    return {{"type", protocol::name(e.type)},
            {"scale", e.type == Type::date ? Json(nullptr) : Json(e.scale)},
            {"currency", e.type == Type::money ? Json(e.currency) : Json(nullptr)}};
}

/// The record's provable values (v0.22, spec section 11.3), in key 8's
/// order: each one's name and encoding.
Json provable_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const protocol::ProvableValue& v : r.provable) {
        out.push_back({{"field", v.name}, {"encoding", encoding_json(v.encoding)}});
    }
    return out;
}

/// Each range proof (v0.22, spec section 11.3), in the bundle's order: its
/// field, its bounds as a claim's JSON gives values (null when absent), the
/// statement in words, its context in hex, its system, and whether it was
/// verified or not checked.
Json range_proofs_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const protocol::RangeProofReport& p : r.range_proofs) {
        out.push_back({{"field", p.field},
                       {"low", p.low ? cbor_json(*p.low) : Json(nullptr)},
                       {"high", p.high ? cbor_json(*p.high) : Json(nullptr)},
                       {"text", p.text},
                       {"context", p.context ? Json(to_hex(*p.context)) : Json(nullptr)},
                       {"system", p.system},
                       {"status", p.verified ? "verified" : "not-checked"}});
    }
    return out;
}

std::string encoding_words(const protocol::ProvableEncoding& e) {
    switch (e.type) {
    case protocol::ProvableEncoding::Type::money:
        return std::format("money, {}, scale {}", e.currency, e.scale);
    case protocol::ProvableEncoding::Type::number:
        return std::format("number, scale {}", e.scale);
    case protocol::ProvableEncoding::Type::date:
        break;
    }
    return "date";
}

/// Provable values and range proofs, for people (v0.22).
std::string ranges_text(const protocol::EvidenceReport& r) {
    std::string out;
    if (!r.provable.empty()) {
        std::string named;
        for (const protocol::ProvableValue& v : r.provable) {
            named += std::format("{}{} ({})", named.empty() ? "" : ", ", v.name,
                                 encoding_words(v.encoding));
        }
        out += "  Provable     " + named + "\n";
        out += "               (the issuer's word that each commitment is its field's value)\n";
    }
    for (const protocol::RangeProofReport& p : r.range_proofs) {
        const std::string context =
            p.context ? ", context " + to_hex(*p.context) : std::string(", no context");
        out += std::format(
            "  Range proof  {}: {}\n", p.text,
            p.verified ? std::format("verified (system {}{})", p.system, context)
                       : std::format("NOT CHECKED (system {}{}): this verifier does not implement "
                                     "the system's arithmetic, so it is relied on for nothing",
                                     p.system, context));
    }
    return out;
}

std::string_view standing_key(protocol::Standing s) {
    return s == protocol::Standing::not_yet ? "not_yet" : protocol::standing_name(s);
}

Json memberships_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const auto& m : r.memberships) {
        const protocol::Membership& p = m.membership;
        out.push_back({{"trust_node", hex_id(m.trust_node)},
                       {"trusted", m.trusted},
                       {"trust_node_name", m.trusted ? Json(m.trust_node_name) : Json(nullptr)},
                       {"membership", hex_id(m.record)},
                       {"registered_at", iso_time(m.registered_at)},
                       {"kind", protocol::member_kind_name(p.kind)},
                       {"name", p.name},
                       {"verified", p.verified},
                       {"registration", optional_text(p.registration)},
                       {"jurisdiction", optional_text(p.jurisdiction)},
                       {"until", p.until ? Json(iso_time(*p.until)) : Json(nullptr)},
                       {"record_time", iso_time(m.record_time)},
                       {"at_record", standing_key(m.at_record)},
                       {"covers_registration", covers_registration(m)},
                       {"checkpoint_time", iso_time(m.checkpoint_time)},
                       {"at_checkpoint", standing_key(m.at_checkpoint)}});
    }
    return out;
}

/// Each membership proof (v0.16): the trust node, named only from the
/// verifier's list; whom it names; where it stood then and at its checkpoint.
std::string memberships_text(const protocol::EvidenceReport& r) {
    std::string out;
    for (const auto& m : r.memberships) {
        const protocol::Membership& p = m.membership;
        out += m.trusted ? std::format("  Member       per {} (trust node {}), which you trust\n",
                                       m.trust_node_name, short_id(m.trust_node))
                         : std::format("  Member       per trust node {}, which you have not "
                                       "chosen: not relied on\n",
                                       short_id(m.trust_node));
        out += std::format("               {}: {}, {}{}{}{}\n", p.name,
                           p.kind == protocol::MemberKind::person ? "a person" : "an organization",
                           p.verified ? "checked by the trust node" : "self-declared",
                           p.registration ? ", registration " + *p.registration : std::string(),
                           p.jurisdiction ? ", " + *p.jurisdiction : std::string(),
                           p.until ? ", until " + format_time(*p.until) : std::string());
        if (covers_registration(m)) {
            out += std::format("               {} when this record was registered\n",
                               protocol::standing_name(m.at_record));
        } else {
            out += "               This proof ends before registration. Standing then is "
                   "unconfirmed.\n";
        }
        out +=
            std::format("               {} at {} (the proof's checkpoint)\n",
                        protocol::standing_name(m.at_checkpoint), format_time(m.checkpoint_time));
    }
    return out;
}

Json presence_json(const std::optional<protocol::PresenceCheck>& presence) {
    if (!presence) {
        return nullptr;
    }
    return {{"method", presence->method == protocol::PresenceMethod::hardware_key ? "hardware-key"
                                                                                  : "webauthn"},
            {"user_verified", presence->user_verified},
            {"origin", presence->origin},
            {"rp_id", presence->rp_id},
            {"label", presence->label ? Json(*presence->label) : Json(nullptr)}};
}

Json scripts_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const protocol::ScriptReport& s : r.scripts) {
        Json files = Json::array();
        for (const protocol::ScriptFile& f : s.script.files) {
            files.push_back({{"path", f.path}, {"size", f.size}, {"digest", to_hex(f.digest)}});
        }
        out.push_back(
            {{"id", hex_id(s.id)},
             {"name", s.script.name},
             {"version", s.script.version},
             {"files", std::move(files)},
             {"deterministic", s.script.deterministic},
             {"runtime", optional_text(s.script.runtime)},
             {"approved_by", actor_json(s.approved_by)},
             {"presence", presence_json(s.presence)},
             {"approved_at", iso_time(s.approved_at)},
             {"withdrawn_at", s.withdrawn_at ? Json(iso_time(*s.withdrawn_at)) : Json(nullptr)}});
    }
    return out;
}

Json sources_json(const protocol::EvidenceReport& r) {
    Json out = Json::array();
    for (const protocol::SourceReport& s : r.sources) {
        const bool known = s.provided;
        out.push_back(
            {{"ledger", hex_id(s.source.ledger)},
             {"record", hex_id(s.source.record)},
             {"local", s.local},
             {"provided", s.provided},
             {"type", known ? Json(s.type) : Json(nullptr)},
             {"organization", optional_text(s.organization)},
             {"trust_node", optional_text(s.trust_node)},
             {"record_time", iso_time(s.record_time)},
             {"at_record", known ? Json(source_status_key(s.at_record)) : Json(nullptr)},
             {"checkpoint_time", known ? Json(iso_time(s.checkpoint_time)) : Json(nullptr)},
             {"at_checkpoint", known ? Json(source_status_key(s.at_checkpoint)) : Json(nullptr)},
             {"changed_at", s.changed_at ? Json(iso_time(*s.changed_at)) : Json(nullptr)},
             {"replaced_by", s.replaced_by ? Json(hex_id(*s.replaced_by)) : Json(nullptr)}});
    }
    return out;
}

/// The scripts its events name and the sources it was made from (v0.18).
std::string provenance_text(const protocol::EvidenceReport& r) {
    std::string out;
    for (const protocol::ScriptReport& s : r.scripts) {
        const auto& p = s.script;
        out += std::format(
            "  Script       {} {} ({} file{}{}{}), approved {}by {} on {}; {}\n", p.name, p.version,
            p.files.size(), p.files.size() == 1 ? "" : "s",
            p.deterministic ? ", deterministic" : "", p.runtime ? ", " + *p.runtime : std::string(),
            s.presence ? "in person " : "", s.approved_by.name, format_time(s.approved_at),
            s.withdrawn_at ? "WITHDRAWN on " + format_time(*s.withdrawn_at)
                           : std::string("still approved"));
    }
    bool stale = false;
    for (const protocol::SourceReport& s : r.sources) {
        if (!s.provided) {
            out += std::format("  Source       record {} of ledger {}: evidence not provided\n",
                               short_id(s.source.record), short_id(s.source.ledger));
            continue;
        }
        std::string where = s.local ? std::string("this ledger")
                                    : std::format("{}'s ledger (id {}){}",
                                                  s.organization.value_or("another organization"),
                                                  short_id(s.source.ledger),
                                                  s.trust_node ? ", per trust node " + *s.trust_node
                                                               : std::string());
        std::string now;
        switch (s.at_checkpoint) {
        case protocol::SourceStatus::live:
            now = "live";
            break;
        case protocol::SourceStatus::revoked:
            now = "REVOKED";
            break;
        case protocol::SourceStatus::replaced:
            now = "REPLACED";
            break;
        case protocol::SourceStatus::not_yet:
            now = "not yet registered";
            break;
        }
        if (s.changed_at) {
            now += " on " + format_time(*s.changed_at);
        }
        if (s.replaced_by) {
            now += " by " + short_id(*s.replaced_by);
        }
        out += std::format("  Source       {} (id {}) on {}: {} when this record was registered; "
                           "{} at {}\n",
                           s.type, short_id(s.source.record), where,
                           protocol::source_status_name(s.at_record), now,
                           format_time(s.checkpoint_time));
        stale = stale || s.at_checkpoint == protocol::SourceStatus::revoked ||
                s.at_checkpoint == protocol::SourceStatus::replaced;
    }
    if (stale) {
        out += "  ! A source was revoked or replaced since this record was registered: the record "
               "stands as it is;\n    whoever relies on it decides what that means.\n";
    }
    return out;
}

Json claim_json(const protocol::EvidenceReport::ClaimReport& c) {
    Json condition = Json::array();
    for (const protocol::ClaimTerm& t : c.claim.condition) {
        condition.push_back(Json::array({t.field, t.op, t.type, cbor_json(t.value)}));
    }
    return {{"source", hex_id(c.claim.source)},
            {"source_type", c.source_type},
            {"source_status", c.source_status},
            {"condition", std::move(condition)},
            {"text", c.text},
            {"holds", c.claim.holds},
            {"as_of", iso_time(c.claim.as_of)},
            {"until", c.claim.until ? Json(iso_time(*c.claim.until)) : Json(nullptr)},
            {"lapsed", c.lapsed},
            {"subject", c.claim.subject ? Json(*c.claim.subject) : Json(nullptr)},
            {"for", c.claim.answers ? Json::array({hex_id(c.claim.answers->first),
                                                   hex_id(c.claim.answers->second)})
                                    : Json(nullptr)}};
}

/// A window in words: "7 days", "12 hours", "30 minutes", or exactly.
std::string window_text(protocol::Timestamp ms) {
    struct Unit {
        protocol::Timestamp size;
        const char* name;
    };
    for (const Unit u : {Unit{86'400'000, "day"}, Unit{3'600'000, "hour"}, Unit{60'000, "minute"},
                         Unit{1000, "second"}}) {
        if (ms % u.size == 0) {
            const protocol::Timestamp n = ms / u.size;
            return std::format("{} {}{}", n, u.name, n == 1 ? "" : "s");
        }
    }
    return std::format("{} ms", ms);
}

/// A rule (v0.20) in words: "2 of 3 named, within 7 days".
std::string rule_summary(const protocol::ApprovalRule& rule) {
    return std::format("{} of {} named, within {}{}", rule.needed, rule.approvers.size(),
                       window_text(rule.within),
                       rule.without_presence ? ", approvals without presence counting" : "");
}

std::string rule_source_text(const protocol::ApprovalRuleReport& rule) {
    switch (rule.source) {
    case protocol::RuleSource::delegation:
        return rule.delegation ? "the delegation " + short_id(*rule.delegation)
                               : std::string("a delegation");
    case protocol::RuleSource::guardians:
        return "the guardians";
    case protocol::RuleSource::new_guardians:
        return "the new guardians";
    }
    return "a rule";
}

/// How an approver proved presence (v0.20), or that it did not.
std::string approval_presence_text(const std::optional<protocol::PresenceCheck>& presence) {
    if (!presence) {
        return "not in person";
    }
    if (presence->method == protocol::PresenceMethod::hardware_key) {
        return "in person: hardware key";
    }
    return presence->user_verified ? "in person: passkey, user verified"
                                   : "present: passkey, user not verified";
}

/// The rules that applied to an event (v0.20), in section 5.1's order:
/// where each comes from, k of its approvers (named), its window, whether
/// approvals without presence count, whether the signer counted, and how
/// many counted, the signer among them.
Json approval_rules_json(const std::vector<protocol::ApprovalRuleReport>& rules) {
    Json out = Json::array();
    for (const protocol::ApprovalRuleReport& r : rules) {
        Json approvers = Json::array();
        for (const protocol::ActorSummary& a : r.approvers) {
            approvers.push_back(actor_json(a));
        }
        out.push_back({{"source", protocol::name(r.source)},
                       {"delegation", r.delegation ? Json(hex_id(*r.delegation)) : Json(nullptr)},
                       {"k", r.rule.needed},
                       {"approvers", std::move(approvers)},
                       {"within_ms", r.rule.within},
                       {"without_presence", r.rule.without_presence},
                       {"signer_counted", r.signer_counted},
                       {"count", r.counted.size()}});
    }
    return out;
}

/// Each approval in its log entry's order: its approver, the time it
/// claims, how presence was proven (null: not in person), and the rules
/// (positions in `rules`) it counted for.
Json approvals_json(const std::vector<protocol::ApprovalReport>& approvals,
                    const std::vector<protocol::ApprovalRuleReport>& rules) {
    Json out = Json::array();
    for (const protocol::ApprovalReport& a : approvals) {
        Json counted_for = Json::array();
        for (std::size_t i = 0; i < rules.size(); ++i) {
            if (std::ranges::contains(rules[i].counted, a.approver.id)) {
                counted_for.push_back(i);
            }
        }
        out.push_back({{"approver", actor_json(a.approver)},
                       {"approved_at", iso_time(a.approved_at)},
                       {"presence", presence_json(a.presence)},
                       {"counted_for", std::move(counted_for)}});
    }
    return out;
}

/// The lines under an event (or a guardian setting) that met approval
/// rules: each rule, then each approval, as the replay checked them.
std::string approvals_text(const std::vector<protocol::ApprovalRuleReport>& rules,
                           const std::vector<protocol::ApprovalReport>& approvals,
                           std::string_view indent) {
    std::string out;
    for (const protocol::ApprovalRuleReport& r : rules) {
        std::string names;
        for (const protocol::ActorSummary& a : r.approvers) {
            names += (names.empty() ? "" : ", ") + a.name;
        }
        out += std::format("{}needs {} by {} ({}): {} counted{}\n", indent, rule_summary(r.rule),
                           rule_source_text(r), names, r.counted.size(),
                           r.signer_counted ? ", the signer among them" : "");
    }
    for (const protocol::ApprovalReport& a : approvals) {
        out += std::format("{}approved by \"{}\" [{}{}; {}] at {} (as claimed)\n", indent,
                           a.approver.name, kind_label(a.approver.kind),
                           a.approver.revoked ? ", since revoked" : "",
                           approval_presence_text(a.presence), format_time(a.approved_at));
    }
    return out;
}

std::string guarded_text(const std::optional<std::vector<protocol::StatementType>>& guarded) {
    if (!guarded) {
        return "every statement the organization signs";
    }
    std::string types;
    for (const protocol::StatementType t : *guarded) {
        types += (types.empty() ? "" : ", ") + std::string(protocol::name(t));
    }
    return "the organization's " + types +
           ", and always its key rotations, guardian settings, and statements about a guardian";
}

/// The guardians in effect at the checkpoint, and every guardian setting
/// the bundle holds (v0.20).
/// A guardian setting's rule (v0.20): k, the window, the guardians, and
/// what they guard (null: every statement the organization signs; a list:
/// the types key 2 lists, those always guarded besides). A removal has
/// none of them.
Json guardian_rule_json(const protocol::GuardianReport& g) {
    if (!g.rule) {
        return {{"k", nullptr},
                {"within_ms", nullptr},
                {"guardians", Json::array()},
                {"guards", nullptr}};
    }
    Json guardians = Json::array();
    for (const protocol::ActorSummary& a : g.guardians) {
        guardians.push_back(actor_json(a));
    }
    Json guards = Json(nullptr);
    if (g.guarded) {
        guards = Json::array();
        for (const protocol::StatementType t : *g.guarded) {
            guards.push_back(protocol::name(t));
        }
    }
    return {{"k", g.rule->needed},
            {"within_ms", g.rule->within},
            {"guardians", std::move(guardians)},
            {"guards", std::move(guards)}};
}

/// The guardians in effect at the checkpoint, or null, and every guardian
/// setting the bundle holds, in log order (v0.20).
Json guardians_json(const protocol::EvidenceReport& r) {
    Json settings = Json::array();
    for (const protocol::GuardianReport& g : r.guardian_settings) {
        Json setting = guardian_rule_json(g);
        setting["index"] = g.index;
        setting["registered_at"] = iso_time(g.registered_at);
        setting["removed"] = !g.rule.has_value();
        setting["rules"] = approval_rules_json(g.approval_rules);
        setting["approvals"] = approvals_json(g.approvals, g.approval_rules);
        settings.push_back(std::move(setting));
    }
    Json in_effect = Json(nullptr);
    if (r.guardians && *r.guardians < r.guardian_settings.size()) {
        const protocol::GuardianReport& g = r.guardian_settings[*r.guardians];
        in_effect = guardian_rule_json(g);
        in_effect["since"] = iso_time(g.registered_at);
        in_effect["index"] = g.index;
    }
    return {{"in_effect", std::move(in_effect)}, {"settings", std::move(settings)}};
}

std::string guardians_text(const protocol::EvidenceReport& r) {
    std::string out;
    if (r.guardians && *r.guardians < r.guardian_settings.size()) {
        const protocol::GuardianReport& g = r.guardian_settings[*r.guardians];
        std::string names;
        for (const protocol::ActorSummary& a : g.guardians) {
            names += (names.empty() ? "" : ", ") + a.name + (a.revoked ? " (since revoked)" : "");
        }
        out += std::format("  Guardians    {} of {} must approve ({}), within {}; they guard {}; "
                           "since {}\n",
                           g.rule->needed, g.guardians.size(), names, window_text(g.rule->within),
                           guarded_text(g.guarded), format_time(g.registered_at));
    } else if (!r.guardian_settings.empty()) {
        out += "  Guardians    none in effect\n";
    }
    for (const protocol::GuardianReport& g : r.guardian_settings) {
        out += std::format("               #{} {}: {}\n", g.index, format_time(g.registered_at),
                           g.rule ? "set " + rule_summary(*g.rule) : std::string("removed them"));
        out += approvals_text(g.approval_rules, g.approvals, "                 ");
    }
    return out;
}

} // namespace

std::string_view source_status_key(protocol::SourceStatus status) {
    return status == protocol::SourceStatus::not_yet ? "not_yet"
                                                     : protocol::source_status_name(status);
}

Json report_json(const protocol::EvidenceReport& r, bool ledger_checked) {
    Json events = Json::array();
    for (const protocol::RecordEvent& e : r.events) {
        Json authority = Json::array();
        for (const protocol::ActorSummary& a : e.authority) {
            authority.push_back(actor_json(a));
        }
        events.push_back(
            {{"index", e.index},
             {"registered_at", iso_time(e.registered_at)},
             {"issued_at", iso_time(e.issued_at)},
             {"type", protocol::name(e.type)},
             {"summary", event_line(e)},
             {"actor", actor_json(e.actor)},
             {"authority", std::move(authority)},
             {"provenance", e.provenance ? provenance_json(*e.provenance) : Json(nullptr)},
             {"presence", presence_json(e.presence)},
             {"detail", e.detail},
             {"new_version", e.new_version ? Json(hex_id(*e.new_version)) : Json(nullptr)},
             {"existed_by", e.existed_by ? Json(iso_time(*e.existed_by)) : Json(nullptr)},
             {"rules", approval_rules_json(e.approval_rules)},
             {"approvals", approvals_json(e.approvals, e.approval_rules)}});
    }
    Json fields = Json::object();
    for (const protocol::RecordField& f : r.disclosed_fields) {
        fields[f.name] = cbor_json(f.value);
    }
    Json attachments = Json::array();
    for (const protocol::AttachmentCheck& a : r.attachments) {
        attachments.push_back({{"name", a.name},
                               {"media_type", a.media_type},
                               {"size", a.size},
                               {"status", attachment_status(a.status)}});
    }
    return {
        {"verified", !has_attachment_mismatch(r)},
        {"ledger",
         {{"id", hex_id(r.ledger_id)},
          {"organization", r.organization},
          {"hash", crypto::name(r.hash)},
          {"id_checked", ledger_checked}}},
        {"checkpoint", checkpoint_json(r.checkpoint)},
        {"keys",
         {{"log_key",
           {{"algorithm", crypto::name(r.log_key.algorithm)}, {"key", to_hex(r.log_key.bytes)}}},
          {"log_key_rotations", r.log_key_rotations},
          {"root_key_rotations", r.root_key_rotations}}},
        {"witnesses", witnesses_json(r)},
        {"timestamps", timestamps_json(r)},
        {"guardians", guardians_json(r)},
        {"memberships", memberships_json(r)},
        {"scripts", scripts_json(r)},
        {"sources", sources_json(r)},
        {"record",
         {{"id", hex_id(r.record)},
          {"type", r.record_type},
          {"state", r.state},
          {"revoked", r.revoked},
          {"metadata", r.metadata ? cbor_json(*r.metadata) : Json(nullptr)},
          {"supersedes", r.supersedes ? Json(hex_id(*r.supersedes)) : Json(nullptr)},
          {"superseded_by", r.superseded_by ? Json(hex_id(*r.superseded_by)) : Json(nullptr)},
          {"claim", r.claim ? claim_json(*r.claim) : Json(nullptr)}}},
        {"events", std::move(events)},
        {"disclosed_fields", std::move(fields)},
        {"attachments", std::move(attachments)},
        {"renewals", renewals_json(r)},
        {"long_term", long_term_json(r)},
        {"distrust", distrust_json(r)},
        {"provable", provable_json(r)},
        {"range_proofs", range_proofs_json(r)},
        {"complete", r.complete},
        {"state_commitment",
         r.state_commitment ? Json{{"index", r.state_commitment->tree_size},
                                   {"state_root", to_hex(r.state_commitment->state_root.bytes())},
                                   {"timestamp", iso_time(r.state_commitment->timestamp)}}
                            : Json(nullptr)},
        {"limits", r.complete ? Json(nullptr)
                              : Json("The checkpoint does not end with a state commitment, so "
                                     "the bundle cannot prove that "
                                     "nothing, such as a later revocation, was left out.")}};
}

std::string report_text(const protocol::EvidenceReport& r, bool ledger_checked) {
    std::string out;
    auto line = [&out](const std::string& text) {
        out += text + "\n";
    };
    line("Kanhe evidence report\n");
    line(std::format("  Ledger       {} (id {}, {})", r.organization, short_id(r.ledger_id),
                     crypto::name(r.hash)));
    if (!ledger_checked) {
        line("               ! not compared with an expected ledger id");
    }
    line(std::format("  Checkpoint   size {}, signed {} by the ledger's log key",
                     r.checkpoint.tree_size, format_time(r.checkpoint.timestamp)));
    if (r.log_key_rotations + r.root_key_rotations > 0) {
        line(std::format("  Keys         log key rotated {} time(s), root key {} time(s); every "
                         "rotation checked",
                         r.log_key_rotations, r.root_key_rotations));
    }
    out += witnesses_text(r);
    out += timestamps_text(r);
    out += long_term_text(r);
    out += guardians_text(r);
    out += memberships_text(r);
    line(std::format("  Record       {} (id {})", r.record_type, short_id(r.record)));
    line(std::format("  State        {}{}", r.state, r.revoked ? " - REVOKED" : ""));
    if (r.superseded_by) {
        line(std::format("  Superseded   by a newer version, id {} (verify it to see whether it "
                         "is the latest)",
                         short_id(*r.superseded_by)));
    }
    if (r.supersedes) {
        line(std::format("  Supersedes   the earlier version, id {}", short_id(*r.supersedes)));
    }
    if (r.claim) {
        // A claim (v0.14) in words, and its source's status.
        const auto& c = *r.claim;
        line(std::format("  Claim        {}: {}", c.claim.holds ? "holds" : "does NOT hold",
                         c.text));
        if (c.claim.subject) {
            line(std::format("  Subject      {}", *c.claim.subject));
        }
        line(std::format("  As of        {}{}", format_time(c.claim.as_of),
                         c.claim.until ? std::format(", until {}{}", format_time(*c.claim.until),
                                                     c.lapsed ? " - LAPSED" : "")
                                       : std::string()));
        if (c.claim.answers) {
            // The access request it answers (v0.15).
            line(std::format("  Answers      the access request {} of ledger {}",
                             short_id(c.claim.answers->second), short_id(c.claim.answers->first)));
        }
        line(std::format("  Source       {} (id {}), {}", c.source_type, short_id(c.claim.source),
                         c.source_status == "live"      ? "live"
                         : c.source_status == "revoked" ? "REVOKED since"
                                                        : "REPLACED since"));
    } else if (r.metadata) {
        for (const cbor::MapEntry& m : *r.metadata->as_map()) {
            line(std::format("  Metadata     {} = {}", display_value(m.key),
                             display_value(m.value)));
        }
    }
    out += provenance_text(r);
    out += ranges_text(r);
    line("\n  History");
    for (const protocol::RecordEvent& event : r.events) {
        line(std::format("    #{:<4} {}  {}", event.index, format_time(event.registered_at),
                         event_line(event)));
        if (event.provenance && event.provenance->script) {
            const auto script = std::ranges::find(r.scripts, *event.provenance->script,
                                                  &protocol::ScriptReport::id);
            line(script != r.scripts.end()
                     ? std::format("           by the script {} {}", script->script.name,
                                   script->script.version)
                     : std::format("           by the script {}",
                                   short_id(*event.provenance->script)));
        }
        if (!event.authority.empty()) {
            std::string chain;
            for (const protocol::ActorSummary& link : event.authority) {
                chain += (chain.empty() ? "" : " <- ") + link.name;
            }
            line("           authorized by " + chain);
        }
        out += approvals_text(event.approval_rules, event.approvals, "           ");
    }
    if (!r.disclosed_fields.empty()) {
        line("\n  Disclosed fields (each proven against the record's commitment)");
        for (const protocol::RecordField& f : r.disclosed_fields) {
            line(std::format("    {} = {}", f.name, display_value(f.value)));
        }
    }
    if (!r.attachments.empty()) {
        line("\n  Attachments");
        for (const protocol::AttachmentCheck& a : r.attachments) {
            const char* status = a.status == protocol::AttachmentStatus::verified ? "matches"
                                 : a.status == protocol::AttachmentStatus::mismatch
                                     ? "DOES NOT MATCH"
                                     : "not checked (attachment content not provided)";
            line(std::format("    {} ({}, {} bytes): {}", a.name, a.media_type, a.size, status));
        }
    }
    line("\n  Verified: every statement above is signed, authorized under the ledger's rules,");
    line("  and included in the checkpointed log.");
    if (r.complete) {
        line("  Complete: the record's whole history, and that of everyone involved, is proven");
        line("  against the state commitment in the ledger's log. Nothing, such as a revocation, "
             "was");
        line("  left out. (The commitment is part of the witnessed log, so a false one would be "
             "there");
        line("  for good; replaying the log checks it.)");
    } else {
        line("  Not provable from this bundle: that nothing, such as a revocation, was left out");
        line("  (its checkpoint does not end with a state commitment).");
    }
    return out;
}

// ---------------------------------------------------------------------------
// Parties
// ---------------------------------------------------------------------------

namespace {

/// Party ledgers by id, named as their consents' evidence declares them.
using PartyNames = std::map<std::string, std::string>;

Json party_json(const PartyNames& names, const std::optional<protocol::Id>& id) {
    if (!id) {
        return nullptr;
    }
    const auto name = names.find(hex_id(*id));
    return {{"ledger_id", hex_id(*id)},
            {"organization", name == names.end() ? Json(nullptr) : Json(name->second)}};
}

std::string party_text(const PartyNames& names, const protocol::Id& id) {
    const auto name = names.find(hex_id(id));
    return name == names.end() ? "ledger " + short_id(id)
                               : name->second + " (ledger " + short_id(id) + ")";
}

/// How a consent was given: by a person present, or by a key alone.
std::string presence_text(const protocol::RecordEvent& e) {
    if (!e.actor.kind) {
        return "the organization's own key";
    }
    if (e.actor.kind != protocol::ActorKind::person) {
        return "a machine: " + kind_label(e.actor.kind);
    }
    if (!e.presence) {
        return "a person's key, presence not proven";
    }
    return e.presence->method == protocol::PresenceMethod::hardware_key
               ? "a person, present: hardware key"
               : (e.presence->user_verified ? "a person, present: passkey, user verified"
                                            : "a person, present: passkey");
}

} // namespace

// ---------------------------------------------------------------------------
// Contracts
// ---------------------------------------------------------------------------

namespace {

/// Long values (arguments and states may be 64 KiB) shortened for a terminal.
std::string shortened(std::string text) {
    constexpr std::size_t limit = 240;
    if (text.size() <= limit) {
        return text;
    }
    const std::size_t size = text.size();
    text.resize(limit);
    // Never cut a UTF-8 sequence in two.
    while (!text.empty() && (static_cast<unsigned char>(text.back()) & 0xc0U) == 0x80U) {
        text.pop_back();
    }
    if (!text.empty() && static_cast<unsigned char>(text.back()) >= 0xc0U) {
        text.pop_back();
    }
    return std::format("{}... ({} characters)", text, size);
}

std::string encoded_hex(const cbor::Value& value) {
    auto encoded = cbor::encode(value);
    return encoded ? to_hex(*encoded) : std::string();
}

std::string encoded_hex(const cbor::Encoded& value) {
    return to_hex(value.bytes());
}

/// Party ledgers by id: the home, and each ledger that consented, as their
/// own evidence declares them.
PartyNames contract_party_names(const protocol::ContractReport& r) {
    PartyNames names;
    names[hex_id(r.instance.ledger_id)] = r.instance.organization;
    for (const protocol::ContractStep& step : r.steps) {
        for (const protocol::ContractConsentCheck& c : step.consents) {
            names[hex_id(c.ref.ledger)] = c.report.organization;
        }
    }
    return names;
}

Json parties_json(const PartyNames& names, const protocol::Parties& parties) {
    Json out = Json::object();
    for (const auto& [role, ledger] : parties) {
        out[role] = party_json(names, ledger);
    }
    return out;
}

std::string parties_text(const PartyNames& names, const protocol::Parties& parties) {
    std::string out;
    for (const auto& [role, ledger] : parties) {
        out += (out.empty() ? "" : ", ") + role + ": " + party_text(names, ledger);
    }
    return out.empty() ? "none" : out;
}

/// Who signed a consent's registration, for people: a person present, a key
/// alone, or a machine (with an AI agent's model and accountable person).
std::string signer_text(const protocol::RecordEvent& e) {
    std::string out = presence_text(e);
    if (e.actor.kind == protocol::ActorKind::agent) {
        if (e.provenance && e.provenance->model) {
            out += "; model " + *e.provenance->model;
        }
        if (e.actor.responsible) {
            out += "; responsible: " + *e.actor.responsible;
        }
    }
    return out;
}

/// A duration for people: "1 d 0 h 3 min", "2 h 5 min", "4 min 10 s", "350 ms".
std::string duration_text(protocol::Timestamp ms) {
    const protocol::Timestamp s = ms / 1000;
    const protocol::Timestamp m = s / 60;
    const protocol::Timestamp h = m / 60;
    const protocol::Timestamp d = h / 24;
    if (d > 0) {
        return std::format("{} d {} h {} min", d, h % 24, m % 60);
    }
    if (h > 0) {
        return std::format("{} h {} min", h, m % 60);
    }
    if (m > 0) {
        return std::format("{} min {} s", m, s % 60);
    }
    return s > 0 ? std::format("{} s", s) : std::format("{} ms", ms);
}

/// A request's status (v0.8): "open", or its answer's.
std::string request_status(const protocol::RequestReport& r) {
    return r.status ? std::string(protocol::name(*r.status)) : std::string("open");
}

/// A request (v0.8), as the call that made it, or the instance, shows it.
Json request_json(const protocol::RequestReport& r) {
    return {{"id", hex_id(r.id)},
            {"call", r.call},
            {"position", r.position},
            {"kind", r.kind},
            {"params", cbor::diagnostic(r.params)},
            {"params_cbor", encoded_hex(r.params)},
            {"deadline", iso_time(r.deadline)},
            {"reply", r.reply},
            {"asked_at", iso_time(r.asked_at)},
            {"status", request_status(r)},
            {"answered_by", r.answered_by ? Json(*r.answered_by) : Json(nullptr)},
            {"answered_at", r.answered_by ? Json(iso_time(r.answered_at)) : Json(nullptr)},
            {"late_by_ms", r.late_by},
            {"overdue", r.overdue}};
}

/// What a call made of its instance; `children`, the ids of the instances
/// it created (v0.7), in order; `request_ids`, those of the requests it made
/// (v0.8).
Json outcome_json(const PartyNames& names, const protocol::ContractAccept& a,
                  std::span<const protocol::Id> children_ids,
                  std::span<const protocol::Id> request_ids) {
    Json events = Json::array();
    for (const protocol::ContractEvent& e : a.events) {
        events.push_back({{"name", e.name}, {"data", cbor::diagnostic(e.data)}});
    }
    Json out{{"status", optional_text(a.status)},
             {"parties", a.parties ? parties_json(names, *a.parties) : Json(nullptr)},
             {"events", std::move(events)},
             {"final", a.final},
             {"state", cbor::diagnostic(a.state)}};
    // Children (v0.7), only where a call created some.
    if (!a.children.empty()) {
        Json children = Json::array();
        for (std::size_t n = 0; n < a.children.size(); ++n) {
            const protocol::ContractChild& c = a.children[n];
            children.push_back(
                {{"position", n},
                 {"id", n < children_ids.size() ? Json(hex_id(children_ids[n])) : Json(nullptr)},
                 {"status", optional_text(c.status)},
                 {"parties", parties_json(names, c.parties)},
                 {"state", cbor::diagnostic(c.state)}});
        }
        out["children"] = std::move(children);
    }
    // Requests (v0.8), only where a call made some.
    if (!a.requests.empty()) {
        Json requests = Json::array();
        for (std::size_t n = 0; n < a.requests.size(); ++n) {
            const protocol::ContractRequest& r = a.requests[n];
            requests.push_back(
                {{"position", n},
                 {"id", n < request_ids.size() ? Json(hex_id(request_ids[n])) : Json(nullptr)},
                 {"kind", r.kind},
                 {"params", cbor::diagnostic(r.params)},
                 {"params_cbor", encoded_hex(r.params)},
                 {"deadline", iso_time(r.deadline)},
                 {"reply", r.reply}});
        }
        out["requests"] = std::move(requests);
    }
    return out;
}

/// The answer a call gives (v0.8), and the request it answers.
Json answer_json(const protocol::RecordEvent& event) {
    if (!event.contract_call || !event.contract_call->answer) {
        return nullptr;
    }
    const protocol::ContractAnswer& a = *event.contract_call->answer;
    Json out{{"request", hex_id(a.request)}, {"status", std::string(protocol::name(a.status))}};
    if (event.answered) {
        const protocol::RequestReport& r = *event.answered;
        out["kind"] = r.kind;
        out["asked_by"] = r.call;
        out["deadline"] = iso_time(r.deadline);
        out["late"] = r.late_by > 0;
        out["late_by_ms"] = r.late_by;
    }
    return out;
}

std::string outcome_text(const PartyNames& names, const protocol::ContractAccept& a,
                         std::span<const protocol::Id> children_ids) {
    std::string out = a.status ? "status " + *a.status : std::string("no status");
    if (a.parties) {
        out += "; parties " + parties_text(names, *a.parties);
    }
    for (const protocol::ContractEvent& e : a.events) {
        out += "; event " + e.name + " " + shortened(cbor::diagnostic(e.data));
    }
    if (a.final) {
        out += "; final";
    }
    for (std::size_t n = 0; n < a.children.size(); ++n) {
        const protocol::ContractChild& c = a.children[n];
        out += std::format(
            "; part {}{}: {}{}", n,
            n < children_ids.size() ? " " + short_id(children_ids[n]) : std::string(),
            c.status.value_or("(no status)"),
            c.parties.empty() ? std::string() : " (" + parties_text(names, c.parties) + ")");
    }
    return out;
}

Json consent_json(const protocol::ContractConsentCheck& c) {
    const protocol::RecordEvent* given =
        c.report.events.empty() ? nullptr : &c.report.events.front();
    Json authority = Json::array();
    if (given != nullptr) {
        for (const protocol::ActorSummary& link : given->authority) {
            authority.push_back(link.name);
        }
    }
    return {
        {"ledger_id", hex_id(c.ref.ledger)},
        {"organization", c.report.organization},
        {"hash", crypto::name(c.report.hash)},
        {"record", hex_id(c.ref.record)},
        {"signer", given != nullptr ? actor_json(given->actor) : Json(nullptr)},
        {"authority", std::move(authority)},
        {"presence", given != nullptr ? Json(presence_text(*given)) : Json(nullptr)},
        {"provenance", given != nullptr && given->provenance ? provenance_json(*given->provenance)
                                                             : Json(nullptr)},
        {"given_at", given != nullptr ? Json(iso_time(given->registered_at)) : Json(nullptr)},
        {"until", iso_time(c.consent.until)},
        {"reference", optional_text(c.consent.reference)},
        {"witnesses", witnesses_json(c.report)},
        {"rules", given != nullptr ? approval_rules_json(given->approval_rules) : Json::array()},
        {"approvals", given != nullptr ? approvals_json(given->approvals, given->approval_rules)
                                       : Json::array()}};
}

} // namespace

Json contract_report_json(const protocol::ContractReport& r, bool ledger_checked) {
    const protocol::EvidenceReport& e = r.instance;
    const protocol::InstanceReport& i = *e.instance;
    const PartyNames names = contract_party_names(r);
    Json calls = Json::array();
    for (const protocol::ContractStep& step : r.steps) {
        const protocol::RecordEvent& event = e.events[step.event];
        const protocol::ContractCallBody& call = *event.contract_call;
        Json authority = Json::array();
        for (const protocol::ActorSummary& a : event.authority) {
            authority.push_back(actor_json(a));
        }
        Json consents = Json::array();
        for (const protocol::ContractConsentCheck& c : step.consents) {
            consents.push_back(consent_json(c));
        }
        calls.push_back(
            {{"index", event.index},
             {"registered_at", iso_time(event.registered_at)},
             {"function", call.function},
             {"creates", !call.instance.has_value()},
             {"arguments", cbor::diagnostic(call.arguments)},
             {"arguments_cbor", encoded_hex(call.arguments)},
             {"reference", optional_text(call.reference)},
             {"summary", event_line(event)},
             {"called_by", actor_json(event.actor)},
             {"authority", std::move(authority)},
             {"presence", event.presence ? Json(presence_text(event)) : Json(nullptr)},
             {"provenance", event.provenance ? provenance_json(*event.provenance) : Json(nullptr)},
             {"outcome", event.outcome
                             ? outcome_json(names, *event.outcome, event.children, event.requests)
                             : Json(nullptr)},
             {"answer", answer_json(event)},
             {"consents", std::move(consents)},
             {"rules", approval_rules_json(event.approval_rules)},
             {"approvals", approvals_json(event.approvals, event.approval_rules)}});
    }
    // Requests (v0.8): the instance's own, as of the checkpoint, and which are
    // open, and overdue at the checkpoint's time.
    Json requests = Json::array();
    Json open = Json::array();
    Json overdue = Json::array();
    for (const protocol::RequestReport& request : i.requests) {
        requests.push_back(request_json(request));
        if (!request.status) {
            open.push_back(hex_id(request.id));
        }
        if (request.overdue) {
            overdue.push_back(hex_id(request.id));
        }
    }
    Json out{{"verified", true},
             {"instance",
              {{"id", hex_id(e.record)},
               {"status", optional_text(i.status)},
               {"parties", parties_json(names, i.parties)},
               {"final", i.final},
               {"head", i.head},
               {"state", cbor::diagnostic(i.state)},
               {"state_cbor", encoded_hex(i.state)},
               {"contract",
                {{"id", hex_id(i.contract)},
                 {"name", optional_text(i.contract_name)},
                 {"language", i.language},
                 {"compiler", i.compiler},
                 {"retired", i.contract_retired}}},
               {"requests", std::move(requests)},
               {"open_requests", std::move(open)},
               {"overdue_requests", std::move(overdue)}}},
             {"home",
              {{"id", hex_id(e.ledger_id)},
               {"organization", e.organization},
               {"hash", crypto::name(e.hash)},
               {"id_checked", ledger_checked}}},
             {"checkpoint", checkpoint_json(e.checkpoint)},
             {"witnesses", witnesses_json(e)},
             {"timestamps", timestamps_json(e)},
             {"calls", std::move(calls)},
             {"complete", e.complete},
             {"report", report_json(e, ledger_checked)}};
    // A child (v0.7): its place, and its ancestors, oldest first, each with
    // its calls (log indices) up to the one that created the next generation.
    // Its ancestors' calls are among the calls above.
    if (i.parent) {
        Json ancestors = Json::array();
        for (const protocol::AncestorReport& a : i.ancestors) {
            Json ancestor_calls = Json::array();
            for (const std::size_t n : a.events) {
                ancestor_calls.push_back(e.events[n].index);
            }
            ancestors.push_back({{"id", hex_id(a.id)},
                                 {"depth", a.depth},
                                 {"parent", a.parent ? Json(hex_id(*a.parent)) : Json(nullptr)},
                                 {"position", a.position},
                                 {"created_by", a.created_by},
                                 {"until", a.until},
                                 {"calls", std::move(ancestor_calls)}});
        }
        Json& instance = out["instance"];
        instance["parent"] = hex_id(*i.parent);
        instance["position"] = i.position;
        instance["depth"] = i.depth;
        instance["created_by"] = i.created_by;
        instance["ancestors"] = std::move(ancestors);
    }
    return out;
}

std::string contract_report_text(const protocol::ContractReport& r, bool ledger_checked) {
    const protocol::EvidenceReport& e = r.instance;
    const protocol::InstanceReport& i = *e.instance;
    const PartyNames names = contract_party_names(r);
    std::string out;
    auto line = [&out](const std::string& text) {
        out += text + "\n";
    };
    line("Kanhe contract report\n");
    line(std::format("  Instance     {} of contract {}(id {})", short_id(e.record),
                     i.contract_name ? "\"" + *i.contract_name + "\" " : std::string(),
                     short_id(i.contract)));
    if (i.parent) {
        line(std::format("  Part of      {}: part {} of its call #{}, depth {}",
                         short_id(*i.parent), i.position, i.created_by, i.depth));
    }
    line(std::format("  Contract     {}, compiled with {}{}", i.language, i.compiler,
                     i.contract_retired ? "; retired: it creates no more instances" : ""));
    line(std::format("  Home         {} (ledger {}, {})", e.organization, short_id(e.ledger_id),
                     crypto::name(e.hash)));
    if (!ledger_checked) {
        line("               ! not compared with an expected ledger id");
    }
    // A final instance still takes answers to its open requests (v0.8).
    line(std::format("  Status       {}{}", i.status.value_or("(none)"),
                     !i.final                    ? ""
                     : i.open_requests().empty() ? " - FINAL: it takes no more calls"
                                                 : " - FINAL: it takes only answers to its open "
                                                   "requests"));
    if (i.parties.empty()) {
        line("  Parties      none");
    }
    bool first = true;
    for (const auto& [role, ledger] : i.parties) {
        line(std::format("  {}{}: {}", first ? "Parties      " : "             ", role,
                         party_text(names, ledger)));
        first = false;
    }
    line("  State        " + shortened(cbor::diagnostic(i.state)));
    line(std::format("  Checkpoint   size {}, signed {} by the home's log key",
                     e.checkpoint.tree_size, format_time(e.checkpoint.timestamp)));
    out += witnesses_text(e);
    out += timestamps_text(e);
    out += long_term_text(e);
    out += guardians_text(e);
    out += memberships_text(e);
    auto call_lines = [&](const protocol::ContractStep& step) {
        const protocol::RecordEvent& event = e.events[step.event];
        const protocol::ContractCallBody& call = *event.contract_call;
        line(std::format("    #{:<4} {}  {}", event.index, format_time(event.registered_at),
                         event_line(event)));
        if (!event.authority.empty()) {
            std::string chain;
            for (const protocol::ActorSummary& link : event.authority) {
                chain += (chain.empty() ? "" : " <- ") + link.name;
            }
            line("           authorized by " + chain);
        }
        line("           arguments  " + shortened(cbor::diagnostic(call.arguments)));
        if (call.reference) {
            line("           reference  " + *call.reference);
        }
        out += approvals_text(event.approval_rules, event.approvals, "           ");
        if (event.outcome) {
            line("           outcome    " + outcome_text(names, *event.outcome, event.children));
            // Requests it made (v0.8), each with its id.
            for (std::size_t n = 0; n < event.outcome->requests.size(); ++n) {
                const protocol::ContractRequest& made = event.outcome->requests[n];
                line(std::format("           {} {} {}: {}, due {}, reply {}; params {}",
                                 n == 0 ? "requests  " : "          ", n,
                                 n < event.requests.size() ? short_id(event.requests[n]) : "?",
                                 made.kind, format_time(made.deadline), made.reply,
                                 shortened(cbor::diagnostic(made.params))));
            }
        }
        // The answer it gives (v0.8): who gave it is the call's signer, above.
        if (call.answer) {
            std::string what = std::format("{}: {}", short_id(call.answer->request),
                                           protocol::name(call.answer->status));
            if (event.answered) {
                const protocol::RequestReport& answered = *event.answered;
                what =
                    std::format("{} ({}, asked by #{}): {}", short_id(answered.id), answered.kind,
                                answered.call, protocol::name(call.answer->status));
                what += answered.late_by > 0 ? ", LATE by " + duration_text(answered.late_by)
                                             : std::string(", on time");
            }
            line("           answers    " + what);
        }
        for (const protocol::ContractConsentCheck& c : step.consents) {
            const protocol::RecordEvent* given =
                c.report.events.empty() ? nullptr : &c.report.events.front();
            const std::string who =
                given != nullptr ? "\"" + given->actor.name + "\" (" + signer_text(*given) + ")"
                                 : "?";
            line(std::format("           consent of {} ({}): given by {}{}", c.report.organization,
                             crypto::name(c.report.hash), who,
                             c.consent.reference ? ", ref. " + *c.consent.reference
                                                 : std::string()));
        }
    };
    if (!i.parent) {
        line("\n  Calls");
        for (const protocol::ContractStep& step : r.steps) {
            call_lines(step);
        }
    } else {
        // A child (v0.7): its ancestors first, each with its calls up to the
        // one that created the next generation; then its own.
        line("\n  Ancestors    oldest first, each up to its call that created the next generation");
        for (const protocol::AncestorReport& a : i.ancestors) {
            line(std::format("    Instance {}, depth {}{}", short_id(a.id), a.depth,
                             a.parent
                                 ? std::format(", part {} of #{} (above)", a.position, a.created_by)
                                 : std::string()));
            // The call that created it is its parent's, shown above.
            for (const protocol::ContractStep& step : r.steps) {
                if (std::ranges::contains(a.events, step.event) &&
                    (!a.parent || e.events[step.event].index != a.created_by)) {
                    call_lines(step);
                }
            }
        }
        line(std::format("\n  Calls        its own, after the call that created it (#{}, above)",
                         i.created_by));
        bool any = false;
        for (const protocol::ContractStep& step : r.steps) {
            if (step.event > i.first_own_event) {
                call_lines(step);
                any = true;
            }
        }
        if (!any) {
            line("    none yet");
        }
    }
    // Requests (v0.8): the instance's own, open ones listed with whether the
    // checkpoint's time has reached their deadlines.
    if (!i.requests.empty()) {
        const auto open = i.open_requests();
        const auto overdue = i.overdue_requests();
        line(std::format("\n  Requests     {} made by its calls, {} answered, {} open{}",
                         i.requests.size(), i.requests.size() - open.size(), open.size(),
                         overdue.empty()
                             ? std::string()
                             : std::format(", {} OVERDUE at the checkpoint", overdue.size())));
        for (const std::size_t n : open) {
            const protocol::RequestReport& request = i.requests[n];
            line(std::format("    {} {}, asked by #{}, due {}{}", short_id(request.id),
                             request.kind, request.call, format_time(request.deadline),
                             request.overdue ? " - OVERDUE" : ""));
        }
    }
    if (i.parent) {
        bool asked = false;
        for (const protocol::RecordEvent& event : e.events) {
            asked = asked || (!event.requests.empty() && event.index <= i.created_by);
        }
        if (asked) {
            line(
                "  Its ancestors' requests are shown with their calls: whether they were answered");
            line("  later is not in this evidence.");
        }
    }
    line("\n  Verified: the instance's complete history is proven against its home's state");
    line("  commitment, and its contract was run again on every call, reaching the state");
    line("  above; each consent is verified on the consenting party's own ledger. Party names");
    line("  are as their own ledgers declare them; ledger ids are what bind them.");
    if (!i.requests.empty()) {
        line("  Its requests and answers are derived from those calls, so none is left out.");
    }
    if (i.parent) {
        line("  Its ancestors' calls up to each one that created the next generation were run");
        line("  again too, consents and all: the instance is the part those calls created.");
    }
    return out;
}

} // namespace kanhe::verifier
