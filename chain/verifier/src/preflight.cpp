// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <array>
#include <format>
#include <set>
#include <utility>

#include <kanhe/core/protocol/network.hpp>
#include <kanhe/verifier/jcs.hpp>
#include <kanhe/verifier/preflight.hpp>

namespace kanhe::verifier {

namespace {

constexpr std::string_view policy_format = "kanhe.trust-policy/1";

bool valid_name(const Json& value) {
    if (!value.is_string()) {
        return false;
    }
    const auto& name = value.get_ref<const std::string&>();
    return !name.empty() && name.size() <= 256 &&
           std::ranges::none_of(name, [](unsigned char c) { return c < 32 || c == 127; });
}

Result<protocol::Id> ledger_id(std::string_view text) {
    const auto bytes = from_hex(text);
    if (!bytes || text.size() != 64) {
        return fail(Errc::malformed, "a policy ledger id must have 64 hex digits");
    }
    return protocol::to_id(*bytes);
}

Json criteria(const Requirements& r) {
    return {{"min_witnesses", r.min_witnesses},
            {"min_timestamps", r.min_timestamps},
            {"require_membership", r.require_membership},
            {"require_current", r.require_current},
            {"require_attachments", r.require_attachments}};
}

} // namespace

Result<Json> policy_json(const Requirements& r, const protocol::VerifyOptions& options,
                         std::span<const std::string> distrust) {
    Json out = criteria(r);
    out["format"] = policy_format;
    out["name"] = r.name;
    out["revoked"] = false;
    out["ledger_id"] =
        options.expected_ledger ? Json(to_hex(options.expected_ledger->bytes())) : Json(nullptr);
    out["witnesses"] = Json::array();
    for (const auto& key : options.trusted_witnesses) {
        const auto bytes = cbor::encode(protocol::encode_public_key(key));
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        out["witnesses"].push_back(to_hex(*bytes));
    }
    out["network_witnesses"] = Json::array();
    for (const auto& key : options.trusted_network_witnesses) {
        out["network_witnesses"].push_back(protocol::network::verifier_key_text(key));
    }
    out["timestamp_roots"] = Json::array();
    for (const auto& der : options.trusted_timestamp_roots) {
        out["timestamp_roots"].push_back(to_hex(der));
    }
    out["trust_nodes"] = Json::object();
    for (const auto& node : options.trust_nodes) {
        out["trust_nodes"][to_hex(node.ledger.bytes())] = node.name;
    }
    out["distrust"] = std::vector<std::string>(distrust.begin(), distrust.end());
    return out;
}

Result<TrustPolicy> read_policy(const crypto::Provider& provider, ByteView bytes,
                                CertificateReader certificates) {
    if (bytes.empty() || bytes.size() > max_policy_bytes) {
        return fail(Errc::limit_exceeded, "a trust policy must be 1 byte to 1 MiB");
    }
    const auto parsed =
        parse_i_json(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!parsed) {
        return std::unexpected(parsed.error());
    }
    const Json& p = *parsed;
    // Refuse an unknown or omitted setting rather than silently using a
    // weaker default. An older reader must not accept a newer policy.
    constexpr std::array names{"format",          "name",
                               "revoked",         "ledger_id",
                               "witnesses",       "network_witnesses",
                               "timestamp_roots", "trust_nodes",
                               "distrust",        "min_witnesses",
                               "min_timestamps",  "require_membership",
                               "require_current", "require_attachments"};
    if (!p.is_object() || p.size() != names.size() ||
        !std::ranges::all_of(names, [&](const char* name) { return p.contains(name); }) ||
        p["format"] != policy_format || !valid_name(p["name"]) || !p["revoked"].is_boolean() ||
        !p["require_membership"].is_boolean() || !p["require_current"].is_boolean() ||
        !p["require_attachments"].is_boolean() || !p["trust_nodes"].is_object() ||
        p["trust_nodes"].size() > 256 ||
        !(p["ledger_id"].is_null() || p["ledger_id"].is_string())) {
        return fail(Errc::malformed, "unknown, missing or invalid trust policy settings");
    }
    for (const char* field : {"min_witnesses", "min_timestamps"}) {
        // JSON -0 is integer zero. Parsers can represent it with either sign.
        const auto& count = p[field];
        if (!count.is_number_integer() || count < 0 ||
            count.get<std::uint64_t>() > static_cast<std::uint64_t>(max_json_integer)) {
            return fail(Errc::malformed, "policy thresholds must be non-negative safe integers");
        }
    }
    for (const char* field : {"witnesses", "network_witnesses", "timestamp_roots", "distrust"}) {
        const auto& values = p[field];
        if (!values.is_array() || values.size() > 256 ||
            !std::ranges::all_of(values, [](const Json& value) { return value.is_string(); })) {
            return fail(Errc::malformed, "a policy list must hold at most 256 strings");
        }
    }
    TrustPolicy result;
    auto& r = result.requirements;
    auto& options = result.options;
    r.name = p["name"].get<std::string>();
    r.min_witnesses = p["min_witnesses"].get<std::uint64_t>();
    r.min_timestamps = p["min_timestamps"].get<std::uint64_t>();
    r.require_membership = p["require_membership"].get<bool>();
    r.require_current = p["require_current"].get<bool>();
    r.require_attachments = p["require_attachments"].get<bool>();
    result.revoked = p["revoked"].get<bool>();
    if (!p["ledger_id"].is_null()) {
        const auto id = ledger_id(p["ledger_id"].get_ref<const std::string&>());
        if (!id) {
            return std::unexpected(id.error());
        }
        options.expected_ledger = *id;
    }
    std::set<std::string> seen;
    for (const auto& [hex, name] : p["trust_nodes"].items()) {
        const auto id = ledger_id(hex);
        if (!id || !valid_name(name) || !seen.insert(to_hex(id->bytes())).second) {
            return fail(Errc::malformed, "invalid or repeated policy trust node");
        }
        options.trust_nodes.push_back({*id, name.get<std::string>()});
    }
    for (const auto& text : p["witnesses"]) {
        const auto encoded = from_hex(text.get_ref<const std::string&>());
        if (!encoded) {
            return std::unexpected(encoded.error());
        }
        const auto value = cbor::decode(*encoded);
        if (!value) {
            return std::unexpected(value.error());
        }
        const auto key = protocol::decode_public_key(*value);
        if (!key) {
            return std::unexpected(key.error());
        }
        options.trusted_witnesses.push_back(*key);
    }
    for (const auto& text : p["network_witnesses"]) {
        auto key =
            protocol::network::parse_verifier_key(provider, text.get_ref<const std::string&>());
        if (!key || (key->type != protocol::network::cosigner_ed25519 &&
                     key->type != protocol::network::cosigner_ml_dsa_44)) {
            return fail(Errc::malformed, "invalid policy network witness key");
        }
        options.trusted_network_witnesses.push_back(std::move(*key));
    }
    for (const auto& text : p["timestamp_roots"]) {
        auto der = from_hex(text.get_ref<const std::string&>());
        if (!der || !certificates) {
            return fail(Errc::malformed, "invalid policy time-stamp root");
        }
        const auto roots = certificates(*der);
        if (!roots || roots->size() != 1 || roots->front() != *der) {
            return fail(Errc::malformed, "a policy time-stamp root must be one DER certificate");
        }
        options.trusted_timestamp_roots.push_back(std::move(*der));
    }
    const auto entries = p["distrust"].get<std::vector<std::string>>();
    auto distrust = protocol::parse_distrust(entries);
    if (!distrust) {
        return std::unexpected(distrust.error());
    }
    options.distrust = std::move(*distrust);
    const auto digest = provider.digest(crypto::HashAlg::sha256, bytes);
    if (!digest) {
        return std::unexpected(digest.error());
    }
    r.sha256 = to_hex(digest->bytes());
    return result;
}

Status apply_policy(TrustPolicy policy, protocol::VerifyOptions& options,
                    Requirements& requirements) {
    if (policy.revoked) {
        return fail(Errc::rejected, "this trust policy has been revoked");
    }
    if (options.expected_ledger && policy.options.expected_ledger &&
        options.expected_ledger != policy.options.expected_ledger) {
        return fail(Errc::invalid_argument, "expected ledger conflicts with this policy");
    }
    if (!options.trusted_witnesses.empty() || !options.trusted_network_witnesses.empty() ||
        !options.trusted_timestamp_roots.empty() || !options.trust_nodes.empty() ||
        !options.distrust.empty() || requirements.min_witnesses || requirements.min_timestamps ||
        requirements.require_membership || requirements.require_current ||
        requirements.require_attachments || !requirements.sha256.empty()) {
        return fail(Errc::invalid_argument, "use a single policy without other trust settings");
    }
    if (policy.options.expected_ledger) {
        options.expected_ledger = policy.options.expected_ledger;
    }
    options.trusted_witnesses = std::move(policy.options.trusted_witnesses);
    options.trusted_network_witnesses = std::move(policy.options.trusted_network_witnesses);
    options.trusted_timestamp_roots = std::move(policy.options.trusted_timestamp_roots);
    options.trust_nodes = std::move(policy.options.trust_nodes);
    options.distrust = std::move(policy.options.distrust);
    requirements = std::move(policy.requirements);
    return {};
}

bool preflight(Json& out, const protocol::EvidenceReport* report, const Requirements& r,
               bool ledger_checked, std::optional<protocol::Timestamp> evaluated_at) {
    const bool mismatch = report && has_attachment_mismatch(*report);
    const bool usable = report && !mismatch;
    Json reasons = Json::array();
    bool member = false;
    std::size_t missing = 0;
    if (usable) {
        // The protocol projects the last known standing beyond the proof's
        // checkpoint. A recipient needs the history through registration.
        member = std::ranges::any_of(report->memberships, [&](const auto& m) {
            return m.trusted && m.membership.verified && m.membership.member == report->ledger_id &&
                   m.checkpoint_time >= m.record_time && m.at_record == protocol::Standing::active;
        });
        missing =
            static_cast<std::size_t>(std::ranges::count_if(report->attachments, [](const auto& a) {
                return a.status == protocol::AttachmentStatus::not_provided;
            }));
        if (report->trusted_cosignatures < r.min_witnesses) {
            reasons.push_back("insufficient_witnesses");
            out["error"] = std::format("{} trusted witness cosignatures, {} required",
                                       report->trusted_cosignatures, r.min_witnesses);
        }
        if (report->trusted_timestamp_authorities < r.min_timestamps) {
            reasons.push_back("insufficient_timestamps");
            if (!out.contains("error")) {
                out["error"] = std::format("{} trusted time-stamp authorities, {} required",
                                           report->trusted_timestamp_authorities, r.min_timestamps);
            }
        }
        if (r.require_membership && !member) {
            reasons.push_back("missing_verified_membership");
        }
        if (r.require_current) {
            if (!report->complete) {
                reasons.push_back("incomplete_history");
            }
            if (report->revoked) {
                reasons.push_back("revoked");
            }
            if (report->superseded_by) {
                reasons.push_back("superseded");
            }
            if (report->claim && report->claim->lapsed) {
                reasons.push_back("claim_lapsed");
            }
            if (report->claim && report->claim->source_status != "live") {
                reasons.push_back("claim_source_inactive");
            }
        }
        if (r.require_attachments && missing) {
            reasons.push_back("missing_attachments");
        }
        if (!reasons.empty() && !out.contains("error")) {
            out["error"] = "local policy unmet: " + reasons.front().get<std::string>();
        }
    } else if (mismatch) {
        out["error"] = "an attachment does not match its commitment";
    }
    const bool accepted = usable && reasons.empty();
    Json policy = criteria(r);
    policy["status"] = !usable ? "not_evaluated" : accepted ? "met" : "unmet";
    policy["reasons"] = std::move(reasons);
    policy["trusted_witnesses"] = usable ? Json(report->trusted_cosignatures) : Json(nullptr);
    policy["trusted_timestamps"] =
        usable ? Json(report->trusted_timestamp_authorities) : Json(nullptr);
    policy["verified_member_at_record"] = usable ? Json(member) : Json(nullptr);
    policy["missing_attachments"] = usable ? Json(missing) : Json(nullptr);
    if (!r.sha256.empty()) {
        policy["name"] = r.name;
        policy["sha256"] = r.sha256;
    }
    Json decision = {{"version", 1},
                     {"evidence",
                      {{"status", usable ? "verified" : "failed"},
                       {"reason", !report    ? Json("verification_failed")
                                  : mismatch ? Json("attachment_mismatch")
                                             : Json(nullptr)},
                       {"ledger_checked", report && ledger_checked}}},
                     {"policy", std::move(policy)},
                     {"authorization", "not_evaluated"}};
    if (evaluated_at) {
        decision["evaluated_at"] = iso_time(*evaluated_at);
    }
    out["verified"] = accepted;
    out["preflight"] = std::move(decision);
    return accepted;
}

std::string preflight_text(const Json& decision) {
    const auto& p = decision.at("policy");
    std::string out = "Evidence: " + decision.at("evidence").at("status").get<std::string>();
    if (decision.at("evidence").at("ledger_checked") == false) {
        out += " (ledger ID not confirmed)";
    }
    if (p.contains("name")) {
        out += std::format("\nPolicy file: {} (SHA-256 {})", p.at("name").get<std::string>(),
                           p.at("sha256").get<std::string>());
    }
    out += "\nLocal policy: " + p.at("status").get<std::string>();
    if (p.at("status") != "not_evaluated") {
        out += std::format(
            "\nTrusted witnesses: {} (minimum {})\nTrusted time-stamp authorities: {} (minimum {})",
            p.at("trusted_witnesses").dump(), p.at("min_witnesses").dump(),
            p.at("trusted_timestamps").dump(), p.at("min_timestamps").dump());
    }
    for (const auto& reason : p.at("reasons")) {
        out += "\n  " + reason.get<std::string>();
    }
    if (decision.contains("evaluated_at")) {
        out += "\nEvaluated at: " + decision.at("evaluated_at").get<std::string>();
    }
    return out + "\nAuthorization: not evaluated";
}

Json verify_record_json(const crypto::Provider& provider, ByteView bundle,
                        protocol::VerifyOptions& options, ByteView policy,
                        CertificateReader certificates, bool include_text) {
    Requirements requirements;
    if (policy.data()) {
        auto parsed = read_policy(provider, policy, certificates);
        if (!parsed) {
            return {{"verified", false}, {"error", parsed.error().detail}};
        }
        const auto applied = apply_policy(std::move(*parsed), options, requirements);
        if (!applied) {
            return {{"verified", false}, {"error", applied.error().detail}};
        }
    }
    const bool checked = options.expected_ledger.has_value();
    const auto report = protocol::verify_bundle(provider, bundle, options);
    Json out = report ? report_json(*report, checked) : Json{{"error", report.error().detail}};
    out["kind"] = "record";
    const bool accepted = preflight(out, report ? &*report : nullptr, requirements, checked);
    if (include_text && report) {
        out["text"] = report_text(*report, checked);
        if (policy.data() || !accepted) {
            out["text"].get_ref<std::string&>() += "\n" + preflight_text(out["preflight"]);
        }
    }
    return out;
}

} // namespace kanhe::verifier
