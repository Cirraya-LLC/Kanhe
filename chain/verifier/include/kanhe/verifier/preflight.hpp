// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <kanhe/verifier/report.hpp>

namespace kanhe::verifier {

/// Local, read-only acceptance criteria for a record. These are never read
/// from a bundle. Neither a successful check nor a witness grants authority.
struct Requirements {
    std::uint64_t min_witnesses = 0;
    std::uint64_t min_timestamps = 0;
    bool require_membership = false;
    bool require_current = false;
    bool require_attachments = false;
    std::string name;
    std::string sha256;
};

/// A standalone local policy contains public trust inputs, never paths.
/// The SHA-256 identifies the exact policy file, including its whitespace.
struct TrustPolicy {
    Requirements requirements;
    protocol::VerifyOptions options;
    bool revoked = false;
};

inline constexpr std::size_t max_policy_bytes = 1U << 20U;
using CertificateReader = Result<std::vector<Bytes>> (*)(ByteView);

/// The verifier takes the certificate reader from its crypto backend.
[[nodiscard]] Result<TrustPolicy> read_policy(const crypto::Provider& provider, ByteView bytes,
                                              CertificateReader certificates);
[[nodiscard]] Result<Json> policy_json(const Requirements& requirements,
                                       const protocol::VerifyOptions& options,
                                       std::span<const std::string> distrust);

/// Apply the saved trust inputs, retaining the request's attachments, range
/// challenge and verifier. Never silently weaken a requested ledger pin.
[[nodiscard]] Status apply_policy(TrustPolicy policy, protocol::VerifyOptions& options,
                                  Requirements& requirements);

/// On a failed proof pass nullptr and preserve the original error in out.
/// The clock is supplied by callers requesting an audit time. Ordinary
/// reports stay deterministic across implementations and runs.
[[nodiscard]] bool preflight(Json& out, const protocol::EvidenceReport* report,
                             const Requirements& requirements, bool ledger_checked,
                             std::optional<protocol::Timestamp> evaluated_at = std::nullopt);
[[nodiscard]] std::string preflight_text(const Json& decision);

/// Browser entry point shared by the standalone verifier and the console.
/// A null span means no file. An empty file must fail, never select defaults.
[[nodiscard]] Json verify_record_json(const crypto::Provider& provider, ByteView bundle,
                                      protocol::VerifyOptions& options, ByteView policy,
                                      CertificateReader certificates, bool include_text);

} // namespace kanhe::verifier
