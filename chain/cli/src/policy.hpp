// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <optional>
#include <string_view>

#include <kanhe/verifier/preflight.hpp>

#include "args.hpp"

namespace kanhe::cli {

/// Validate the operator's file and any pin. Long-running callers also
/// supply the digest seen at startup to detect replacement or revocation.
[[nodiscard]] std::optional<verifier::TrustPolicy> load_policy(const Args& args,
                                                               std::string_view session_pin = {});
[[nodiscard]] verifier::Requirements check_requirements(const Args& args,
                                                        protocol::VerifyOptions& options);

} // namespace kanhe::cli
