// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <cstdlib>

#include <kanhe/crypto/openssl.hpp>
#include <kanhe/verifier/preflight.hpp>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace kanhe;
    const crypto::openssl::Provider provider;
    const auto policy =
        verifier::read_policy(provider, ByteView(data, size), crypto::openssl::read_certificates);
    if (policy) {
        protocol::VerifyOptions options;
        verifier::Requirements requirements;
        const auto applied = verifier::apply_policy(*policy, options, requirements);
        if (applied.has_value() == policy->revoked) {
            std::abort();
        }
        verifier::Json out;
        if (verifier::preflight(out, nullptr, requirements, false) ||
            out.at("preflight").at("policy").at("status") != "not_evaluated") {
            std::abort();
        }
    }
    return 0;
}
