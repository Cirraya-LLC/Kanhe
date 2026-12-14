// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Every accepted storage descriptor has a validated recipient, survives
// re-encoding, and cannot be read as the other algorithm by flipping its tag.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include <kanhe/client/access.hpp>
#include <kanhe/client/errors.hpp>
#include <kanhe/client/readiness.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/core/cbor.hpp>

namespace {

// The corpus supplies a disposable private key and a matching sealed
// request key. Even valid ciphertext must fail for a different request.
void request_key(kanhe::ByteView input) {
    using namespace kanhe;
    const auto decoded = cbor::decode(input);
    const auto* pair = decoded ? decoded->as_array() : nullptr;
    if (!pair || pair->size() != 2 || !(*pair)[0].as_bytes() || !(*pair)[1].as_bytes()) {
        return;
    }
    const auto key = crypto::openssl::StorageKey::from_pkcs8(*(*pair)[0].as_bytes());
    if (!key) {
        return;
    }
    const auto& file = *(*pair)[1].as_bytes();
    const auto request = protocol::Id::from_bytes(Bytes(32, 3)).value();
    const auto different = protocol::Id::from_bytes(Bytes(32, 4)).value();
    try {
        const auto opened = client::open_request_key(file, request, *key);
        if (opened.public_key().size() != crypto::openssl::hpke_public_key_size) {
            std::abort();
        }
        static_cast<void>(client::open_request_key(file, different, *key));
        std::abort();
    } catch (const ActionError&) {
        // Rejected a bad file or the wrong request.
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    using namespace kanhe;
    if (size > 8192) {
        return 0;
    }
    const auto check = [](const Bytes& key) {
        const auto kem = crypto::openssl::storage_recipient(key);
        if (!kem || client::decode_vault_public_key(client::encode_vault_public_key(key)) != key) {
            std::abort();
        }
        const auto bare = to_base64url(key);
        const auto tagged = "ML-KEM-768:" + bare;
        const bool pq = *kem == crypto::openssl::StorageKem::ml_kem_768;
        if (client::decode_node_recipient(pq ? tagged : bare) != key ||
            client::decode_node_recipient(pq ? bare : tagged)) {
            std::abort();
        }
    };
    const ByteView bytes(data, size);
    if (!bytes.empty() && bytes.front() == 0x82) {
        request_key(bytes);
    }
    if (!bytes.empty() && bytes.front() == 0x30) {
        if (const auto key = crypto::openssl::StorageKey::from_pkcs8(bytes)) {
            const auto der = key->to_pkcs8();
            if (!der) {
                std::abort();
            }
            const auto copy = crypto::openssl::StorageKey::from_pkcs8(der->view());
            if (!copy || key->kem() != copy->kem() ||
                !std::ranges::equal(key->public_key(), copy->public_key())) {
                std::abort();
            }
        }
    }
    if (const auto key = client::decode_vault_public_key(bytes)) {
        check(*key);
    }
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    if (const auto key = client::decode_node_recipient(text)) {
        check(*key);
    }
    return 0;
}
