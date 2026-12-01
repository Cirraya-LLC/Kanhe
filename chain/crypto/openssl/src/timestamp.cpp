// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// RFC 3161 time-stamp tokens: reading and checking them, asking an authority
// for one, and the certificates a verifier trusts. All of it is OpenSSL's
// code (its TS, PKCS #7, CMS, and X.509 modules); this file only adapts it.
// OpenSSL's PKCS #7 code has no ML-DSA and does not verify SM2 signatures,
// so a token whose signing certificate's key is ML-DSA (spec v0.21) or SM2
// is checked by its CMS code, with the same conditions of trust.

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <kanhe/crypto/openssl.hpp>

namespace kanhe::crypto::openssl {

namespace {

template <auto Free>
struct Deleter {
    template <class T>
    void operator()(T* p) const noexcept {
        Free(p);
    }
};

using Pkcs7Ptr = std::unique_ptr<PKCS7, Deleter<&PKCS7_free>>;
using CmsPtr = std::unique_ptr<CMS_ContentInfo, Deleter<&CMS_ContentInfo_free>>;
using TstInfoPtr = std::unique_ptr<TS_TST_INFO, Deleter<&TS_TST_INFO_free>>;
using TsReqPtr = std::unique_ptr<TS_REQ, Deleter<&TS_REQ_free>>;
using TsRespPtr = std::unique_ptr<TS_RESP, Deleter<&TS_RESP_free>>;
using TsMsgImprintPtr = std::unique_ptr<TS_MSG_IMPRINT, Deleter<&TS_MSG_IMPRINT_free>>;
using TsVerifyCtxPtr = std::unique_ptr<TS_VERIFY_CTX, Deleter<&TS_VERIFY_CTX_free>>;
using X509Ptr = std::unique_ptr<X509, Deleter<&X509_free>>;
using X509StorePtr = std::unique_ptr<X509_STORE, Deleter<&X509_STORE_free>>;
using X509AlgorPtr = std::unique_ptr<X509_ALGOR, Deleter<&X509_ALGOR_free>>;
using Asn1IntegerPtr = std::unique_ptr<ASN1_INTEGER, Deleter<&ASN1_INTEGER_free>>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Deleter<&ASN1_TIME_free>>;
using BioPtr = std::unique_ptr<BIO, Deleter<&BIO_free>>;
using BioChainPtr = std::unique_ptr<BIO, Deleter<&BIO_free_all>>;

/// Whatever OpenSSL queued while failing, dropped: callers say what failed.
void forget_errors() noexcept {
    ERR_clear_error();
}

[[nodiscard]] std::optional<HashAlg> hash_of_nid(int nid) noexcept {
    switch (nid) {
    case NID_sha256:
        return HashAlg::sha256;
    case NID_sha384:
        return HashAlg::sha384;
    case NID_sha512:
        return HashAlg::sha512;
    case NID_sm3:
        return HashAlg::sm3;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] int nid_of_hash(HashAlg alg) noexcept {
    switch (alg) {
    case HashAlg::sha256:
        return NID_sha256;
    case HashAlg::sha384:
        return NID_sha384;
    case HashAlg::sha512:
        return NID_sha512;
    case HashAlg::sm3:
        return NID_sm3;
    }
    return NID_undef;
}

[[nodiscard]] Bytes bytes_of(const ASN1_STRING* s) {
    const unsigned char* data = ASN1_STRING_get0_data(s);
    return Bytes(data, data + ASN1_STRING_length(s));
}

/// A GeneralizedTime as Unix time in milliseconds: the whole seconds from
/// OpenSSL, the fraction (RFC 3161 allows one) from its text, to the
/// millisecond, rounded down.
[[nodiscard]] Result<std::uint64_t> unix_millis(const ASN1_GENERALIZEDTIME* time) {
    if (time == nullptr) {
        return fail(Errc::malformed, "the time-stamp token's time does not parse");
    }
    const unsigned char* text = ASN1_STRING_get0_data(time);
    const auto length = static_cast<std::size_t>(ASN1_STRING_length(time));
    const std::string_view raw(reinterpret_cast<const char*>(text), length);
    if (length < 15 || raw.back() != 'Z' || raw.contains(',') || raw.contains('+') ||
        raw.contains('-')) {
        return fail(Errc::malformed, "the time-stamp token's time is not in RFC 3161 UTC format");
    }
    const std::string_view whole = raw.substr(0, 14);
    const std::string_view fraction = raw.substr(14, length - 15);
    if (!std::ranges::all_of(whole, [](char c) { return c >= '0' && c <= '9'; }) ||
        (!fraction.empty() &&
         (fraction.size() < 2 || fraction.front() != '.' ||
          !std::ranges::all_of(fraction.substr(1), [](char c) { return c >= '0' && c <= '9'; })))) {
        return fail(Errc::malformed, "the time-stamp token's time is not in RFC 3161 UTC format");
    }
    const Asn1TimePtr epoch(ASN1_TIME_set(nullptr, 0));
    int days = 0;
    int seconds = 0;
    if (!epoch || ASN1_TIME_diff(&days, &seconds, epoch.get(), time) != 1 || days < 0 ||
        seconds < 0) {
        forget_errors();
        return fail(Errc::malformed, "the time-stamp token's time does not parse");
    }
    std::uint64_t millis =
        (static_cast<std::uint64_t>(days) * 86'400 + static_cast<std::uint64_t>(seconds)) * 1000;
    const auto* dot = std::find(text, text + length, '.');
    std::uint64_t scale = 100;
    for (const auto* digit = dot + 1; dot != text + length && digit < text + length && scale > 0;
         ++digit, scale /= 10) {
        if (*digit < '0' || *digit > '9') {
            break;
        }
        millis += static_cast<std::uint64_t>(*digit - '0') * scale;
    }
    return millis;
}

/// The accuracy a token states, in milliseconds, rounded up. RFC 3161's
/// ranges hold (spec section 10.1, v0.19): seconds 0 or more, millis and
/// micros, when present, 1 to 999; anything else is malformed, never zero.
[[nodiscard]] Result<std::uint64_t> accuracy_millis(const TS_ACCURACY* accuracy) noexcept {
    if (accuracy == nullptr) {
        return 0;
    }
    const ASN1_INTEGER* sec_field = TS_ACCURACY_get_seconds(accuracy);
    const ASN1_INTEGER* ms_field = TS_ACCURACY_get_millis(accuracy);
    const ASN1_INTEGER* us_field = TS_ACCURACY_get_micros(accuracy);
    if (sec_field == nullptr && ms_field == nullptr && us_field == nullptr) {
        return fail(Errc::malformed, "the time-stamp token's accuracy states no unit");
    }
    auto value = [](const ASN1_INTEGER* n, std::uint64_t low,
                    std::uint64_t high) -> std::optional<std::uint64_t> {
        std::uint64_t v = 0;
        if (n == nullptr) {
            return 0;
        }
        if (ASN1_INTEGER_get_uint64(&v, n) != 1 || v < low || v > high) {
            forget_errors();
            return std::nullopt;
        }
        return v;
    };
    constexpr std::uint64_t most_seconds = UINT64_MAX / 1000 - 1;
    const auto seconds = value(sec_field, 0, most_seconds);
    const auto millis = value(ms_field, 1, 999);
    const auto micros = value(us_field, 1, 999);
    if (!seconds || !millis || !micros) {
        return fail(Errc::malformed, "the time-stamp token's accuracy is out of RFC 3161's range");
    }
    return *seconds * 1000 + *millis + (*micros + 999) / 1000;
}

[[nodiscard]] std::string subject_of(X509* certificate) {
    const BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio ||
        X509_NAME_print_ex(bio.get(), X509_get_subject_name(certificate), 0, XN_FLAG_RFC2253) < 0) {
        forget_errors();
        return {};
    }
    char* data = nullptr;
    const long length = BIO_get_mem_data(bio.get(), &data);
    return length > 0 ? std::string(data, static_cast<std::size_t>(length)) : std::string();
}

[[nodiscard]] Result<Bytes> key_digest(X509* certificate) {
    unsigned char* der = nullptr;
    const int length = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(certificate), &der);
    if (length <= 0) {
        forget_errors();
        return fail(Errc::malformed, "the authority's certificate has no readable public key");
    }
    Bytes digest(EVP_MAX_MD_SIZE);
    unsigned int size = 0;
    const bool ok = EVP_Digest(der, static_cast<std::size_t>(length), digest.data(), &size,
                               EVP_sha256(), nullptr) == 1;
    OPENSSL_free(der);
    if (!ok) {
        forget_errors();
        return fail(Errc::crypto_failure, "hashing the authority's public key failed");
    }
    digest.resize(size);
    return digest;
}

[[nodiscard]] Result<X509Ptr> parse_certificate(ByteView der) {
    const unsigned char* p = der.data();
    X509Ptr certificate(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    if (!certificate || p != der.data() + der.size()) {
        forget_errors();
        return fail(Errc::invalid_argument, "a trusted root is not a DER certificate");
    }
    return certificate;
}

/// An algorithm identifier's algorithm as spec section 11.1 names it (v0.21),
/// by its OID: RSA in any form, ECDSA with any hash, an EC key on SM2's curve
/// (`curve`, the identifier's parameter when it is an OID) as sm2 and on any
/// other as ecdsa, SM2 with SM3, Ed25519, and ML-DSA; any other is `other`.
[[nodiscard]] SignatureFamily family_of_oid(const ASN1_OBJECT* oid, const ASN1_OBJECT* curve) {
    auto dotted = [](const ASN1_OBJECT* object) {
        std::array<char, 128> text{};
        if (object == nullptr) {
            return std::string();
        }
        const int length = OBJ_obj2txt(text.data(), static_cast<int>(text.size()), object, 1);
        return length <= 0 ? std::string()
                           : std::string(text.data(), std::min(static_cast<std::size_t>(length),
                                                               text.size() - 1));
    };
    const std::string name = dotted(oid);
    constexpr std::string_view sm2_curve = "1.2.156.10197.1.301";
    if (name.starts_with("1.2.840.113549.1.1.")) {
        return SignatureFamily::rsa;
    }
    if (name == "1.2.840.10045.2.1") { // id-ecPublicKey
        return dotted(curve) == sm2_curve ? SignatureFamily::sm2 : SignatureFamily::ecdsa;
    }
    if (name.starts_with("1.2.840.10045.4.")) { // ecdsa-with-*
        return SignatureFamily::ecdsa;
    }
    if (name == "1.3.101.112") {
        return SignatureFamily::ed25519;
    }
    if (name == "2.16.840.1.101.3.4.3.17") {
        return SignatureFamily::ml_dsa_44;
    }
    if (name == "2.16.840.1.101.3.4.3.18") {
        return SignatureFamily::ml_dsa_65;
    }
    if (name == "2.16.840.1.101.3.4.3.19") {
        return SignatureFamily::ml_dsa_87;
    }
    if (name == sm2_curve || name == "1.2.156.10197.1.501") { // SM2, SM2 with SM3
        return SignatureFamily::sm2;
    }
    return SignatureFamily::other;
}

/// The family of an algorithm identifier, with its parameter if an OID.
[[nodiscard]] SignatureFamily family_of_algorithm(const X509_ALGOR* algorithm) {
    const ASN1_OBJECT* oid = nullptr;
    int type = 0;
    const void* parameter = nullptr;
    X509_ALGOR_get0(&oid, &type, &parameter, algorithm);
    return family_of_oid(oid, type == V_ASN1_OBJECT ? static_cast<const ASN1_OBJECT*>(parameter)
                                                    : nullptr);
}

/// A certificate's two algorithms (v0.21): its key's, and its own
/// signature's (its issuer's key's).
[[nodiscard]] std::pair<SignatureFamily, SignatureFamily> families_of(X509* certificate) {
    X509_ALGOR* key_algorithm = nullptr;
    X509_PUBKEY_get0_param(nullptr, nullptr, nullptr, &key_algorithm,
                           X509_get_X509_PUBKEY(certificate));
    const X509_ALGOR* signature_algorithm = nullptr;
    X509_get0_signature(nullptr, &signature_algorithm, certificate);
    const SignatureFamily key =
        key_algorithm != nullptr ? family_of_algorithm(key_algorithm) : SignatureFamily::other;
    const SignatureFamily signature = signature_algorithm != nullptr
                                          ? family_of_algorithm(signature_algorithm)
                                          : SignatureFamily::other;
    forget_errors();
    return {key, signature};
}

/// The store of the roots a caller trusts.
[[nodiscard]] Result<X509StorePtr> store_of(std::span<const Bytes> trusted_roots) {
    X509StorePtr roots(X509_STORE_new());
    if (!roots) {
        forget_errors();
        return fail(Errc::crypto_failure, "preparing to verify the token failed");
    }
    for (const Bytes& der : trusted_roots) {
        const auto root = parse_certificate(der);
        if (!root) {
            return std::unexpected(root.error());
        }
        if (X509_STORE_add_cert(roots.get(), root->get()) != 1) {
            forget_errors();
        }
    }
    return roots;
}

/// A token checked by OpenSSL's CMS code (v0.21: one whose signing
/// certificate's key is ML-DSA, which its PKCS #7 code does not know, or
/// SM2, whose signatures that code does not verify), as
/// `openssl cms -verify` checks one: without `store`, its one signature with
/// the signing certificate it carries; with `store`, also that certificate's
/// chain to an anchor there at `at` (Unix seconds), for time stamping (its
/// critical id-kp-timeStamping usage), and its signing-certificate attribute
/// (RFC 5816), as `TS_RESP_verify_token` checks a classical token.
[[nodiscard]] bool cms_verifies(ByteView token, X509_STORE* store, std::int64_t at) {
    const unsigned char* p = token.data();
    const CmsPtr cms(d2i_CMS_ContentInfo(nullptr, &p, static_cast<long>(token.size())));
    if (!cms || p != token.data() + token.size()) {
        forget_errors();
        return false;
    }
    STACK_OF(CMS_SignerInfo)* infos = CMS_get0_SignerInfos(cms.get());
    const BioPtr out(BIO_new(BIO_s_mem()));
    if (infos == nullptr || sk_CMS_SignerInfo_num(infos) != 1 || !out) {
        forget_errors();
        return false;
    }
    unsigned int flags = static_cast<unsigned int>(CMS_BINARY);
    if (store == nullptr) {
        flags |= static_cast<unsigned int>(CMS_NO_SIGNER_CERT_VERIFY);
    } else {
        X509_VERIFY_PARAM* param = X509_STORE_get0_param(store);
        X509_VERIFY_PARAM_set_time(param, static_cast<time_t>(at));
        X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_TIMESTAMP_SIGN);
        flags |= static_cast<unsigned int>(CMS_CADES);
    }
    const bool ok = CMS_verify(cms.get(), nullptr, store, nullptr, out.get(), flags) == 1;
    forget_errors();
    return ok;
}

/// Verifies the token's signature, its signing-certificate attribute, and its
/// signing certificate's chain to an anchor in `store`, for time stamping, at
/// `at` (Unix seconds).
[[nodiscard]] bool token_verifies(PKCS7* token, X509StorePtr store, std::int64_t at) {
    X509_VERIFY_PARAM* param = X509_STORE_get0_param(store.get());
    X509_VERIFY_PARAM_set_time(param, static_cast<time_t>(at));
    const TsVerifyCtxPtr context(TS_VERIFY_CTX_new());
    if (!context) {
        forget_errors();
        return false;
    }
    TS_VERIFY_CTX_set_flags(context.get(), TS_VFY_SIGNATURE);
    TS_VERIFY_CTX_set0_store(context.get(), store.release());
    const bool ok = TS_RESP_verify_token(context.get(), token) == 1;
    forget_errors();
    return ok;
}

/// Whether the token's one signature verifies with `signer`, the certificate
/// it carries: its signed attributes and the TSTInfo they digest. No chain,
/// no usage, no signing-certificate attribute: those are what trusting an
/// authority adds (spec section 10.1).
[[nodiscard]] bool signature_verifies(PKCS7* token, X509* signer) {
    STACK_OF(PKCS7_SIGNER_INFO)* infos = PKCS7_get_signer_info(token);
    if (infos == nullptr || sk_PKCS7_SIGNER_INFO_num(infos) != 1) {
        forget_errors();
        return false;
    }
    const BioChainPtr data(PKCS7_dataInit(token, nullptr));
    if (!data) {
        forget_errors();
        return false;
    }
    std::array<char, 4096> buffer{};
    while (BIO_read(data.get(), buffer.data(), static_cast<int>(buffer.size())) > 0) {
    }
    const bool ok =
        PKCS7_signatureVerify(data.get(), token, sk_PKCS7_SIGNER_INFO_value(infos, 0), signer) > 0;
    forget_errors();
    return ok;
}

[[nodiscard]] bool has_critical_extension(TS_TST_INFO* info) noexcept {
    STACK_OF(X509_EXTENSION)* exts = TS_TST_INFO_get_exts(info);
    const int count = exts != nullptr ? sk_X509_EXTENSION_num(exts) : 0;
    for (int i = 0; i < count; ++i) {
        if (X509_EXTENSION_get_critical(sk_X509_EXTENSION_value(exts, i)) > 0) {
            return true;
        }
    }
    return false;
}

} // namespace

Result<TimestampToken> Provider::do_read_timestamp(ByteView token,
                                                   std::span<const Bytes> trusted_roots) const {
    const unsigned char* p = token.data();
    const Pkcs7Ptr pkcs7(d2i_PKCS7(nullptr, &p, static_cast<long>(token.size())));
    if (!pkcs7 || p != token.data() + token.size()) {
        forget_errors();
        return fail(Errc::malformed, "not a time-stamp token (DER CMS SignedData)");
    }
    const TstInfoPtr info(PKCS7_to_TS_TST_INFO(pkcs7.get()));
    if (!info) {
        forget_errors();
        return fail(Errc::malformed, "the token holds no time-stamp information (TSTInfo)");
    }

    if (TS_TST_INFO_get_version(info.get()) != 1) {
        forget_errors();
        return fail(Errc::malformed, "the time-stamp token's TSTInfo is not version 1");
    }
    if (has_critical_extension(info.get())) {
        return fail(Errc::verification_failed,
                    "the time-stamp token's TSTInfo has an unrecognized critical extension");
    }
    TimestampToken out;
    const auto time = unix_millis(TS_TST_INFO_get_time(info.get()));
    if (!time) {
        return std::unexpected(time.error());
    }
    out.time = *time;
    const auto accuracy = accuracy_millis(TS_TST_INFO_get_accuracy(info.get()));
    if (!accuracy) {
        return std::unexpected(accuracy.error());
    }
    if (*accuracy > UINT64_MAX - out.time) {
        return fail(Errc::malformed, "the time-stamp token's time and accuracy overflow");
    }
    out.accuracy = *accuracy;
    TS_MSG_IMPRINT* imprint = TS_TST_INFO_get_msg_imprint(info.get());
    const ASN1_OBJECT* algorithm = nullptr;
    X509_ALGOR_get0(&algorithm, nullptr, nullptr, TS_MSG_IMPRINT_get_algo(imprint));
    out.imprint_alg = hash_of_nid(OBJ_obj2nid(algorithm));
    out.imprint = bytes_of(TS_MSG_IMPRINT_get_msg(imprint));

    // The signing certificate, which a verifier needs: an authority asked
    // with certReq puts it in the token.
    STACK_OF(X509)* signers = PKCS7_get0_signers(pkcs7.get(), nullptr, 0);
    if (signers == nullptr || sk_X509_num(signers) != 1) {
        sk_X509_free(signers);
        forget_errors();
        return fail(Errc::malformed,
                    "the token does not carry its signing certificate (ask with certReq)");
    }
    X509* signer = sk_X509_value(signers, 0);
    sk_X509_free(signers);
    out.authority = subject_of(signer);
    auto key = key_digest(signer);
    if (!key) {
        return std::unexpected(key.error());
    }
    out.authority_key = std::move(*key);
    // Its signature's algorithm and its certificate's (v0.21).
    std::tie(out.signature_family, out.certificate_family) = families_of(signer);

    const auto at = static_cast<std::int64_t>(out.time / 1000);
    // An ML-DSA or SM2 token, through CMS: the same two checks.
    if (is_post_quantum(out.signature_family) || out.signature_family == SignatureFamily::sm2) {
        if (!cms_verifies(token, nullptr, at)) {
            return fail(Errc::verification_failed,
                        "the time-stamp token does not verify with its signing certificate");
        }
        if (!trusted_roots.empty()) {
            auto roots = store_of(trusted_roots);
            if (!roots) {
                return std::unexpected(roots.error());
            }
            out.trusted = cms_verifies(token, roots->get(), at);
        }
        return out;
    }
    // First its signature alone: does the token verify at all?
    if (!signature_verifies(pkcs7.get(), signer)) {
        return fail(Errc::verification_failed,
                    "the time-stamp token does not verify with its signing certificate");
    }
    // Then with the roots the caller trusts.
    if (!trusted_roots.empty()) {
        auto roots = store_of(trusted_roots);
        if (!roots) {
            return std::unexpected(roots.error());
        }
        out.trusted = token_verifies(pkcs7.get(), std::move(*roots), at);
    }
    return out;
}

Result<Bytes> timestamp_request(HashAlg alg, ByteView imprint, std::uint64_t nonce) {
    const TsReqPtr request(TS_REQ_new());
    const TsMsgImprintPtr message(TS_MSG_IMPRINT_new());
    const X509AlgorPtr algorithm(X509_ALGOR_new());
    const Asn1IntegerPtr nonce_value(ASN1_INTEGER_new());
    const int nid = nid_of_hash(alg);
    if (!request || !message || !algorithm || !nonce_value || nid == NID_undef ||
        X509_ALGOR_set0(algorithm.get(), OBJ_nid2obj(nid), V_ASN1_NULL, nullptr) != 1 ||
        TS_MSG_IMPRINT_set_algo(message.get(), algorithm.get()) != 1 ||
        TS_MSG_IMPRINT_set_msg(message.get(), const_cast<unsigned char*>(imprint.data()),
                               static_cast<int>(imprint.size())) != 1 ||
        ASN1_INTEGER_set_uint64(nonce_value.get(), nonce) != 1 ||
        TS_REQ_set_version(request.get(), 1) != 1 ||
        TS_REQ_set_msg_imprint(request.get(), message.get()) != 1 ||
        TS_REQ_set_nonce(request.get(), nonce_value.get()) != 1 ||
        TS_REQ_set_cert_req(request.get(), 1) != 1) {
        forget_errors();
        return fail(Errc::crypto_failure, "building the time-stamp request failed");
    }
    unsigned char* der = nullptr;
    const int length = i2d_TS_REQ(request.get(), &der);
    if (length <= 0) {
        forget_errors();
        return fail(Errc::crypto_failure, "encoding the time-stamp request failed");
    }
    Bytes out(der, der + length);
    OPENSSL_free(der);
    return out;
}

Result<Bytes> timestamp_from_response(ByteView response, HashAlg alg, ByteView imprint,
                                      std::uint64_t nonce) {
    const unsigned char* p = response.data();
    const TsRespPtr parsed(d2i_TS_RESP(nullptr, &p, static_cast<long>(response.size())));
    if (!parsed || p != response.data() + response.size()) {
        forget_errors();
        return fail(Errc::malformed, "the authority's answer is not a time-stamp response");
    }
    const ASN1_INTEGER* status = TS_STATUS_INFO_get0_status(TS_RESP_get_status_info(parsed.get()));
    std::uint64_t code = 0;
    if (status == nullptr || ASN1_INTEGER_get_uint64(&code, status) != 1 || code > 1) {
        forget_errors();
        return fail(Errc::rejected, "the time-stamp authority did not grant the request");
    }
    PKCS7* token = TS_RESP_get_token(parsed.get());
    TS_TST_INFO* info = TS_RESP_get_tst_info(parsed.get());
    if (token == nullptr || info == nullptr) {
        return fail(Errc::malformed, "the authority's answer holds no token");
    }
    TS_MSG_IMPRINT* answered = TS_TST_INFO_get_msg_imprint(info);
    const ASN1_OBJECT* algorithm = nullptr;
    X509_ALGOR_get0(&algorithm, nullptr, nullptr, TS_MSG_IMPRINT_get_algo(answered));
    const Bytes answered_imprint = bytes_of(TS_MSG_IMPRINT_get_msg(answered));
    const ASN1_INTEGER* answered_nonce = TS_TST_INFO_get_nonce(info);
    std::uint64_t answered_nonce_value = 0;
    if (OBJ_obj2nid(algorithm) != nid_of_hash(alg) ||
        !std::ranges::equal(answered_imprint, imprint) || answered_nonce == nullptr ||
        ASN1_INTEGER_get_uint64(&answered_nonce_value, answered_nonce) != 1 ||
        answered_nonce_value != nonce) {
        forget_errors();
        return fail(Errc::verification_failed,
                    "the authority's token does not answer the request (imprint or nonce)");
    }
    unsigned char* der = nullptr;
    const int length = i2d_PKCS7(token, &der);
    if (length <= 0) {
        forget_errors();
        return fail(Errc::crypto_failure, "encoding the token failed");
    }
    Bytes out(der, der + length);
    OPENSSL_free(der);
    return out;
}

Result<std::vector<Bytes>> read_certificates(ByteView data) {
    std::vector<Bytes> out;
    auto encode = [&](X509* certificate) -> Status {
        unsigned char* der = nullptr;
        const int length = i2d_X509(certificate, &der);
        if (length <= 0) {
            forget_errors();
            return fail(Errc::crypto_failure, "encoding a certificate failed");
        }
        out.emplace_back(der, der + length);
        OPENSSL_free(der);
        return {};
    };
    // One DER certificate.
    {
        const unsigned char* p = data.data();
        const X509Ptr certificate(d2i_X509(nullptr, &p, static_cast<long>(data.size())));
        if (certificate && p == data.data() + data.size()) {
            if (const Status encoded = encode(certificate.get()); !encoded) {
                return std::unexpected(encoded.error());
            }
            return out;
        }
        forget_errors();
    }
    // PEM text, one certificate after another.
    const BioPtr bio(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())));
    if (!bio) {
        return fail(Errc::crypto_failure, "reading certificates failed");
    }
    while (true) {
        X509Ptr certificate(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
        if (!certificate) {
            break;
        }
        if (const Status encoded = encode(certificate.get()); !encoded) {
            return std::unexpected(encoded.error());
        }
    }
    // The loop ends at the end of the text, or at a block that does not parse.
    const unsigned long last = ERR_peek_last_error();
    forget_errors();
    if (out.empty()) {
        return fail(Errc::invalid_argument, "no certificate in the file (PEM or DER)");
    }
    if (last != 0 && ERR_GET_REASON(last) != PEM_R_NO_START_LINE) {
        return fail(Errc::invalid_argument, "a certificate in the file does not parse");
    }
    return out;
}

} // namespace kanhe::crypto::openssl
