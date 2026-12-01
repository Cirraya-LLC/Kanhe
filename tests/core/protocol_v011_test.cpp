// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Spec v0.11 (time-stamp tokens over checkpoints) against tokens made by
// OpenSSL's command-line responder over the checkpoints of the v0.10
// vectors, under a root made by Python's `cryptography`
// (tools/testvectors/generate.py). Each token's imprint is the ledger's hash
// of its checkpoint's payload, it chains to the root, and it says when.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ts.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <kanhe/core/protocol/log.hpp>
#include <kanhe/crypto/openssl.hpp>

#include "support/vectors.hpp"

namespace protocol = kanhe::protocol;
namespace crypto = kanhe::crypto;
using kanhe::as_bytes;
using kanhe::Bytes;
using kanhe::to_hex;
using kanhe::test::hex;
using kanhe::test::load_vectors;

namespace {

const crypto::Provider& provider() {
    static const crypto::openssl::Provider instance;
    return instance;
}

} // namespace

TEST_CASE("v0.11 vectors: time-stamp tokens over checkpoints", "[protocol][v0.11][timestamp]") {
    const auto vectors = load_vectors("protocol-v0.11.json");
    const auto roots =
        crypto::openssl::read_certificates(as_bytes(vectors["root"].get<std::string>()));
    REQUIRE(roots);
    REQUIRE(roots->size() == 1);
    std::vector<Bytes> imprints;
    for (const auto& c : vectors["cases"]) {
        const auto hash = crypto::hash_alg_from_cose(c["hash"].get<std::int64_t>());
        REQUIRE(hash);
        const auto checkpoint = protocol::parse_checkpoint(hex(c["checkpoint"].get<std::string>()));
        REQUIRE(checkpoint);
        CHECK(to_hex(checkpoint->checkpoint.ledger_id.bytes()) ==
              c["ledger_id"].get<std::string>());
        const auto imprint = provider().digest(*hash, *checkpoint->envelope.payload);
        REQUIRE(imprint);
        CHECK(to_hex(imprint->bytes()) == c["imprint"].get<std::string>());

        const Bytes token = hex(c["token"].get<std::string>());
        auto read = provider().read_timestamp(token, *roots);
        INFO((read ? std::string() : std::string(read.error().detail)));
        REQUIRE(read);
        CHECK(read->trusted);
        CHECK(read->time == c["time"].get<std::uint64_t>());
        CHECK(read->accuracy == c["accuracy"].get<std::uint64_t>());
        CHECK(read->authority == c["authority"].get<std::string>());
        CHECK(read->imprint_alg == *hash);
        CHECK(read->imprint == Bytes(imprint->bytes().begin(), imprint->bytes().end()));
        CHECK(read->time > checkpoint->checkpoint.timestamp);
        // Without the root, it verifies but is not trusted.
        auto untrusted = provider().read_timestamp(token, {});
        REQUIRE(untrusted);
        CHECK_FALSE(untrusted->trusted);
        imprints.push_back(read->imprint);
    }
    // Each token stamps its own checkpoint only.
    REQUIRE(imprints.size() == 2);
    CHECK(imprints[0] != imprints[1]);
}

TEST_CASE("RFC 3161 genTime format and critical TSTInfo extensions",
          "[protocol][v0.11][timestamp]") {
    auto add_ext = [](X509* cert, X509* issuer, int nid, const char* value) {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
        REQUIRE(ext != nullptr);
        REQUIRE(X509_add_ext(cert, ext, -1) == 1);
        X509_EXTENSION_free(ext);
    };
    auto make_cert = [&](EVP_PKEY* key, EVP_PKEY* issuer_key, X509* issuer, const char* cn,
                         long serial, bool ca, const EVP_MD* md) {
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), &X509_free);
        REQUIRE(cert);
        X509_set_version(cert.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial);
        ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "20200101000000Z");
        ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "20400101000000Z");
        X509_set_pubkey(cert.get(), key);
        X509_NAME* name = X509_get_subject_name(cert.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
        X509_set_issuer_name(cert.get(), issuer != nullptr ? X509_get_subject_name(issuer) : name);
        X509* ca_cert = issuer != nullptr ? issuer : cert.get();
        add_ext(cert.get(), ca_cert, NID_basic_constraints,
                ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
        add_ext(cert.get(), ca_cert, NID_key_usage,
                ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature");
        add_ext(cert.get(), ca_cert, NID_subject_key_identifier, "hash");
        if (issuer != nullptr) {
            add_ext(cert.get(), ca_cert, NID_authority_key_identifier, "keyid");
            add_ext(cert.get(), ca_cert, NID_ext_key_usage, "critical,timeStamping");
        }
        REQUIRE(X509_sign(cert.get(), issuer_key, md) > 0);
        return cert;
    };
    auto cert_der = [](X509* cert) {
        unsigned char* p = nullptr;
        const int n = i2d_X509(cert, &p);
        REQUIRE(n > 0);
        Bytes out(p, p + n);
        OPENSSL_free(p);
        return out;
    };
    const Bytes imprint(32, 0x55);
    auto make_tstinfo = [&](std::string_view gen_time_raw, int ext_critical) {
        std::unique_ptr<TS_TST_INFO, decltype(&TS_TST_INFO_free)> tst(TS_TST_INFO_new(),
                                                                      &TS_TST_INFO_free);
        REQUIRE(tst);
        REQUIRE(TS_TST_INFO_set_version(tst.get(), 1) == 1);
        ASN1_OBJECT* policy = OBJ_txt2obj("1.2.3.4.1", 1);
        REQUIRE(policy != nullptr);
        REQUIRE(TS_TST_INFO_set_policy_id(tst.get(), policy) == 1);
        ASN1_OBJECT_free(policy);
        TS_MSG_IMPRINT* msg = TS_MSG_IMPRINT_new();
        X509_ALGOR* alg = X509_ALGOR_new();
        X509_ALGOR_set0(alg, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, nullptr);
        TS_MSG_IMPRINT_set_algo(msg, alg);
        X509_ALGOR_free(alg);
        TS_MSG_IMPRINT_set_msg(msg, const_cast<unsigned char*>(imprint.data()),
                               static_cast<int>(imprint.size()));
        TS_TST_INFO_set_msg_imprint(tst.get(), msg);
        TS_MSG_IMPRINT_free(msg);
        ASN1_INTEGER* serial = ASN1_INTEGER_new();
        ASN1_INTEGER_set(serial, 1);
        TS_TST_INFO_set_serial(tst.get(), serial);
        ASN1_INTEGER_free(serial);

        ASN1_GENERALIZEDTIME* gt = ASN1_GENERALIZEDTIME_new();
        ASN1_STRING_set(gt, gen_time_raw.data(), static_cast<int>(gen_time_raw.size()));
        REQUIRE(TS_TST_INFO_set_time(tst.get(), gt) == 1);
        ASN1_GENERALIZEDTIME_free(gt);

        if (ext_critical >= 0) {
            ASN1_OBJECT* oid = OBJ_txt2obj("1.2.3.4.99", 1);
            ASN1_OCTET_STRING* val = ASN1_OCTET_STRING_new();
            const unsigned char octets[] = {0x05, 0x00};
            ASN1_OCTET_STRING_set(val, octets, 2);
            X509_EXTENSION* ext = X509_EXTENSION_create_by_OBJ(nullptr, oid, ext_critical, val);
            REQUIRE(ext != nullptr);
            REQUIRE(TS_TST_INFO_add_ext(tst.get(), ext, -1) == 1);
            X509_EXTENSION_free(ext);
            ASN1_OCTET_STRING_free(val);
            ASN1_OBJECT_free(oid);
        }

        unsigned char* p = nullptr;
        const int n = i2d_TS_TST_INFO(tst.get(), &p);
        REQUIRE(n > 0);
        Bytes out(p, p + n);
        OPENSSL_free(p);
        return out;
    };
    auto sign_cms_token = [](const Bytes& tstinfo, X509* signer, EVP_PKEY* key) {
        std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> cms(
            CMS_sign(nullptr, nullptr, nullptr, nullptr, CMS_BINARY | CMS_PARTIAL | CMS_NOSMIMECAP),
            &CMS_ContentInfo_free);
        REQUIRE(cms);
        ASN1_OBJECT* ct = OBJ_nid2obj(NID_id_smime_ct_TSTInfo);
        REQUIRE(CMS_set1_eContentType(cms.get(), ct) == 1);
        REQUIRE(CMS_add1_signer(cms.get(), signer, key, EVP_sha256(), CMS_CADES | CMS_NOSMIMECAP) !=
                nullptr);
        std::unique_ptr<BIO, decltype(&BIO_free)> data(
            BIO_new_mem_buf(tstinfo.data(), static_cast<int>(tstinfo.size())), &BIO_free);
        REQUIRE(CMS_final(cms.get(), data.get(), nullptr, CMS_BINARY) == 1);
        unsigned char* p = nullptr;
        const int n = i2d_CMS_ContentInfo(cms.get(), &p);
        REQUIRE(n > 0);
        Bytes out(p, p + n);
        OPENSSL_free(p);
        return out;
    };

    // Classical ECDSA TSA token checks: valid UTC, non-UTC offset, comma fraction, critical ext.
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec_root_key(EVP_EC_gen("P-256"),
                                                                    &EVP_PKEY_free);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ec_key(EVP_EC_gen("P-256"), &EVP_PKEY_free);
    REQUIRE(ec_root_key);
    REQUIRE(ec_key);
    auto ec_root = make_cert(ec_root_key.get(), ec_root_key.get(), nullptr, "Test TSA Root", 1,
                             true, EVP_sha256());
    auto ec_cert = make_cert(ec_key.get(), ec_root_key.get(), ec_root.get(), "Test TSA", 2, false,
                             EVP_sha256());
    const std::vector<Bytes> ec_roots{cert_der(ec_root.get())};

    const auto ok_ec = provider().read_timestamp(
        sign_cms_token(make_tstinfo("20261006123456.789Z", -1), ec_cert.get(), ec_key.get()),
        ec_roots);
    REQUIRE(ok_ec);
    CHECK(ok_ec->trusted);
    CHECK(provider().read_timestamp(
        sign_cms_token(make_tstinfo("20261006123456Z", 0), ec_cert.get(), ec_key.get()), ec_roots));

    for (const std::string_view bad_time :
         {std::string_view("20261006123456+0000"), std::string_view("20261006123456-0500"),
          std::string_view("20261006123456,5Z"), std::string_view("20261006123456.Z")}) {
        INFO(bad_time);
        const auto res = provider().read_timestamp(
            sign_cms_token(make_tstinfo(bad_time, -1), ec_cert.get(), ec_key.get()), ec_roots);
        REQUIRE_FALSE(res);
        CHECK(res.error().code == kanhe::Errc::malformed);
    }

    const auto crit_ec = provider().read_timestamp(
        sign_cms_token(make_tstinfo("20261006123456Z", 1), ec_cert.get(), ec_key.get()), ec_roots);
    REQUIRE_FALSE(crit_ec);
    CHECK(crit_ec.error().code == kanhe::Errc::verification_failed);

    // Post-quantum ML-DSA-44 CMS verification path: non-critical ext passes, critical ext fails.
    auto gen_mldsa = []() -> std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-44", nullptr), &EVP_PKEY_CTX_free);
        EVP_PKEY* raw = nullptr;
        if (ctx && EVP_PKEY_keygen_init(ctx.get()) == 1 && EVP_PKEY_keygen(ctx.get(), &raw) == 1) {
            return {raw, &EVP_PKEY_free};
        }
        return {nullptr, &EVP_PKEY_free};
    };
    auto pq_root_key = gen_mldsa();
    auto pq_key = gen_mldsa();
    if (pq_root_key && pq_key) {
        auto pq_root = make_cert(pq_root_key.get(), pq_root_key.get(), nullptr, "PQ TSA Root", 1,
                                 true, nullptr);
        auto pq_cert =
            make_cert(pq_key.get(), pq_root_key.get(), pq_root.get(), "PQ TSA", 2, false, nullptr);
        const std::vector<Bytes> pq_roots{cert_der(pq_root.get())};
        const auto ok_pq = provider().read_timestamp(
            sign_cms_token(make_tstinfo("20261006123456Z", 0), pq_cert.get(), pq_key.get()),
            pq_roots);
        REQUIRE(ok_pq);
        CHECK(ok_pq->trusted);
        const auto crit_pq = provider().read_timestamp(
            sign_cms_token(make_tstinfo("20261006123456Z", 1), pq_cert.get(), pq_key.get()),
            pq_roots);
        REQUIRE_FALSE(crit_pq);
        CHECK(crit_pq.error().code == kanhe::Errc::verification_failed);
    }
}
