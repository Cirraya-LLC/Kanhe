// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/crypto.hpp>
#include <kanhe/core/error.hpp>

/// Cryptographic backend built on OpenSSL 3.5 or later.
///
/// Key generation and signing draw randomness from OpenSSL's CSPRNG, which is
/// seeded by the operating system. This is intentional: the determinism rules
/// that govern protocol logic do not apply inside cryptographic primitives.
namespace kanhe::crypto::openssl {

class Provider final : public crypto::Provider {
public:
    /// Probes which algorithms the loaded libcrypto offers.
    Provider();
    ~Provider() override;

    Provider(const Provider&) = delete;
    Provider& operator=(const Provider&) = delete;
    Provider(Provider&&) = delete;
    Provider& operator=(Provider&&) = delete;

    [[nodiscard]] bool supports(HashAlg alg) const noexcept override;
    [[nodiscard]] bool supports(SigAlg alg) const noexcept override;

private:
    [[nodiscard]] Result<Digest> do_digest(HashAlg alg,
                                           std::span<const ByteView> parts) const override;
    [[nodiscard]] Status do_verify(const PublicKey& key, ByteView message,
                                   ByteView signature) const override;
    [[nodiscard]] bool do_valid_public_key(const PublicKey& key) const override;
    /// OpenSSL's RFC 3161 verification (TS_RESP_verify_token), at the
    /// token's time: with its signing certificate as the only anchor, then
    /// with the trusted roots.
    [[nodiscard]] Result<TimestampToken>
    do_read_timestamp(ByteView token, std::span<const Bytes> trusted_roots) const override;

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Time-stamp authorities (RFC 3161)
// ---------------------------------------------------------------------------

/// A TimeStampReq (DER) for `imprint`, the digest of the data under `alg`
/// (SHA-256 or SM3, for example), with `nonce`, asking for the authority's
/// certificate.
[[nodiscard]] Result<Bytes> timestamp_request(HashAlg alg, ByteView imprint, std::uint64_t nonce);

/// The token (DER) a TimeStampResp holds, once the response says it granted
/// the request and its token answers it: the same imprint and nonce. Not a
/// verification of the token (`Provider::read_timestamp` is).
[[nodiscard]] Result<Bytes> timestamp_from_response(ByteView response, HashAlg alg,
                                                    ByteView imprint, std::uint64_t nonce);

/// The X.509 certificates in PEM text, or the one DER certificate `data` is,
/// each as DER. Fails if there is none or one does not parse.
[[nodiscard]] Result<std::vector<Bytes>> read_certificates(ByteView data);

/// The loaded libcrypto's version, e.g. "OpenSSL 3.6.0 1 Oct 2025".
[[nodiscard]] std::string_view library_version() noexcept;

/// True if `der` is a PKCS #8 EncryptedPrivateKeyInfo.
[[nodiscard]] bool is_encrypted_pkcs8(ByteView der);

/// Fills `out` from OpenSSL's CSPRNG (seeded by the operating system).
[[nodiscard]] Status random_bytes(std::span<std::uint8_t> out);

/// HMAC (RFC 2104) of `message` under `key` with the hash `alg` (SHA-256 or
/// SM3, for example), as OpenSSL's EVP_MAC computes it. Not part of the
/// protocol: executors sign the requests they send to webhooks with it.
[[nodiscard]] Result<Digest> hmac(HashAlg alg, ByteView key, ByteView message);

/// A software key pair held in OpenSSL. ESP256 signatures are returned in
/// low-S form. A moved-from KeyPair reports an empty public key and refuses to
/// sign or export.
class KeyPair final : public crypto::Signer {
public:
    /// Generates a new key pair.
    [[nodiscard]] static Result<KeyPair> generate(SigAlg alg);

    /// Loads an unencrypted PKCS #8 PrivateKeyInfo (DER). Other formats are
    /// rejected, as is a key whose embedded public key does not match its
    /// private key.
    [[nodiscard]] static Result<KeyPair> from_pkcs8(ByteView der);

    /// Loads a passphrase-protected PKCS #8 EncryptedPrivateKeyInfo (DER).
    /// Fails with `Errc::verification_failed` if the passphrase is wrong.
    [[nodiscard]] static Result<KeyPair> from_encrypted_pkcs8(ByteView der,
                                                              std::string_view passphrase);

    /// Imports an Ed25519 private key from its 32-byte seed (RFC 8032).
    [[nodiscard]] static Result<KeyPair> from_ed25519_seed(ByteView seed);

    KeyPair(KeyPair&&) noexcept;
    KeyPair& operator=(KeyPair&&) noexcept;
    KeyPair(const KeyPair&) = delete;
    KeyPair& operator=(const KeyPair&) = delete;
    ~KeyPair() override;

    [[nodiscard]] SigAlg algorithm() const noexcept override;
    [[nodiscard]] const PublicKey& public_key() const noexcept override;
    [[nodiscard]] Result<Bytes> sign(ByteView message) const override;

    /// Exports the private key as an unencrypted PKCS #8 PrivateKeyInfo (DER).
    [[nodiscard]] Result<SecureBytes> to_pkcs8() const;

    /// Exports the private key as a PKCS #8 EncryptedPrivateKeyInfo (DER):
    /// PBES2 with scrypt (N = 2^14, r = 8, p = 1, the OpenSSL CLI default,
    /// within OpenSSL's default scrypt memory limit) and AES-256-CBC.
    [[nodiscard]] Result<Bytes> to_encrypted_pkcs8(std::string_view passphrase) const;

private:
    struct Impl;
    explicit KeyPair(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// Public-key encryption (HPKE, RFC 9180)
// ---------------------------------------------------------------------------

/// The one HPKE suite Kanhe uses, in base mode: DHKEM(X25519, HKDF-SHA256),
/// HKDF-SHA256, and AES-256-GCM. The identifiers are those of RFC 9180 and
/// are stored with sealed data, so other suites can be added later.
struct HpkeSuite {
    std::uint16_t kem = 0x0020;
    std::uint16_t kdf = 0x0001;
    std::uint16_t aead = 0x0002;

    friend bool operator==(const HpkeSuite&, const HpkeSuite&) = default;
};

inline constexpr HpkeSuite hpke_suite{};
inline constexpr std::size_t hpke_public_key_size = 32;

/// Data sealed to a recipient's public key.
struct HpkeSealed {
    /// The encapsulated (ephemeral) key.
    Bytes encapsulated_key;
    Bytes ciphertext;
};

/// Encrypts `plaintext` to `recipient`, an X25519 public key. `info` binds
/// the key schedule to an application context and `aad` is authenticated
/// with the ciphertext; the recipient must supply both unchanged.
[[nodiscard]] Result<HpkeSealed> hpke_seal(ByteView recipient, ByteView info, ByteView aad,
                                           ByteView plaintext);

/// Local storage keys are separate from the fixed X25519 keys in peer messages.
/// ML-KEM-768 encapsulates a fresh AES-256-GCM key for each stored object
/// (NIST SP 800-227, section 5.2.1). No draft HPKE suite identifier is used.
enum class StorageKem : std::uint8_t { x25519, ml_kem_768 };

inline constexpr std::size_t ml_kem_public_size = 1184;
inline constexpr std::size_t ml_kem_ciphertext_size = 1088;
inline constexpr std::size_t storage_nonce_size = 12;
inline constexpr std::size_t storage_tag_size = 16;

[[nodiscard]] std::string_view storage_name(StorageKem kem) noexcept;
/// Identify and validate a public key whose type the file format permits.
[[nodiscard]] Result<StorageKem> storage_recipient(ByteView public_key);

/// Seal to a local storage key. X25519 uses the original HPKE encoding.
/// With ML-KEM, encapsulated_key holds the KEM ciphertext followed by the
/// nonce. ciphertext includes the authentication tag. Both formats bind
/// the purpose (info) and the object's identity (aad).
[[nodiscard]] Result<HpkeSealed> seal_storage(ByteView recipient, ByteView info, ByteView aad,
                                              ByteView plaintext);

class StorageKey {
public:
    [[nodiscard]] static Result<StorageKey> generate(StorageKem kem);
    [[nodiscard]] static Result<StorageKey> from_pkcs8(ByteView der);
    [[nodiscard]] static Result<StorageKey> from_encrypted_pkcs8(ByteView der,
                                                                 std::string_view passphrase);

    StorageKey(StorageKey&&) noexcept;
    StorageKey& operator=(StorageKey&&) noexcept;
    StorageKey(const StorageKey&) = delete;
    StorageKey& operator=(const StorageKey&) = delete;
    virtual ~StorageKey();

    [[nodiscard]] StorageKem kem() const noexcept;
    /// Empty after a move.
    [[nodiscard]] ByteView public_key() const noexcept;
    /// The key determines the only algorithm tried on decryption.
    [[nodiscard]] Result<SecureBytes> open(const HpkeSealed& sealed, ByteView info,
                                           ByteView aad) const;

    [[nodiscard]] Result<SecureBytes> to_pkcs8() const;
    /// Same scheme as KeyPair::to_encrypted_pkcs8.
    [[nodiscard]] Result<Bytes> to_encrypted_pkcs8(std::string_view passphrase) const;

private:
    struct Impl;
    explicit StorageKey(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

/// A recipient on the existing HPKE wire protocols can only be X25519.
class HpkeKey final : public StorageKey {
public:
    [[nodiscard]] static Result<HpkeKey> generate();
    [[nodiscard]] static Result<HpkeKey> from_pkcs8(ByteView der);
    [[nodiscard]] static Result<HpkeKey> from_encrypted_pkcs8(ByteView der,
                                                              std::string_view passphrase);
    [[nodiscard]] static Result<HpkeKey> require_x25519(StorageKey key);

private:
    explicit HpkeKey(StorageKey key) noexcept;
};

} // namespace kanhe::crypto::openssl
