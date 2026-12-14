// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <kanhe/client/ranges.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/record_types.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/node/record_files.hpp>

namespace kanhe::client {

std::string media_type_of(const std::filesystem::path& path) {
    const std::string extension = path.extension().string();
    if (extension == ".pdf") {
        return "application/pdf";
    }
    if (extension == ".ofd") {
        return "application/ofd";
    }
    if (extension == ".json") {
        return "application/json";
    }
    if (extension == ".png") {
        return "image/png";
    }
    if (extension == ".jpg" || extension == ".jpeg") {
        return "image/jpeg";
    }
    return "application/octet-stream";
}

namespace {

/// A provable value's salt (spec section 6): 32 bytes of its own, never the
/// field's.
constexpr std::size_t opening_salt_size = protocol::range_salt_size;

Bytes encode_vault_content(const Vault& vault) {
    cbor::Array fields;
    for (const protocol::RecordField& f : vault.fields) {
        fields.push_back(
            cbor::Value::array({cbor::Value::text(f.name), cbor::Value::bytes(f.salt), f.value}));
    }
    cbor::Array attachments;
    for (const VaultAttachment& a : vault.attachments) {
        attachments.push_back(
            cbor::Value::array({cbor::Value::text(a.name), cbor::Value::bytes(a.salt)}));
    }
    cbor::Map content{{cbor::Value::integer(1), cbor::Value::array(std::move(fields))},
                      {cbor::Value::integer(2), cbor::Value::array(std::move(attachments))}};
    // The openings of provable values (spec v0.22), for a record that has
    // some: any other vault is written as before.
    if (!vault.openings.empty()) {
        cbor::Array openings;
        for (const protocol::RangeOpening& o : vault.openings) {
            openings.push_back(
                cbor::Value::array({cbor::Value::text(o.name), cbor::Value::bytes(o.salt),
                                    cbor::Value::integer(o.x)}));
        }
        content.push_back({cbor::Value::integer(3), cbor::Value::array(std::move(openings))});
    }
    return unwrap(cbor::encode(cbor::Value::map(std::move(content))), "encoding the vault");
}

Vault decode_vault_content(const cbor::Value& value) {
    auto corrupted = [] {
        return ActionError{"the record vault is corrupted"};
    };
    // 16 or 32 bytes: vaults written before spec v0.21 hold 16.
    auto salt_of = [&](const cbor::Value& v) {
        const Bytes* bytes = v.as_bytes();
        if (bytes == nullptr) {
            throw corrupted();
        }
        auto salt = protocol::Salt::from_bytes(*bytes);
        if (!salt) {
            throw corrupted();
        }
        return *salt;
    };
    const cbor::Value* fields = value.find(1);
    const cbor::Value* attachments = value.find(2);
    if (fields == nullptr || fields->as_array() == nullptr || attachments == nullptr ||
        attachments->as_array() == nullptr) {
        throw corrupted();
    }
    Vault vault;
    for (const cbor::Value& item : *fields->as_array()) {
        const cbor::Array* parts = item.as_array();
        if (parts == nullptr || parts->size() != 3 || (*parts)[0].as_text() == nullptr) {
            throw corrupted();
        }
        vault.fields.push_back({*(*parts)[0].as_text(), salt_of((*parts)[1]), (*parts)[2]});
    }
    for (const cbor::Value& item : *attachments->as_array()) {
        const cbor::Array* parts = item.as_array();
        if (parts == nullptr || parts->size() != 2 || (*parts)[0].as_text() == nullptr) {
            throw corrupted();
        }
        vault.attachments.push_back({*(*parts)[0].as_text(), salt_of((*parts)[1])});
    }
    // Key 3 (spec v0.22), absent from vaults of records without provable
    // values and from every vault written before.
    if (const cbor::Value* openings = value.find(3)) {
        if (openings->as_array() == nullptr) {
            throw corrupted();
        }
        for (const cbor::Value& item : *openings->as_array()) {
            const cbor::Array* parts = item.as_array();
            if (parts == nullptr || parts->size() != 3 || (*parts)[0].as_text() == nullptr ||
                (*parts)[1].as_bytes() == nullptr ||
                (*parts)[1].as_bytes()->size() != opening_salt_size || !(*parts)[2].as_int64()) {
                throw corrupted();
            }
            vault.openings.push_back(
                {*(*parts)[0].as_text(), *(*parts)[1].as_bytes(), *(*parts)[2].as_int64()});
        }
    }
    return vault;
}

bool is_sealed(const cbor::Value& file) {
    const cbor::Value* version = file.find(1);
    return version != nullptr && version->as_uint64().has_value() && file.find(3) != nullptr;
}

Bytes vault_aad(const protocol::Id& ledger, const protocol::Id& record) {
    Bytes aad(ledger.bytes().begin(), ledger.bytes().end());
    aad.insert(aad.end(), record.bytes().begin(), record.bytes().end());
    return aad;
}

} // namespace

/// Private data is only good if it matches what the record committed to on
/// the ledger: anyone who can write the vault directory could otherwise
/// change what is shown and disclosed.
bool matches_record(const crypto::Provider& provider, crypto::HashAlg hash,
                    const protocol::RecordState& state, const Vault& vault) {
    const auto commitment = protocol::commit_fields(provider, hash, vault.fields);
    return commitment && commitment->leaves.size() == state.field_count &&
           std::ranges::equal(commitment->root.bytes(), state.field_root);
}

Vault checked_vault(const Session& session, const protocol::Id& record, Vault vault) {
    const protocol::RecordState* state = session.state().record(record);
    if (state == nullptr ||
        !matches_record(session.provider(), session.state().hash(), *state, vault)) {
        throw ActionError{
            "the private data for record " + short_id(record) +
            " does not match the record's commitment on the ledger; it may have been altered"};
    }
    return vault;
}

Bytes encode_vault_public_key(ByteView key) {
    const auto kem = unwrap(crypto::openssl::storage_recipient(key), "the vault public key");
    auto tag = kem == crypto::openssl::StorageKem::ml_kem_768
                   ? cbor::Value::text(std::string(crypto::openssl::storage_name(kem)))
                   : cbor::Value::unsigned_integer(crypto::openssl::hpke_suite.kem);
    return unwrap(
        cbor::encode(cbor::Value::map({{cbor::Value::integer(1), std::move(tag)},
                                       {cbor::Value::integer(2), cbor::Value::bytes(key)}})),
        "encoding the vault public key");
}

std::optional<Bytes> decode_vault_public_key(ByteView file) {
    const auto value = cbor::decode(file);
    if (!value || value->as_map() == nullptr || value->as_map()->size() != 2) {
        return std::nullopt;
    }
    const auto* tag = value->find(1);
    const auto* key = value->find(2);
    if (!tag || !key || !key->as_bytes()) {
        return std::nullopt;
    }
    const auto kem = crypto::openssl::storage_recipient(*key->as_bytes());
    if (!kem) {
        return std::nullopt;
    }
    if (*kem == crypto::openssl::StorageKem::ml_kem_768) {
        if (!tag->as_text() || *tag->as_text() != crypto::openssl::storage_name(*kem)) {
            return std::nullopt;
        }
    } else if (tag->as_uint64() != crypto::openssl::hpke_suite.kem) {
        return std::nullopt;
    }
    return *key->as_bytes();
}

std::filesystem::path vault_directory(const Session& session) {
    return session.directory() / "vault";
}

std::filesystem::path vault_public_key_path(const Session& session) {
    return vault_directory(session) / "vault.pub";
}

std::filesystem::path default_vault_key_path(const Session& session) {
    return vault_directory(session) / "vault.key";
}

Bytes vault_public_key(const Session& session) {
    // In client mode, the server's: sealed here, opened by its key holders.
    session.fetch_vault_public_key();
    const std::filesystem::path path = vault_public_key_path(session);
    if (!std::filesystem::exists(path)) {
        throw ActionError{"this ledger has no vault key yet; create one with: kanhe vault rekey"};
    }
    auto key = decode_vault_public_key(read_file(path));
    if (!key) {
        throw ActionError{path.string() + " is not a vault public key"};
    }
    return std::move(*key);
}

crypto::openssl::StorageKey load_storage_key(const std::filesystem::path& path,
                                             const PassphraseSource& passphrase) {
    const Bytes der = read_file(path);
    if (crypto::openssl::is_encrypted_pkcs8(der)) {
        auto key = crypto::openssl::StorageKey::from_encrypted_pkcs8(der, passphrase());
        if (!key && key.error().code == Errc::verification_failed) {
            throw ActionError{"wrong passphrase for " + path.string()};
        }
        return unwrap(std::move(key), "loading the vault key " + path.string());
    }
    return unwrap(crypto::openssl::StorageKey::from_pkcs8(der),
                  "loading the vault key " + path.string());
}

void save_storage_key(const std::filesystem::path& path, const crypto::openssl::StorageKey& key,
                      const std::optional<std::string>& secret) {
    if (secret) {
        write_file(path, unwrap(key.to_encrypted_pkcs8(*secret), "encrypting the vault key"), true);
    } else {
        write_file(path, unwrap(key.to_pkcs8(), "encoding the vault key").view(), true);
    }
}

bool is_sealed_vault(ByteView file) {
    const auto value = cbor::decode(file);
    return value && is_sealed(*value);
}

namespace {

Bytes seal_box(ByteView recipient, ByteView info, ByteView aad, ByteView plain) {
    const auto sealed =
        unwrap(crypto::openssl::seal_storage(recipient, info, aad, plain),
               plain.empty() && recipient.size() == crypto::openssl::hpke_public_key_size
                   ? "sealing an empty attachment with X25519 (try ML-KEM-768)"
                   : "sealing private data");
    const auto& suite = crypto::openssl::hpke_suite;
    const bool ml_kem = recipient.size() == crypto::openssl::ml_kem_public_size;
    const auto identifier = ml_kem
                                ? cbor::Value::text(std::string(node::ml_kem_vault_suite))
                                : cbor::Value::array({cbor::Value::unsigned_integer(suite.kem),
                                                      cbor::Value::unsigned_integer(suite.kdf),
                                                      cbor::Value::unsigned_integer(suite.aead)});
    return unwrap(cbor::encode(cbor::Value::map(
                      {{cbor::Value::integer(1), cbor::Value::unsigned_integer(ml_kem ? 2 : 1)},
                       {cbor::Value::integer(2), identifier},
                       {cbor::Value::integer(3), cbor::Value::bytes(sealed.encapsulated_key)},
                       {cbor::Value::integer(4), cbor::Value::bytes(sealed.ciphertext)}})),
                  "encoding a sealed file");
}

bool matches_key(const node::SealedBox& box, const crypto::openssl::StorageKey& key) {
    return box.ml_kem == (key.kem() == crypto::openssl::StorageKem::ml_kem_768);
}

} // namespace

Bytes seal_vault(const protocol::Id& ledger, const protocol::Id& record, const Vault& vault,
                 ByteView public_key) {
    const SecureBytes plain(encode_vault_content(vault));
    return seal_box(public_key, as_bytes(vault_info), vault_aad(ledger, record), plain.view());
}

Vault open_vault_file(ByteView file, const protocol::Id& ledger, const protocol::Id& record,
                      const crypto::openssl::StorageKey* key) {
    const auto value = unwrap(cbor::decode(file), "reading the vault");
    if (!is_sealed(value)) {
        return decode_vault_content(value);
    }
    if (key == nullptr) {
        throw ActionError{"reading private record data needs the vault key"};
    }
    const auto box = node::parse_sealed_box(file);
    if (!box || !matches_key(*box, *key)) {
        throw ActionError{"unsupported or corrupted vault file for " + short_id(record)};
    }
    const auto plain = unwrap(key->open({box->encapsulated_key, box->ciphertext},
                                        as_bytes(vault_info), vault_aad(ledger, record)),
                              "opening the vault for " + short_id(record));
    return decode_vault_content(unwrap(cbor::decode(plain.view()), "reading the vault"));
}

Vault load_vault(const Session& session, const protocol::Id& record,
                 const crypto::openssl::StorageKey* key) {
    const std::filesystem::path path = session.vault_path(record);
    if (!std::filesystem::exists(path)) {
        throw ActionError{
            "this ledger holds no private data for the record (it was issued elsewhere)"};
    }
    return checked_vault(
        session, record,
        open_vault_file(read_file(path), session.state().ledger_id(), record, key));
}

Vault read_vault(const Session& session, const protocol::Id& record,
                 const VaultKeySource& vault_key) {
    if (session.remote()) {
        session.fetch_vault_public_key();
        if (!session.fetch_vault(record)) {
            throw ActionError{"the server holds no private data for the record"};
        }
    }
    const std::filesystem::path path = session.vault_path(record);
    if (std::filesystem::exists(path) && is_sealed_vault(read_file(path))) {
        const auto key = vault_key();
        return load_vault(session, record, &key);
    }
    if (std::filesystem::exists(path) && std::filesystem::exists(vault_public_key_path(session))) {
        throw ActionError{
            "the record's private data is not sealed, though this ledger has a vault key; "
            "seal it with: kanhe vault rekey"};
    }
    return load_vault(session, record, nullptr);
}

Vault read_vault(const Session& session, const protocol::Id& record,
                 const crypto::openssl::StorageKey& key) {
    if (session.remote()) {
        session.fetch_vault_public_key();
        if (!session.fetch_vault(record)) {
            throw ActionError{"the server holds no private data for the record"};
        }
    }
    return load_vault(session, record, &key);
}

protocol::Id issue_record(Session& session, const crypto::Signer& signer,
                          const IssueRequest& request, Vault* kept_vault) {
    ledger::SystemEntropy entropy;
    if (request.fields.empty()) {
        throw UsageError{"a record needs at least one field"};
    }
    Vault vault;
    for (const auto& [name, value] : request.fields) {
        vault.fields.push_back(
            {name, entropy.bytes<protocol::salt_size>(), cbor::Value::text(value)});
    }
    const auto commitment =
        unwrap(protocol::commit_fields(session.provider(), session.state().hash(), vault.fields),
               "committing to the fields");
    vault.fields = commitment.fields;

    protocol::RecordRegisterBody body;
    body.record_type = request.record_type;
    body.field_root = Bytes(commitment.root.bytes().begin(), commitment.root.bytes().end());
    body.field_count = commitment.leaves.size();
    body.supersedes = request.supersedes;
    body.sources = request.sources;
    std::vector<Bytes> kept;
    for (const std::filesystem::path& path : request.attachments) {
        const Bytes content = read_file(path);
        if (request.keep_files && content.size() > node::max_record_file) {
            throw UsageError{path.string() +
                             " is larger than a kept file may be (16 MiB): attach it without "
                             "keeping it"};
        }
        const VaultAttachment attachment{path.filename().string(),
                                         entropy.bytes<protocol::salt_size>()};
        const auto digest =
            unwrap(protocol::attachment_commitment(session.provider(), session.state().hash(),
                                                   attachment.salt, content),
                   "committing to an attachment");
        body.attachments.push_back({attachment.name, media_type_of(path), content.size(),
                                    Bytes(digest.bytes().begin(), digest.bytes().end())});
        vault.attachments.push_back(attachment);
        if (request.keep_files) {
            kept.push_back(content);
        }
    }
    // Provable values (spec v0.22): each field's value read as an integer and
    // committed with a salt of its own; the openings stay in the vault.
    if (!request.provable.empty()) {
        if (protocol::find_record_type(request.record_type) != nullptr) {
            throw UsageError{"a " + request.record_type +
                             " record has no provable values: the protocol's own types take none"};
        }
        if (request.provable.size() > protocol::max_provable_values) {
            throw UsageError{"a record has at most 64 provable values"};
        }
        using Provable = std::pair<std::string, protocol::ProvableEncoding>;
        for (const auto& [name, encoding] : request.provable) {
            if (std::ranges::count(request.provable, name, &Provable::first) > 1) {
                throw UsageError{"the field " + name + " is marked provable twice"};
            }
            const auto field = std::ranges::find(request.fields, name,
                                                 &std::pair<std::string, std::string>::first);
            if (field == request.fields.end()) {
                throw UsageError{"a provable value is one of the record's fields: it has no "
                                 "field " +
                                 name};
            }
            if (name.empty() || name.size() > protocol::max_provable_name) {
                throw UsageError{"a provable value's name is 1 to 64 bytes: " + name};
            }
            std::int64_t x = 0;
            try {
                x = provable_value_x(encoding, field->second);
            } catch (const UsageError& e) {
                throw UsageError{"the field " + name + " cannot be read as " +
                                 provable_encoding_text(encoding) + ": " + e.message};
            }
            const auto salt = entropy.bytes<opening_salt_size>();
            const Bytes s(salt.begin(), salt.end());
            body.provable.push_back({name, encoding,
                                     unwrap(protocol::range_commitment(session.provider(), s, x),
                                            "committing to the provable value " + name)});
            vault.openings.push_back({name, s, x});
        }
        std::ranges::sort(body.provable, {}, &protocol::ProvableValue::name);
        std::ranges::sort(vault.openings, {}, &protocol::RangeOpening::name);
        // Key 8's shape, as the ledger checks it.
        if (const auto shape = protocol::check_provable(body.provable, body.field_count); !shape) {
            throw UsageError{"the provable values are refused: " +
                             std::string(shape.error().detail)};
        }
    }
    if (request.metadata_value) {
        body.metadata = request.metadata_value;
    } else if (!request.metadata.empty()) {
        cbor::Map metadata;
        for (const auto& [name, value] : request.metadata) {
            metadata.push_back({cbor::Value::text(name), cbor::Value::text(value)});
        }
        body.metadata = cbor::Value::map(std::move(metadata));
    }
    // Sealed once the record's id is known, and kept with it (sent along in
    // client mode).
    const Bytes vault_key = vault_public_key(session);
    const protocol::Id ledger = session.state().ledger_id();
    SealFiles seal_files;
    if (request.keep_files) {
        seal_files = [&](const protocol::Id& record) {
            std::vector<node::SealedFile> files;
            for (std::size_t i = 0; i < kept.size(); ++i) {
                files.push_back({i, seal_record_file(ledger, record, body.attachments[i].name,
                                                     kept[i], vault_key)});
            }
            return files;
        };
    }
    // Its fields (and provable openings, spec v0.23) go to its approvers too
    // if the approval mode shows them (spec v0.20).
    const protocol::Id id = session.submit(
        signer, body, request.delegation, request.provenance, request.presence,
        [&](const protocol::Id& record) { return seal_vault(ledger, record, vault, vault_key); },
        {}, seal_files, vault.fields, vault.openings);
    if (kept_vault != nullptr) {
        *kept_vault = std::move(vault);
    }
    return id;
}

namespace {

Bytes record_file_aad(const protocol::Id& ledger, const protocol::Id& record,
                      std::string_view name) {
    Bytes aad(ledger.bytes().begin(), ledger.bytes().end());
    aad.insert(aad.end(), record.bytes().begin(), record.bytes().end());
    aad.insert(aad.end(), name.begin(), name.end());
    return aad;
}

std::string files_route(const protocol::Id& record) {
    return "/v1/vault/files/" + hex_id(record);
}

/// The salt the record's private data keeps for its attachment `name`.
const VaultAttachment* salt_of(const Vault& vault, std::string_view name) {
    const auto found = std::ranges::find(vault.attachments, name, &VaultAttachment::name);
    return found == vault.attachments.end() ? nullptr : &*found;
}

} // namespace

bool matches_attachment(const crypto::Provider& provider, crypto::HashAlg hash,
                        const protocol::Attachment& attachment, const Vault& vault,
                        ByteView content) {
    const VaultAttachment* salt = salt_of(vault, attachment.name);
    if (salt == nullptr || content.size() != attachment.size) {
        return false;
    }
    const auto digest = protocol::attachment_commitment(provider, hash, salt->salt, content);
    return digest && std::ranges::equal(digest->bytes(), attachment.commitment);
}

Bytes open_sealed_file(ByteView sealed, const protocol::Id& ledger, const protocol::Id& record,
                       std::string_view name, const crypto::openssl::StorageKey& key) {
    const auto box = node::parse_sealed_box(sealed);
    if (!box || !matches_key(*box, key)) {
        throw ActionError{"the kept copy of " + std::string(name) + " is damaged"};
    }
    const auto plain =
        unwrap(key.open({box->encapsulated_key, box->ciphertext}, as_bytes(record_file_info),
                        record_file_aad(ledger, record, name)),
               "opening the kept copy of " + std::string(name));
    return Bytes(plain.view().begin(), plain.view().end());
}

Bytes seal_record_file(const protocol::Id& ledger, const protocol::Id& record,
                       std::string_view name, ByteView content, ByteView public_key) {
    return seal_box(public_key, as_bytes(record_file_info), record_file_aad(ledger, record, name),
                    content);
}

protocol::RecordRegisterBody registration_of(const Session& session, const protocol::Id& record) {
    const auto index = session.state().statement_index(record);
    if (!index || session.state().record(record) == nullptr) {
        throw ActionError{"no record " + short_id(record) + " on this ledger"};
    }
    const protocol::SignedStatement statement = session.statement(*index);
    const auto* body = std::get_if<protocol::RecordRegisterBody>(&statement.statement.body);
    if (body == nullptr) {
        throw ActionError{"the entry of record " + short_id(record) + " is no registration"};
    }
    return *body;
}

std::vector<RecordFile> record_files(const Session& session, const protocol::Id& record) {
    const protocol::RecordRegisterBody body = registration_of(session, record);
    std::vector<std::uint64_t> kept;
    if (session.remote()) {
        const Bytes answer = session.request("GET", files_route(record));
        const auto j = Json::parse(answer.begin(), answer.end(), nullptr, false);
        if (j.is_object() && j.contains("files") && j["files"].is_array()) {
            for (const auto& i : j["files"]) {
                if (i.is_number_unsigned()) {
                    kept.push_back(i.get<std::uint64_t>());
                }
            }
        }
    } else {
        kept = node::kept_record_files(session.directory(), record);
    }
    std::vector<RecordFile> out;
    for (std::size_t i = 0; i < body.attachments.size(); ++i) {
        out.push_back({i, body.attachments[i], std::ranges::contains(kept, i)});
    }
    return out;
}

RecordFile record_file(const Session& session, const protocol::Id& record, std::string_view name) {
    const std::vector<RecordFile> files = record_files(session, record);
    for (const RecordFile& f : files) {
        if (f.attachment.name == name) {
            return f;
        }
    }
    for (const RecordFile& f : files) {
        if (std::to_string(f.index) == name) {
            return f;
        }
    }
    throw UsageError{"record " + short_id(record) + " attaches no file named " + std::string(name)};
}

Bytes open_record_file(const Session& session, const protocol::Id& record, const RecordFile& file,
                       const Vault& vault, const crypto::openssl::StorageKey& key) {
    Bytes sealed;
    if (session.remote()) {
        sealed = session.request("GET", files_route(record) + "/" + std::to_string(file.index));
    } else {
        const auto path = node::record_file_path(session.directory(), record, file.index);
        if (!std::filesystem::exists(path)) {
            throw ActionError{"no copy of " + file.attachment.name + " is kept"};
        }
        sealed = read_file(path);
    }
    Bytes content =
        open_sealed_file(sealed, session.state().ledger_id(), record, file.attachment.name, key);
    if (!matches_attachment(session.provider(), session.state().hash(), file.attachment, vault,
                            content)) {
        throw ActionError{"the kept copy of " + file.attachment.name +
                          " is not the file the record committed to"};
    }
    return content;
}

bool keep_record_file(Session& session, const protocol::Id& record, const RecordFile& file,
                      const Vault& vault, ByteView content) {
    if (content.size() > node::max_record_file) {
        throw UsageError{"the file is larger than a kept file may be (16 MiB)"};
    }
    if (!matches_attachment(session.provider(), session.state().hash(), file.attachment, vault,
                            content)) {
        throw ActionError{"that is not the file the record committed to as " +
                          file.attachment.name};
    }
    if (file.kept) {
        return false;
    }
    const Bytes sealed = seal_record_file(session.state().ledger_id(), record, file.attachment.name,
                                          content, vault_public_key(session));
    if (session.remote()) {
        static_cast<void>(session.request("PUT",
                                          files_route(record) + "/" + std::to_string(file.index),
                                          sealed, "application/cbor"));
        return true;
    }
    session.require_primary();
    unwrap(node::store_record_file(session.directory(), record, {file.index, sealed}),
           "keeping " + file.attachment.name);
    return true;
}

bool remove_record_file(Session& session, const protocol::Id& record, const RecordFile& file) {
    if (session.remote()) {
        if (!file.kept) {
            return false;
        }
        static_cast<void>(
            session.request("DELETE", files_route(record) + "/" + std::to_string(file.index)));
        return true;
    }
    session.require_primary();
    return node::remove_record_file(session.directory(), record, file.index);
}

std::string_view record_type_purpose(std::string_view type) {
    if (type == "kanhe.access-request/1") {
        return "asking another ledger for a record (access request)";
    }
    if (type == "kanhe.access-grant/1") {
        return "granting such a request (access grant)";
    }
    if (type == "kanhe.access-receipt/1") {
        return "acknowledging what was delivered (access accept)";
    }
    if (type == "kanhe.contract-consent/1") {
        return "consenting to a call on a contract instance elsewhere (contract consent)";
    }
    if (type == "kanhe.claim/1") {
        return "confirming a condition on another record's fields, without them (claim issue)";
    }
    if (type == "kanhe.membership/1") {
        return "a trust node's word on who runs another ledger (trust member add)";
    }
    if (type == "kanhe.script/1") {
        return "a person's approval, in person, of one version of a script, by its files "
               "(script approve)";
    }
    return {};
}

Json vault_json(const protocol::Id& record, const Vault& vault) {
    Json fields = Json::object();
    for (const protocol::RecordField& f : vault.fields) {
        fields[f.name] = cbor_json(f.value);
    }
    Json attachments = Json::array();
    for (const VaultAttachment& a : vault.attachments) {
        attachments.push_back(a.name);
    }
    return {{"record", id_json(record)}, {"fields", fields}, {"attachments", attachments}};
}

} // namespace kanhe::client
