// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <array>
#include <chrono>
#include <format>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <version>

#ifdef __cpp_lib_spanstream
#include <spanstream>
#endif

#include <nlohmann/json.hpp>

#include <kanhe/client/backups.hpp>
#include <kanhe/client/errors.hpp>
#include <kanhe/client/readiness.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/merkle.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/record_log.hpp>
#include <kanhe/ledger/storage.hpp>
#include <kanhe/node/peers.hpp>

#include "project_validation.hpp"
#include "responses.hpp"

namespace kanhe::console {

namespace {

using crypto::openssl::StorageKem;

constexpr std::string_view magic = "kanhe-sealed-backup";
constexpr std::string_view seal_info = "Kanhe sealed backup v1";
constexpr std::string_view status_file = "backups.json";
constexpr protocol::Timestamp week = 7 * 24 * 60 * 60'000;

Bytes aad_of(const protocol::Id& ledger, protocol::Timestamp created, ByteView slot) {
    Bytes out(ledger.bytes().begin(), ledger.bytes().end());
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>(created >> static_cast<unsigned>(shift)));
    }
    out.insert(out.end(), slot.begin(), slot.end());
    return out;
}

struct Parts {
    SealedBackupInfo info;
    Bytes slot;
    crypto::openssl::HpkeSealed sealed;
};

Parts parts_of(ByteView file) {
    const auto value = cbor::decode(file);
    auto bytes = [&](std::int64_t key) -> const Bytes& {
        const cbor::Value* v = value ? value->find(key) : nullptr;
        if (v == nullptr || v->as_bytes() == nullptr) {
            throw std::runtime_error("this is not a console's sealed backup");
        }
        return *v->as_bytes();
    };
    const cbor::Value* name = value ? value->find(1) : nullptr;
    const cbor::Value* version = value ? value->find(2) : nullptr;
    const cbor::Value* created = value ? value->find(4) : nullptr;
    const auto format = version ? version->as_uint64().value_or(0) : 0;
    if (!value || !value->as_map() || value->as_map()->size() != 7 || name == nullptr ||
        name->as_text() == nullptr || *name->as_text() != magic || (format != 1 && format != 2) ||
        created == nullptr || !created->as_uint64()) {
        throw std::runtime_error("this is not a console's sealed backup");
    }
    const auto ledger = protocol::to_id(bytes(3));
    const auto kem = format == 2 ? StorageKem::ml_kem_768 : StorageKem::x25519;
    const auto enc_size =
        format == 2 ? crypto::openssl::ml_kem_ciphertext_size + crypto::openssl::storage_nonce_size
                    : crypto::openssl::hpke_public_key_size;
    if (!ledger || bytes(5).empty() || bytes(6).size() != enc_size ||
        bytes(7).size() < crypto::openssl::storage_tag_size) {
        throw std::runtime_error("this is not a console's sealed backup");
    }
    return {{*ledger, *created->as_uint64(), kem}, bytes(5), {bytes(6), bytes(7)}};
}

/// "kanhe-<12 hex>-": the start of a ledger's backups' names.
std::string prefix_of(const protocol::Id& ledger) {
    return "kanhe-" + to_hex(ledger.bytes()).substr(0, 12) + "-";
}

std::string name_of_backup(const protocol::Id& ledger, protocol::Timestamp created) {
    using namespace std::chrono;
    const sys_seconds at{seconds(created / 1000)};
    const sys_days day = floor<days>(at);
    const year_month_day ymd{day};
    const auto rest = at - day;
    return prefix_of(ledger) +
           std::format("{:04}{:02}{:02}-{:02}{:02}{:02}", static_cast<int>(ymd.year()),
                       static_cast<unsigned>(ymd.month()), static_cast<unsigned>(ymd.day()),
                       duration_cast<hours>(rest).count(),
                       duration_cast<minutes>(rest).count() % 60, rest.count() % 60) +
           std::string(sealed_backup_extension);
}

/// The time a backup's name gives ("YYYYMMDD-HHMMSS", UTC), in ms.
std::optional<protocol::Timestamp> time_in_name(std::string_view text) {
    using namespace std::chrono;
    if (text.size() != 15 || text[8] != '-') {
        return std::nullopt;
    }
    auto number = [&](std::size_t at, std::size_t n) -> std::optional<int> {
        int v = 0;
        for (std::size_t i = at; i < at + n; ++i) {
            if (text[i] < '0' || text[i] > '9') {
                return std::nullopt;
            }
            v = v * 10 + (text[i] - '0');
        }
        return v;
    };
    const auto y = number(0, 4);
    const auto mo = number(4, 2);
    const auto d = number(6, 2);
    const auto h = number(9, 2);
    const auto mi = number(11, 2);
    const auto se = number(13, 2);
    if (!y || !mo || !d || !h || !mi || !se) {
        return std::nullopt;
    }
    const year_month_day ymd{year{*y}, month{static_cast<unsigned>(*mo)},
                             day{static_cast<unsigned>(*d)}};
    if (!ymd.ok() || *h > 23 || *mi > 59 || *se > 59) {
        return std::nullopt;
    }
    const auto at = sys_days{ymd} + hours{*h} + minutes{*mi} + seconds{*se};
    return static_cast<protocol::Timestamp>(
        duration_cast<milliseconds>(at.time_since_epoch()).count());
}

} // namespace

Bytes seal_backup(ByteView plain, const protocol::Id& ledger, protocol::Timestamp created,
                  ByteView node_public, ByteView recovery_slot) {
    const auto kem = crypto::openssl::storage_recipient(node_public);
    if (!kem || recovery_slot.empty()) {
        throw std::runtime_error("invalid backup recipient or recovery slot");
    }
    const bool pq = *kem == StorageKem::ml_kem_768;
    auto sealed = crypto::openssl::seal_storage(
        node_public, as_bytes(seal_info), aad_of(ledger, created, pq ? recovery_slot : ByteView{}),
        plain);
    if (!sealed) {
        throw std::runtime_error("sealing the backup failed");
    }
    using cbor::Value;
    cbor::Map envelope{{Value::integer(1), Value::text(std::string(magic))},
                       {Value::integer(2), Value::integer(pq ? 2 : 1)},
                       {Value::integer(3), Value::bytes(ledger.bytes())},
                       {Value::integer(4), Value::unsigned_integer(created)},
                       {Value::integer(5), Value::bytes(recovery_slot)},
                       {Value::integer(6), Value::bytes(std::move(sealed->encapsulated_key))}};
    // An initializer list would copy the entire ciphertext.
    envelope.push_back({Value::integer(7), Value::bytes(std::move(sealed->ciphertext))});
    auto encoded = cbor::encode(Value::map(std::move(envelope)));
    if (!encoded) {
        throw std::runtime_error("encoding the sealed backup failed");
    }
    return std::move(*encoded);
}

SealedBackupInfo sealed_backup_info(ByteView file) {
    return parts_of(file).info;
}

namespace {

struct OpenedBackup {
    SealedBackupInfo info;
    SecureBytes plain;
    Bytes recipient;
    Bytes slot;
};

OpenedBackup open_backup(ByteView file, std::string_view recovery_code) {
    Parts parts = parts_of(file);
    const auto code = canonical_recovery_code(recovery_code);
    if (!code) {
        throw std::runtime_error("that is not a recovery code");
    }
    auto node = crypto::openssl::StorageKey::from_encrypted_pkcs8(parts.slot, *code);
    if (!node || node->kem() != parts.info.storage) {
        throw std::runtime_error("the recovery code does not open this backup");
    }
    auto plain = node->open(
        parts.sealed, as_bytes(seal_info),
        aad_of(parts.info.ledger, parts.info.created,
               parts.info.storage == StorageKem::ml_kem_768 ? ByteView(parts.slot) : ByteView{}));
    if (!plain) {
        throw std::runtime_error("the backup is damaged: it does not open");
    }
    return {parts.info, std::move(*plain),
            Bytes(node->public_key().begin(), node->public_key().end()), std::move(parts.slot)};
}

// Borrow the authenticated bytes for the lifetime of the reader. Older
// standard libraries lack C++23 span streams and need an owning buffer.
auto archive_input(ByteView bytes) {
#ifdef __cpp_lib_spanstream
    return std::ispanstream(std::span(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
#else
    return std::istringstream(std::string(bytes.begin(), bytes.end()));
#endif
}

bool matches_written_file(const std::filesystem::path& file, ByteView expected) {
    std::ifstream in(file, std::ios::binary);
    std::array<std::uint8_t, 16 * 1024> block;
    while (!expected.empty()) {
        const auto part = expected.first(std::min(block.size(), expected.size()));
        if (!in.read(reinterpret_cast<char*>(block.data()),
                     static_cast<std::streamsize>(part.size())) ||
            !std::ranges::equal(part, std::span(block).first(part.size()))) {
            return false;
        }
        expected = expected.subspan(part.size());
    }
    return in.peek() == std::char_traits<char>::eof() && !in.bad();
}

// Archives predating shared projects omit this file. A present workspace
// must be readable by the console, both in a drill and in a real restore.
struct CheckProjects {
    bool seen = false;

    Status operator()(const ledger::BackupFile& file) {
        if (file.path != "console/projects.json") {
            return {};
        }
        if (std::exchange(seen, true)) {
            return fail(Errc::malformed, "duplicate console/projects.json in the backup");
        }
        try {
            static_cast<void>(planning::parse_state(file.content));
        } catch (const ProjectError&) {
            return fail(Errc::malformed, "the saved console/projects.json is damaged");
        }
        return {};
    }
};

Result<ledger::BackupSummary> check_archive(std::istream& in, const crypto::Provider& provider,
                                            ByteView recipient, ByteView slot) {
    ledger::MemoryFileSystem fs;
    ledger::SystemClock clock;
    bool found_key = false;
    bool found_slot = false;
    CheckProjects check_projects;
    auto result =
        ledger::restore_backup(in, fs, clock, provider, [&](const ledger::BackupFile& f) -> Status {
            if (!client::backup_path_allowed(f.path)) {
                return fail(Errc::rejected, "a file outside the ledger's");
            }
            if (f.path == "console/node.pub") {
                const auto key =
                    client::decode_node_recipient(std::string(f.content.begin(), f.content.end()));
                if (found_key || !key || !std::ranges::equal(*key, recipient)) {
                    return fail(Errc::verification_failed, "the saved console key does not match");
                }
                found_key = true;
            }
            if (f.path == "console/slots/recovery.p8") {
                if (found_slot || !std::ranges::equal(f.content, slot)) {
                    return fail(Errc::verification_failed,
                                "the saved recovery slot does not match");
                }
                found_slot = true;
            }
            return check_projects(f);
        });
    if (!result) {
        return result;
    }
    if (!result->is_signed || !found_key || !found_slot) {
        return fail(Errc::verification_failed,
                    "missing the backup signature, console key or recovery slot");
    }
    return result;
}

} // namespace

Bytes open_sealed_backup(ByteView file, std::string_view recovery_code) {
    const auto opened = open_backup(file, recovery_code);
    return Bytes(opened.plain.view().begin(), opened.plain.view().end());
}

Result<BackupCheck> check_sealed_backup(ByteView file, std::string_view recovery_code,
                                        const crypto::Provider& provider,
                                        const std::filesystem::path& directory) {
    const auto opened = open_backup(file, recovery_code);
    auto in = archive_input(opened.plain.view());
    auto result = check_archive(in, provider, opened.recipient, opened.slot);
    if (!result) {
        return std::unexpected(result.error());
    }
    if (result->ledger_id != opened.info.ledger || result->created != opened.info.created) {
        return fail(Errc::verification_failed, "the backup does not match its sealed header");
    }
    // A normal session recovers interrupted writes and vault rotations.
    // A drill must leave both alone, even if the two histories disagree.
    auto fs = ledger::PosixFileSystem::read_only(directory);
    const auto local = ledger::RecordLog::open_to_read(fs, "statements");
    if (!local) {
        return std::unexpected(local.error());
    }
    const auto first = local->read(0);
    if (!first) {
        return std::unexpected(first.error());
    }
    const auto entry = protocol::decode_log_entry(*first);
    if (!entry) {
        return std::unexpected(entry.error());
    }
    const auto genesis = protocol::parse_statement(provider, entry->statement);
    if (!genesis || genesis->id != result->ledger_id) {
        return fail(Errc::verification_failed, "the backup belongs to another ledger");
    }
    if (result->size > local->count()) {
        return fail(Errc::verification_failed, "the backup is ahead of the local ledger");
    }
    merkle::CompactRange history(provider, genesis->hash_alg);
    Bytes scratch;
    for (std::uint64_t i = 0; i < result->size; ++i) {
        const auto bytes = local->view(i, scratch);
        if (!bytes) {
            return std::unexpected(bytes.error());
        }
        if (const auto added = history.append(*bytes); !added) {
            return std::unexpected(added.error());
        }
    }
    const auto root = history.root();
    if (!root || !result->root || *root != *result->root) {
        return fail(Errc::verification_failed, "the backup does not match the local history");
    }
    return BackupCheck{std::move(*result), local->count()};
}

BackupStatus load_backup_status(const std::filesystem::path& console) {
    BackupStatus out;
    const std::filesystem::path file = console / status_file;
    if (!std::filesystem::exists(file)) {
        return out;
    }
    const Bytes bytes = client::read_file(file);
    const auto j = nlohmann::json::parse(bytes.begin(), bytes.end(), nullptr, false);
    if (!j.is_object()) {
        return out;
    }
    out.at = j.value("at", protocol::Timestamp{0});
    out.file = j.value("file", "");
    out.size = j.value("size", std::uint64_t{0});
    out.failed_at = j.value("failed_at", protocol::Timestamp{0});
    out.problem = j.value("problem", "");
    if (const auto it = j.find("drill"); it != j.end() && it->is_object()) {
        const auto& d = *it;
        if (d.contains("ledger_id") && d["ledger_id"].is_string() && d.contains("at") &&
            d["at"].is_number_unsigned() && d.contains("created") &&
            d["created"].is_number_unsigned() && d.contains("entries") &&
            d["entries"].is_number_unsigned()) {
            out.drill = RestoreDrill{
                d["ledger_id"].get<std::string>(), d["at"].get<protocol::Timestamp>(),
                d["created"].get<protocol::Timestamp>(), d["entries"].get<std::uint64_t>()};
        }
    }
    return out;
}

void save_backup_status(const std::filesystem::path& console, const BackupStatus& status) {
    nlohmann::json data{{"at", status.at},
                        {"file", status.file},
                        {"size", status.size},
                        {"failed_at", status.failed_at},
                        {"problem", status.problem}};
    if (const auto& d = status.drill) {
        data["drill"] = {{"ledger_id", d->ledger_id},
                         {"at", d->at},
                         {"created", d->created},
                         {"entries", d->entries}};
    }
    const std::string text = data.dump(2) + "\n";
    std::filesystem::create_directories(console);
    client::write_file(console / status_file, as_bytes(text), true);
}

std::filesystem::path write_sealed_backup(const ledger::Ledger& ledger,
                                          const crypto::Provider& provider,
                                          const std::filesystem::path& ledger_dir,
                                          const KeyStore& keys, const crypto::Signer& log_key,
                                          const std::filesystem::path& folder,
                                          protocol::Timestamp now) {
    const std::filesystem::path console = ledger_dir / "console";
    const std::filesystem::path slot = console / "slots" / "recovery.p8";
    const std::filesystem::path node_public = console / "node.pub";
    if (!std::filesystem::exists(slot) || !std::filesystem::exists(node_public)) {
        throw std::runtime_error("the console's keys are not set up: nothing to seal backups to");
    }
    const auto public_key = keys.recipient();
    // The plain backup, checked by restoring it in memory before it is sealed.
    std::ostringstream out;
    if (const auto written = ledger::write_backup(
            ledger, provider, client::backup_files(ledger_dir, true, true), now, out, &log_key);
        !written) {
        throw std::runtime_error("writing the backup: " + std::string(written.error().detail));
    }
    const std::string plain = std::move(out).str();
    const auto recovery = client::read_file(slot);
    {
        auto in = archive_input(as_bytes(plain));
        const auto checked = check_archive(in, provider, public_key, recovery);
        if (!checked) {
            throw std::runtime_error("the backup does not restore: " +
                                     std::string(checked.error().detail));
        }
    }
    const Bytes sealed =
        seal_backup(as_bytes(std::string_view(plain)), ledger.id(), now, public_key, recovery);
    std::filesystem::create_directories(folder);
    const std::filesystem::path target = folder / name_of_backup(ledger.id(), now);
    client::write_file(target, sealed, true);
    // Check every byte before pruning earlier copies.
    if (!matches_written_file(target, sealed)) {
        throw std::runtime_error("the backup written does not read back");
    }
    static_cast<void>(prune_backups(folder, ledger.id()));
    return target;
}

std::vector<std::filesystem::path> prune_backups(const std::filesystem::path& folder,
                                                 const protocol::Id& ledger) {
    const std::string prefix = prefix_of(ledger);
    // Names sort by time: the newest first.
    std::vector<std::pair<std::string, std::filesystem::path>> found;
    std::error_code ec;
    for (auto it = std::filesystem::directory_iterator(folder, ec);
         !ec && it != std::filesystem::directory_iterator(); it.increment(ec)) {
        const std::string name = it->path().filename().string();
        const auto extension = backup_extension(name);
        if (it->is_regular_file() && name.starts_with(prefix) && extension &&
            name.size() == prefix.size() + 15 + extension->size()) {
            found.emplace_back(name, it->path());
        }
    }
    std::ranges::sort(found, std::greater{});
    auto time_of = [&](const std::string& name) {
        return time_in_name(std::string_view(name).substr(prefix.size(), 15));
    };
    std::vector<std::filesystem::path> removed;
    if (found.empty()) {
        return removed;
    }
    const auto newest = time_of(found.front().first).value_or(0);
    std::map<protocol::Timestamp, bool> weeks;
    for (std::size_t i = 0; i < found.size(); ++i) {
        const auto t = time_of(found[i].first);
        if (!t) {
            continue;
        }
        bool keep = i < kept_daily;
        if (!keep) {
            const protocol::Timestamp age = newest >= *t ? newest - *t : 0;
            const protocol::Timestamp w = age / week;
            if (w >= 1 && w <= kept_weekly && !weeks.contains(w)) {
                weeks[w] = true;
                keep = true;
            }
        }
        if (!keep) {
            std::filesystem::remove(found[i].second, ec);
            if (!ec) {
                removed.push_back(found[i].second);
            }
        }
    }
    return removed;
}

Result<ledger::BackupSummary> restore_sealed_backup(ByteView file, std::string_view recovery_code,
                                                    const std::filesystem::path& dir,
                                                    const std::filesystem::path& published) {
    const auto opened = open_backup(file, recovery_code);
    auto in = archive_input(opened.plain.view());
    auto restored = client::restore_into(
        in, dir, client::BackupOrigin{opened.info.ledger, opened.info.created}, CheckProjects{});
    if (!restored) {
        return restored;
    }
    // Party tokens restored into this directory: the peers point at them.
    if (auto peers = node::load_peers(dir)) {
        bool changed = false;
        for (node::Peer& p : *peers) {
            if (!p.token_file) {
                continue;
            }
            const auto relative = std::filesystem::path("console") / "peer-tokens" /
                                  std::filesystem::path(*p.token_file).filename();
            const auto here = (published.empty() ? dir : published) / relative;
            if (std::filesystem::is_regular_file(dir / relative) &&
                *p.token_file != here.string()) {
                p.token_file = here.string();
                changed = true;
            }
        }
        if (changed) {
            if (const auto saved = node::save_peers(dir, *peers); !saved) {
                return std::unexpected(saved.error());
            }
        }
    }
    return restored;
}

// --- The console's own backups ------------------------------------------------------

BackupStatus Console::back_up_now(const std::string& by) const {
    const std::lock_guard lock(backup_mutex_);
    BackupStatus status = load_backup_status(services_.directory);
    const protocol::Timestamp now = services_.clock->now();
    std::string problem;
    std::filesystem::path written;
    try {
        const Settings settings = load_settings(services_.directory);
        const ledger::Ledger* const served = ledger();
        if (!settings.backup_folder) {
            problem = "choose a backup folder in Settings first";
        } else if (served == nullptr) {
            problem = "the console has no ledger to back up yet";
        } else if (services_.keys == nullptr || !services_.keys->unlocked()) {
            problem = "the console is locked: it backs up once unlocked";
        } else {
            settle_long_term_keys();
            const auto log = services_.keys->open("log");
            written =
                write_sealed_backup(*served, *services_.provider, services_.directory.parent_path(),
                                    *services_.keys, log, *settings.backup_folder, now);
        }
    } catch (const std::exception& e) {
        problem = e.what();
    } catch (const client::ActionError& e) {
        problem = e.message;
    }
    if (problem.empty()) {
        status.at = now;
        status.file = written.string();
        std::error_code ec;
        status.size = std::filesystem::file_size(written, ec);
        status.failed_at = 0;
        status.problem.clear();
        log_activity(by, "backups.write", {{"file", written.filename().string()}});
    } else {
        status.failed_at = now;
        status.problem = problem;
    }
    try {
        save_backup_status(services_.directory, status);
    } catch (const std::exception&) {
        // Kept in memory for this answer; the next backup writes it.
    } catch (const client::ActionError&) {
    }
    return status;
}

void Console::maybe_back_up() const {
    if (ledger() == nullptr || services_.keys == nullptr || !services_.keys->unlocked()) {
        return;
    }
    try {
        if (!load_settings(services_.directory).backup_folder) {
            return;
        }
    } catch (const std::exception&) {
        return;
    }
    const BackupStatus status = load_backup_status(services_.directory);
    const protocol::Timestamp now = services_.clock->now();
    // Once a day; after a failure, again an hour later.
    if (now - status.at >= backup_interval && now - status.failed_at >= 60 * 60'000) {
        static_cast<void>(back_up_now("console"));
    }
}

nlohmann::json Console::backup_view() const {
    return backup_view(load_backup_status(services_.directory));
}

nlohmann::json Console::backup_view(const BackupStatus& status) const {
    bool folder = false;
    try {
        folder = load_settings(services_.directory).backup_folder.has_value();
    } catch (const std::exception&) {
    }
    const protocol::Timestamp now = services_.clock->now();
    return {{"folder", folder},
            {"at", status.at > 0 ? nlohmann::json(status.at) : nlohmann::json()},
            {"file", status.file.empty()
                         ? nlohmann::json()
                         : nlohmann::json(std::filesystem::path(status.file).filename().string())},
            {"size", status.size},
            {"problem", status.problem.empty() ? nlohmann::json() : nlohmann::json(status.problem)},
            {"overdue", folder && now - status.at > 2 * backup_interval}};
}

http::Response Console::backup_route(const http::Request& request) const {
    auto who = authenticate(request);
    if (auto* refused = std::get_if<http::Response>(&who)) {
        return std::move(*refused);
    }
    const Signed& signer = std::get<Signed>(who);
    if (request.method == "GET") {
        return json(200, backup_view());
    }
    if (request.method != "POST") {
        return error(405, "unsupported", "method not allowed");
    }
    if (signer.role != Role::owner && signer.role != Role::admin) {
        return error(403, "forbidden", "only an owner or an admin backs the console up");
    }
    const BackupStatus status = back_up_now(signer.user);
    if (!status.problem.empty() && status.failed_at >= status.at) {
        return error(409, "conflict", status.problem);
    }
    return json(200, backup_view());
}

} // namespace kanhe::console
