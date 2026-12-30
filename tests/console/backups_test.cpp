// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <format>
#include <future>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/access.hpp>
#include <kanhe/client/backups.hpp>
#include <kanhe/client/records.hpp>
#include <kanhe/client/session.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/storage.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/backup.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/storage.hpp>
#include <kanhe/node/record_files.hpp>

#include "actions.hpp"

namespace console_tests {

TEST_CASE("backups settle a rotated long-term log key before signing",
          "[console][backups][long-term]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string code = f.made["recovery_code"].get<std::string>();
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);

    const auto next_log = kanhe::crypto::openssl::KeyPair::generate(console::long_term_algorithm);
    REQUIRE(next_log);
    f.w.keys.seal(console::next_log_key_name, *next_log);

    const auto root = f.w.keys.open(console::root_key_name);
    kanhe::protocol::Statement rot;
    rot.ledger_id = served.session.state().ledger_id();
    rot.actor_id = rot.ledger_id;
    rot.issued_at = f.w.clock.now();
    rot.nonce = f.w.entropy.bytes<16>();
    rot.body = kanhe::protocol::LedgerRotateLogKeyBody{next_log->public_key()};
    const auto signed_rot =
        kanhe::protocol::sign_statement(root, provider(), served.session.ledger().hash(), rot);
    REQUIRE(signed_rot);
    REQUIRE(served.session.ledger().submit(signed_rot->encoded));

    // Backing up immediately (before any /home or /approvals request settled
    // `log-next`) settles `log-next` to `log` and signs the backup cleanly.
    const auto made = f.w.post_as("/console/api/backup", nlohmann::json::object(), owner);
    INFO(body(made));
    REQUIRE(made.status == 200);
    CHECK(f.w.keys.open(console::log_key_name).public_key() == next_log->public_key());

    std::vector<std::filesystem::path> files;
    for (const auto& e : std::filesystem::directory_iterator(folder.path)) {
        files.push_back(e.path());
    }
    REQUIRE(files.size() == 1);
    TempDirectory elsewhere;
    const auto restored = console::restore_sealed_backup(kanhe::client::read_file(files[0]), code,
                                                         elsewhere.path / "ledger");
    REQUIRE(restored);
    CHECK(restored->is_signed);
}

#if defined(BO_PROGRAM)

TEST_CASE("backups: a restore writes only the files a backup holds, by their names",
          "[console][backups]") {
    for (const char* path : {"vault/vault.pub", "witnesses.json", "console/users.json",
                             "console/projects.json", "console/slots/recovery.p8",
                             "console/slots/passkey-AbC_4-x.p8", "console/keys/witness.sealed"}) {
        INFO(path);
        CHECK(kanhe::client::backup_path_allowed(path));
    }
    // A name with ".." in it, even inside one name (found by fuzzing), a
    // hidden one, another folder, or not a name a console writes.
    for (const char* path :
         {"", "/etc/passwd", "console/slots/passkey-AbC_4-..p-x.p8", "console/slots/../x.p8",
          "console/keys/../../x.sealed", "console/slots/.hidden.p8", "console/slots/..p8",
          "vault\\vault.pub", "console/users.json/", "console/slots/a b.p8", "console/other.json",
          "vault/files/00/1.cbor"}) {
        INFO(path);
        CHECK_FALSE(kanhe::client::backup_path_allowed(path));
    }
}

TEST_CASE("backups copy the roster and projects under one console lock",
          "[console][backups][projects]") {
    TempDirectory dir;
    const auto state = dir.path / "console";
    put(state / "users.json", {1});
    std::future<std::vector<kanhe::ledger::BackupFile>> collecting;
    {
        const auto lock = kanhe::ledger::DirectoryLock::acquire(state);
        REQUIRE(lock);
        collecting = std::async(std::launch::async,
                                [&] { return kanhe::client::backup_files(dir.path, false, true); });
        CHECK(collecting.wait_for(std::chrono::milliseconds(80)) == std::future_status::timeout);
        put(state / "users.json", {2});
        put(state / "projects.json", {3});
    }
    const auto files = collecting.get();
    REQUIRE(files.size() == 2);
    CHECK(files[0].path == "console/users.json");
    CHECK(files[0].content == kanhe::Bytes{2});
    CHECK(files[1].path == "console/projects.json");
    CHECK(files[1].content == kanhe::Bytes{3});
}

TEST_CASE("a damaged project file cannot replace a good backup or pass a restore drill",
          "[console][backups][projects]") {
    using namespace kanhe;
    FirstRunWorld f;
    Served served(f);
    const auto& dir = served.session.directory();
    const auto& logbook = served.session.ledger();
    const auto code = f.made["recovery_code"].get<std::string>();
    const auto key = f.w.keys.open("log");
    const auto slot = client::read_file(f.w.state / "slots" / "recovery.p8");
    const auto now = f.w.clock.now();
    TempDirectory folder;
    const auto write = [&] {
        return console::write_sealed_backup(logbook, provider(), dir, f.w.keys, key, folder.path,
                                            now);
    };
    // A backup made before the first project remains usable.
    const auto path = write();
    const auto original = client::read_file(path);
    REQUIRE(console::check_sealed_backup(original, code, provider(), dir));
    auto files = client::backup_files(dir, true, true);

    // A second attempt in the same second would reuse the name.
    const auto malformed = as_bytes(R"({"version":1,"projects":[{}],"notifications":[]})");
    client::write_file(f.w.state / "projects.json", malformed, true);
    CHECK_THROWS_AS(write(), std::runtime_error);
    CHECK(client::read_file(path) == original);

    // Even if a different writer signed and sealed the broken state, a
    // failed restore must clean up files it already replayed.
    const auto refuse = [&] {
        std::ostringstream plain;
        REQUIRE(ledger::write_backup(logbook, provider(), files, now, plain, &key));
        const auto sealed = console::seal_backup(as_bytes(plain.str()), logbook.id(), now,
                                                 f.w.keys.recipient(), slot);
        const auto drill = console::check_sealed_backup(sealed, code, provider(), dir);
        REQUIRE_FALSE(drill);
        CHECK(drill.error().code == Errc::malformed);
        TempDirectory target;
        const auto restored = console::restore_sealed_backup(sealed, code, target.path);
        REQUIRE_FALSE(restored);
        CHECK(restored.error().code == Errc::malformed);
        CHECK_FALSE(std::filesystem::exists(target.path));
    };
    files.push_back({"console/projects.json", Bytes(malformed.begin(), malformed.end())});
    refuse();
    const auto blank = as_bytes(R"({"version":1,"projects":[],"notifications":[]})");
    files.back().content.assign(blank.begin(), blank.end());
    files.push_back(files.back());
    refuse();
}

TEST_CASE("upgrading a sealed backup preserves private data, relay and pending request keys",
          "[console][backups]") {
    using namespace kanhe;
    FirstRunWorld f;
    Served served(f);
    const auto owner = f.made["session"].get<std::string>();
    const auto code = f.made["recovery_code"].get<std::string>();
    const auto id = register_photo(f, owner, "a photo");
    const auto request = crypto::openssl::HpkeKey::generate();
    const auto relay = crypto::openssl::HpkeKey::generate();
    REQUIRE(request);
    REQUIRE(relay);
    f.w.keys.seal_hpke_key("relay", *relay);
    put(client::request_key_path(f.w.dir.path, id),
        client::seal_request_key(*f.w.keys.vault_public_key(), id, *request));
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);
    REQUIRE(f.w.post_as("/console/api/backup", nlohmann::json::object(), owner).status == 200);
    const auto backup = client::read_file(std::filesystem::directory_iterator(folder.path)->path());
    TempDirectory target;
    const auto upgraded =
        console::restore_with_new_storage(backup, code, target.path, std::nullopt);
    CHECK(upgraded.vault.records == 1);
    CHECK(upgraded.vault.files == 1);
    CHECK(upgraded.vault.request_keys == 1);
    const auto directory = target.path / "console";
    CHECK_FALSE(console::load_settings(directory).backup_folder);
    CHECK(console::load_settings(f.w.dir.path / "console").backup_folder == folder.path.string());
    console::KeyStore store(directory);
    REQUIRE(store.slots().size() == 1);
    CHECK_FALSE(store.unlock({console::SlotKind::recovery, {}}, code));
    REQUIRE(store.unlock({console::SlotKind::recovery, {}}, upgraded.recovery_code));
    CHECK(std::ranges::equal(store.open_hpke_key("relay").public_key(), relay->public_key()));
    const auto key = store.open_vault_key();
    CHECK(key.kem() == crypto::openssl::StorageKem::ml_kem_768);
    const auto opened = client::open_request_key(
        client::read_file(client::request_key_path(target.path, id)), id, key);
    CHECK(std::ranges::equal(opened.public_key(), request->public_key()));
    client::Session session(target.path);
    const auto fields = client::load_vault(session, id, &key);
    CHECK(fields.fields.size() == 2);
    const auto file = client::read_file(node::record_file_path(target.path, id, 0));
    const auto photo =
        client::open_sealed_file(file, session.state().ledger_id(), id, "photo.jpg", key);
    CHECK(std::ranges::equal(photo, as_bytes("a photo")));
    CHECK_THROWS(client::open_sealed_file(file, session.state().ledger_id(), id, "photo.jpg",
                                          f.w.keys.open_vault_key()));
}

TEST_CASE("backups: sealed for the recovery code, written once a day, restored with the console",
          "[console][backups]") {
    FirstRunWorld f;
    Served served(f);
    // The initial account was created with the ledger clock during setup.
    // Issue the test session after that instant on the manual clock.
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto owner = f.w.sessions.create("Alice");
    const std::string code = f.made["recovery_code"].get<std::string>();
    TempDirectory folder;
    REQUIRE(f.w.post_as("/console/api/projects",
                        {{"action", "create_project"}, {"title", "Keep the project"}}, owner)
                .status == 200);
    const auto projects = kanhe::client::read_file(f.w.state / "projects.json");
    // Span several read-back blocks and finish with a partial block. Vault
    // files are opaque here, including embedded zeros and non-text bytes.
    const auto attachment = std::filesystem::path("vault/files") / std::string(64, 'a') / "0.cbor";
    kanhe::Bytes content(48 * 1024 + 17, 0);
    content.front() = 0xff;
    content.back() = 0x81;
    put(served.session.directory() / attachment, content);
    // Without a folder, nothing to back up to.
    CHECK(f.w.post_as("/console/api/backup", nlohmann::json::object(), owner).status == 409);
    REQUIRE(f.w.post_as("/console/api/settings", {{"backup_folder", folder.path.string()}}, owner)
                .status == 200);
    const auto made = f.w.post_as("/console/api/backup", nlohmann::json::object(), owner);
    INFO(body(made));
    REQUIRE(made.status == 200);
    const auto view = json_of(made);
    CHECK(view["overdue"] == false);
    std::vector<std::filesystem::path> files;
    for (const auto& e : std::filesystem::directory_iterator(folder.path)) {
        files.push_back(e.path());
    }
    REQUIRE(files.size() == 1);
    CHECK(files[0].extension() == ".kanhebackup");
    const auto sealed = kanhe::client::read_file(files[0]);
    CHECK(console::sealed_backup_info(sealed).ledger == served.session.state().ledger_id());
    // Home shows it; a member may not back up.
    CHECK(json_of(f.w.get("/console/api/home", owner))["backup"]["file"] ==
          files[0].filename().string());
    const std::string member = f.w.session_for("Mel", console::Role::member);
    CHECK(f.w.post_as("/console/api/backup", nlohmann::json::object(), member).status == 403);

    // Only the recovery code opens it.
    CHECK_THROWS(console::open_sealed_backup(sealed, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA"));
    CHECK_THROWS(console::open_sealed_backup(sealed, "not a code"));
    auto damaged = sealed;
    damaged[damaged.size() - 3] ^= 1;
    CHECK_THROWS(console::open_sealed_backup(damaged, code));
    const auto plain = console::open_sealed_backup(sealed, code);
    REQUIRE_FALSE(plain.empty());

    // A correctly sealed envelope is no guarantee that it describes the
    // ledger backup inside. A rejected restore must preserve an empty target.
    const auto header = console::sealed_backup_info(sealed);
    const auto slot =
        kanhe::client::read_file(served.session.directory() / "console" / "slots" / "recovery.p8");
    const auto inconsistent =
        console::seal_backup(plain, header.ledger, header.created + 1, f.w.keys.recipient(), slot);
    const auto drill =
        console::check_sealed_backup(sealed, code, provider(), served.session.directory());
    REQUIRE(drill);
    CHECK(drill->restored.is_signed);
    CHECK(drill->restored.size == served.session.ledger().size());
    CHECK(drill->local_entries == drill->restored.size);
    CHECK_FALSE(
        console::check_sealed_backup(inconsistent, code, provider(), served.session.directory()));
    TempDirectory empty;
    REQUIRE(std::filesystem::create_directory(empty.path));
    const auto permissions = std::filesystem::perms::owner_all | std::filesystem::perms::group_exec;
    std::filesystem::permissions(empty.path, permissions);
    const auto rejected = console::restore_sealed_backup(inconsistent, code, empty.path);
    REQUIRE_FALSE(rejected);
    CHECK(rejected.error().code == kanhe::Errc::verification_failed);
    CHECK(std::filesystem::is_empty(empty.path));
    CHECK(std::filesystem::status(empty.path).permissions() == permissions);

    // Restored elsewhere: the ledger, audited, with its console's users and keys.
    TempDirectory elsewhere;
    const auto restored = console::restore_sealed_backup(sealed, code, elsewhere.path / "ledger");
    REQUIRE(restored);
    CHECK(restored->is_signed);
    CHECK(kanhe::client::read_file(elsewhere.path / "ledger" / attachment) == content);
    CHECK(kanhe::client::read_file(elsewhere.path / "ledger/console/projects.json") == projects);
    {
        kanhe::client::Session session(kanhe::client::Location{elsewhere.path / "ledger"});
        CHECK(session.ledger().audit());
        CHECK(session.state().ledger_id() == served.session.state().ledger_id());
    }
    const auto people = console::load_people(elsewhere.path / "ledger" / "console");
    REQUIRE(people.users.size() == 1);
    CHECK(people.users[0].name == "Alice");
    console::KeyStore keys(elsewhere.path / "ledger" / "console");
    CHECK(keys.unlock({console::SlotKind::recovery, {}}, code));
    CHECK(keys.open("owner").public_key() == f.w.keys.open("owner").public_key());
    // Not over a ledger.
    CHECK_FALSE(console::restore_sealed_backup(sealed, code, elsewhere.path / "ledger"));

    // Pruning: the newest 7, then the newest of each of 4 weeks before.
    TempDirectory many;
    const auto id = served.session.state().ledger_id();
    const std::string prefix = "kanhe-" + kanhe::to_hex(id.bytes()).substr(0, 12) + "-";
    std::vector<std::string> names;
    for (int day = 0; day < 40; ++day) {
        // 2026-09-01 plus `day` days.
        const auto date =
            std::chrono::sys_days{std::chrono::year{2026} / 9 / 1} + std::chrono::days{day};
        const std::chrono::year_month_day ymd{date};
        // Made before the rename, the older ones have the old extension.
        names.push_back(prefix +
                        std::format("{:04}{:02}{:02}-010000", static_cast<int>(ymd.year()),
                                    static_cast<unsigned>(ymd.month()),
                                    static_cast<unsigned>(ymd.day())) +
                        (day < 20 ? ".cexbackup" : ".kanhebackup"));
        put(many.path / names.back(), {1, 2, 3});
    }
    put(many.path / "someone-elses.cexbackup", {1});
    const auto removed = console::prune_backups(many.path, id);
    std::size_t left = 0;
    for (const auto& e : std::filesystem::directory_iterator(many.path)) {
        left += e.path().filename().string().starts_with(prefix) ? 1U : 0U;
    }
    CHECK(left == 11);
    CHECK(removed.size() == 29);
    CHECK(std::filesystem::exists(many.path / names.back()));
    CHECK(std::filesystem::exists(many.path / "someone-elses.cexbackup"));
}

#endif

} // namespace console_tests
