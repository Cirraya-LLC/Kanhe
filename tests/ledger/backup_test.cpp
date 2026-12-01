// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <kanhe/client/backups.hpp>
#include <kanhe/ledger/backup.hpp>

#include "support/ledger_world.hpp"

namespace {

using namespace kanhe::test;
using kanhe::Bytes;
using kanhe::Errc;

/// A backup, signed by the log key unless `sign` is false.
std::string backup_of(World& w, const std::vector<ledger::BackupFile>& files, bool sign = true) {
    std::ostringstream out;
    const auto summary = ledger::write_backup(w.ledger(), provider(), files, t0 + day, out,
                                              sign ? &w.log_key() : nullptr);
    REQUIRE(summary);
    CHECK(summary->entries == w.ledger().size());
    CHECK(summary->is_signed == sign);
    return out.str();
}

kanhe::Result<ledger::BackupSummary> restore(const std::string& backup,
                                             ledger::MemoryFileSystem& fs,
                                             std::vector<ledger::BackupFile>* files = nullptr) {
    std::istringstream in(backup);
    ledger::ManualClock clock(t0 + day);
    return ledger::restore_backup(in, fs, clock, provider(),
                                  [&](const ledger::BackupFile& f) -> kanhe::Status {
                                      if (files != nullptr) {
                                          files->push_back(f);
                                      }
                                      return {};
                                  });
}

} // namespace

TEST_CASE("a backup restores to the same ledger", "[ledger][backup]") {
    World w;
    Cast c = build_cast(w);
    const auto record = w.ok(c.agent, agent_record(w, c, document_type));
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    w.ok(c.bob,
         w.statement(c.bob_id, c.bob_delegation, protocol::RecordEndorseBody{record, "inspector"}));
    const std::vector<ledger::BackupFile> files{{"vault/vault.pub", Bytes{1, 2, 3}},
                                                {"api-tokens", Bytes{'{', '}'}}};
    const std::string backup = backup_of(w, files);

    ledger::MemoryFileSystem fs;
    std::vector<ledger::BackupFile> restored_files;
    const auto summary = restore(backup, fs, &restored_files);
    REQUIRE(summary);
    CHECK(summary->ledger_id == w.ledger().id());
    CHECK(summary->created == t0 + day);
    CHECK(summary->checkpoints == 1);
    CHECK(summary->is_signed);
    CHECK(summary->skipped_entries == 0);
    REQUIRE(restored_files.size() == 2);
    CHECK(restored_files[0].path == "vault/vault.pub");
    CHECK(restored_files[0].content == Bytes{1, 2, 3});
    // The head, to compare with a witness.
    CHECK(summary->size == w.ledger().size());
    CHECK(*summary->root == *w.ledger().root(w.ledger().size()));
    CHECK(summary->checkpoint == w.ledger().latest_checkpoint()->checkpoint);

    ledger::ManualClock clock(t0 + day);
    auto reopened = ledger::Ledger::open(fs, clock, provider());
    REQUIRE(reopened);
    CHECK(*reopened->root(reopened->size()) == *w.ledger().root(w.ledger().size()));
    CHECK(reopened->state_proof(record));
    CHECK(reopened->audit());
}

TEST_CASE("an unsigned backup restores only the signed log", "[ledger][backup][security]") {
    World w;
    Cast c = build_cast(w);
    const auto record = w.ok(c.agent, agent_record(w, c, document_type));
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    const std::uint64_t checkpointed = w.ledger().size();
    w.ok(c.bob,
         w.statement(c.bob_id, c.bob_delegation, protocol::RecordEndorseBody{record, "inspector"}));
    const std::string backup =
        backup_of(w, {{"api-tokens", Bytes{'{', '}'}}, {"vault/vault.pub", Bytes{1}}}, false);

    // Whoever could write the file could add tokens or swap the vault key,
    // or retime what no checkpoint covers: none of that is restored.
    ledger::MemoryFileSystem fs;
    std::vector<ledger::BackupFile> files;
    const auto summary = restore(backup, fs, &files);
    REQUIRE(summary);
    CHECK_FALSE(summary->is_signed);
    CHECK(files.empty());
    CHECK(summary->skipped_files == 2);
    CHECK(summary->skipped_entries == 1);
    CHECK(summary->size == checkpointed);
    ledger::ManualClock clock(t0 + day);
    auto reopened = ledger::Ledger::open(fs, clock, provider());
    REQUIRE(reopened);
    CHECK(reopened->size() == checkpointed);
    CHECK(reopened->audit());
}

TEST_CASE("a backup's signature must be the log key's", "[ledger][backup][security]") {
    World w;
    Cast c = build_cast(w);
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    // Only the log key may sign.
    std::ostringstream out;
    const KeyPair other = key("someone else");
    CHECK(ledger::write_backup(w.ledger(), provider(), {}, t0, out, &other).error().code ==
          Errc::invalid_argument);
    // A damaged signature is refused, not taken for an unsigned backup.
    std::string backup = backup_of(w, {{"api-tokens", Bytes{'{', '}'}}});
    backup[backup.size() - 3] ^= 1;
    ledger::MemoryFileSystem fs;
    std::vector<ledger::BackupFile> files;
    const auto restored = restore(backup, fs, &files);
    REQUIRE_FALSE(restored);
    CHECK(restored.error().code == Errc::verification_failed);
    CHECK(files.empty());
}

TEST_CASE("a damaged backup is refused", "[ledger][backup][security]") {
    World w;
    Cast c = build_cast(w);
    REQUIRE(w.ledger().checkpoint(w.log_key()));
    const std::string backup = backup_of(w, {{"vault/vault.pub", Bytes(40, 7)}});

    SECTION("truncated") {
        for (const std::size_t cut : {std::size_t{3}, backup.size() / 2, backup.size() - 1}) {
            ledger::MemoryFileSystem fs;
            CHECK_FALSE(restore(backup.substr(0, cut), fs));
        }
    }
    SECTION("a file altered") {
        std::string altered = backup;
        const std::size_t at = altered.find(std::string(40, '\x07'));
        REQUIRE(at != std::string::npos);
        altered[at + 5] ^= 1;
        ledger::MemoryFileSystem fs;
        std::vector<ledger::BackupFile> files;
        const auto restored = restore(altered, fs, &files);
        REQUIRE_FALSE(restored);
        CHECK(restored.error().code == Errc::verification_failed);
        CHECK(files.empty()); // nothing handed over before the chain matched
    }
    SECTION("an entry altered") {
        std::string altered = backup;
        altered[altered.size() / 3] ^= 1;
        ledger::MemoryFileSystem fs;
        CHECK_FALSE(restore(altered, fs));
    }
    SECTION("something else") {
        ledger::MemoryFileSystem fs;
        CHECK(restore(std::string("\0\0\0\x01\xa0", 5), fs).error().code == Errc::malformed);
        CHECK(restore(backup + "x", fs).error().code != Errc{});
    }
}

TEST_CASE("backup allowlist and collection cover sources, approvals, and console follow-ups and "
          "certificates",
          "[ledger][backup]") {
    namespace client = kanhe::client;
    const std::string h64(64, 'a');
    const std::string h64b(64, 'b');
    const std::string h64c(64, 'c');
    const std::string h32(32, 'd');

    const std::string source_path = "sources/" + h64 + "/" + h64b + "." + h64c + ".cbor";
    const std::string held_path = "approvals/held/" + h64 + ".cbor";
    const std::string done_path = "approvals/done/" + h64b + ".cbor";
    const std::string followup_path = "console/follow-ups/" + h64 + ".json";
    const std::string cert_csv_path = "console/certificates/" + h32 + ".csv";

    for (const std::string& allowed :
         {source_path, held_path, done_path, followup_path, cert_csv_path}) {
        INFO(allowed);
        CHECK(client::backup_path_allowed(allowed));
    }
    for (const std::string& refused :
         {"sources/" + h64 + "/" + h64b + ".cbor",
          "sources/" + std::string(64, 'A') + "/" + h64b + "." + h64c + ".cbor",
          std::string("sources/../api-tokens"), "approvals/other/" + h64 + ".cbor",
          "approvals/held/" + h32 + ".cbor", "console/follow-ups/" + h32 + ".json",
          "console/certificates/" + h64 + ".csv",
          "console/certificates/" + std::string(32, 'D') + ".csv"}) {
        INFO(refused);
        CHECK_FALSE(client::backup_path_allowed(refused));
    }

    const auto root = std::filesystem::temp_directory_path() /
                      ("kanhe-backup-files-test-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    const auto src = root / "src";
    const auto dst = root / "dst";
    auto write_file = [](const std::filesystem::path& p, std::string_view content) {
        std::filesystem::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        REQUIRE(out);
        out << content;
        REQUIRE(out);
    };

    ledger::ManualClock clock(t0);
    ledger::SeededEntropy entropy(19);
    const KeyPair org = key("backup files org");
    const KeyPair log = key("backup files log");
    {
        auto fs = ledger::PosixFileSystem::open_directory(src);
        REQUIRE(fs);
        protocol::Statement genesis;
        genesis.issued_at = clock.now();
        genesis.nonce = entropy.bytes<16>();
        genesis.body = protocol::GenesisBody{crypto::HashAlg::sha256, "Backup Files",
                                             org.public_key(), log.public_key()};
        const auto signed_genesis =
            protocol::sign_statement(org, provider(), crypto::HashAlg::sha256, genesis);
        REQUIRE(signed_genesis);
        auto created = ledger::Ledger::create(*fs, clock, provider(), signed_genesis->encoded);
        REQUIRE(created);
        REQUIRE(created->checkpoint(log));
    }
    write_file(src / source_path, "source-proof");
    write_file(src / held_path, "held-statement");
    write_file(src / done_path, "done-statement");
    write_file(src / followup_path, R"({"follow":true})");
    write_file(src / cert_csv_path, "name,email\n");

    auto has_path = [](const std::vector<ledger::BackupFile>& list, std::string_view p) {
        return std::ranges::any_of(list, [&](const ledger::BackupFile& f) { return f.path == p; });
    };

    const auto plain_files = client::backup_files(src, false, false);
    CHECK(has_path(plain_files, source_path));
    CHECK(has_path(plain_files, done_path));
    CHECK_FALSE(has_path(plain_files, held_path));
    CHECK_FALSE(has_path(plain_files, followup_path));
    CHECK_FALSE(has_path(plain_files, cert_csv_path));

    const auto vault_files = client::backup_files(src, true, false);
    CHECK(has_path(vault_files, held_path));
    CHECK_FALSE(has_path(vault_files, followup_path));

    const auto all_files = client::backup_files(src, true, true);
    CHECK(has_path(all_files, source_path));
    CHECK(has_path(all_files, held_path));
    CHECK(has_path(all_files, done_path));
    CHECK(has_path(all_files, followup_path));
    CHECK(has_path(all_files, cert_csv_path));

    std::string stream_bytes;
    {
        auto fs = ledger::PosixFileSystem::open_directory(src);
        REQUIRE(fs);
        auto opened = ledger::Ledger::open(*fs, clock, provider());
        REQUIRE(opened);
        std::ostringstream out(std::ios::binary);
        REQUIRE(ledger::write_backup(*opened, provider(), all_files, t0 + day, out, &log));
        stream_bytes = out.str();
    }
    std::istringstream in(stream_bytes, std::ios::binary);
    const auto restored = client::restore_into(in, dst);
    INFO((restored ? std::string() : std::string(restored.error().detail)));
    REQUIRE(restored);
    for (const std::string& p : {source_path, held_path, done_path, followup_path, cert_csv_path}) {
        INFO(p);
        CHECK(std::filesystem::exists(dst / p));
    }
    const auto restricted = std::filesystem::perms::group_all | std::filesystem::perms::others_all;
    CHECK((std::filesystem::status(dst / "sources").permissions() & restricted) ==
          std::filesystem::perms::none);
    CHECK((std::filesystem::status(dst / "approvals").permissions() & restricted) ==
          std::filesystem::perms::none);
    std::filesystem::remove_all(root);
}
