// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <ranges>
#include <stdexcept>
#include <string>
#include <utility>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/records.hpp>
#include <kanhe/console/kinds.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/ledger/verify.hpp>

#include "actions.hpp"

namespace console_tests {

TEST_CASE("a document kind's sheet", "[console][kinds]") {
    const nlohmann::json photo{{"sheet", 1},
                               {"kind", "document"},
                               {"type", "example.org.photo/1"},
                               {"name", "Photo"},
                               {"fields",
                                {{{"name", "place"}, {"type", "text"}, {"required", true}},
                                 {{"name", "taken"}, {"type", "date"}},
                                 {{"name", "caption"}, {"private", false}}}},
                               {"files", "required"}};
    const console::Kind kind = console::parse_kind(photo);
    CHECK(kind.type == "example.org.photo/1");
    REQUIRE(kind.fields.size() == 3);
    CHECK(kind.fields[0].is_private);
    CHECK(kind.fields[0].required);
    CHECK(kind.fields[1].type == console::FieldType::date);
    CHECK_FALSE(kind.fields[2].is_private);
    CHECK(kind.files == console::KindFiles::required);
    CHECK(kind.keep_files);
    CHECK(console::parse_kind(console::kind_json(kind)).fields.size() == 3);

    auto with = [&](const std::string& key, nlohmann::json value) {
        nlohmann::json sheet = photo;
        sheet[key] = std::move(value);
        return sheet;
    };
    CHECK_THROWS_AS(console::parse_kind(with("sheet", 2)), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("kind", "thing")), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("type", "kanhe.access-request/1")),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("type", "a\nb")), std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", nlohmann::json::array())),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}}, {{"name", "a"}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}, {"private", false}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("fields", {{{"name", "a"}, {"type", "colour"}}})),
                    std::invalid_argument);
    CHECK_THROWS_AS(console::parse_kind(with("files", "many")), std::invalid_argument);

    const console::KindField date{"taken", "", console::FieldType::date, true, false};
    CHECK_FALSE(console::check_value(date, "2026-10-16"));
    CHECK(console::check_value(date, "16/10/2026"));
    CHECK(console::check_value(date, "2026-13-01"));
    const console::KindField number{"n", "", console::FieldType::number, true, false};
    CHECK_FALSE(console::check_value(number, "-3.5"));
    CHECK(console::check_value(number, "3."));
    CHECK(console::check_value(number, "1e9"));
    const console::KindField yes{"y", "", console::FieldType::yes_no, true, false};
    CHECK_FALSE(console::check_value(yes, "no"));
    CHECK(console::check_value(yes, "maybe"));
}

TEST_CASE("the console's kinds route", "[console][kinds]") {
    ConsoleWorld w;
    const std::string owner = w.session_for("Olive", console::Role::owner);
    const std::string member = w.session_for("Mia", console::Role::member);
    const nlohmann::json sheet{{"sheet", 1},
                               {"kind", "document"},
                               {"type", "example.org.photo/1"},
                               {"name", "Photo"},
                               {"fields", {{{"name", "place"}}}}};
    CHECK(w.post_as("/console/api/kinds", sheet, member).status == 403);
    REQUIRE(w.post_as("/console/api/kinds", sheet, owner).status == 200);
    nlohmann::json renamed = sheet;
    renamed["name"] = "Picture";
    REQUIRE(w.post_as("/console/api/kinds", renamed, owner).status == 200);
    const auto listed = json_of(w.get("/console/api/kinds", member));
    REQUIRE(listed["kinds"].size() == 1);
    CHECK(listed["kinds"][0]["name"] == "Picture");
    CHECK(listed["may_change"] == false);
    nlohmann::json broken = sheet;
    broken["files"] = "many";
    CHECK(w.post_as("/console/api/kinds", broken, owner).status == 400);
    CHECK(w.post_as("/console/api/kinds", {{"remove", "nothing/1"}}, owner).status == 404);
    REQUIRE(w.post_as("/console/api/kinds", {{"remove", "example.org.photo/1"}}, owner).status ==
            200);
    CHECK(console::load_kinds(w.state).empty());
}

TEST_CASE("the owner registers a document with fields and a file, kept with it",
          "[console][documents]") {
    FirstRunWorld f;
    Served served(f);
    const std::string token = f.made["session"].get<std::string>();
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind(), token).status == 200);
    const std::string photo = "the photo itself";
    const auto uploaded = upload(f.w, token, "photo.jpg", photo);
    REQUIRE(uploaded.status == 200);
    const auto file = json_of(uploaded);
    CHECK(file["media_type"] == "image/jpeg");
    CHECK(file["size"] == photo.size());

    auto prepare = [&](nlohmann::json fields, nlohmann::json files) {
        return f.w.post_as("/console/api/prepare",
                           {{"action", "record.register"},
                            {"kind", "example.org.photo/1"},
                            {"fields", std::move(fields)},
                            {"files", std::move(files)}},
                           token);
    };
    const nlohmann::json one{file["upload"]};
    CHECK(prepare({{"taken", "2026-10-16"}}, one).status == 400); // place is required
    CHECK(prepare({{"place", "Harbour"}, {"taken", "16/10"}}, one).status == 400); // a date
    CHECK(prepare({{"place", "Harbour"}, {"colour", "red"}}, one).status == 400);  // no such field
    CHECK(prepare({{"place", "Harbour"}}, nlohmann::json::array()).status == 400); // a file
    CHECK(prepare({{"place", "Harbour"}}, {"nope"}).status == 400);

    const auto prepared_answer = prepare(
        {{"place", "Victoria Harbour"}, {"taken", "2026-10-16"}, {"caption", "sunset"}}, one);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = json_of(prepared_answer);
    const auto& summary = prepared["summary"];
    CHECK(summary["type"] == "record-register");
    CHECK(summary["record_type"] == "example.org.photo/1");
    CHECK(summary["field_count"] == 2);
    CHECK(summary["fields"].size() == 2);
    CHECK(summary["metadata"]["caption"] == "sunset");
    REQUIRE(summary["files"].size() == 1);
    // A 32-byte salt (spec v0.21), in base64url.
    CHECK(summary["files"][0]["salt"].get<std::string>().size() == 43);

    const auto approved = approve(f.w, token, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const auto id = *kanhe::protocol::to_id(
        *kanhe::from_hex(json_of(approved)["statement_id"].get<std::string>()));
    // On the ledger: the commitments; in the vault and the file store: the
    // private data and the photo, sealed, and both open to the vault key.
    const auto* record = served.session.ledger().state().record(id);
    REQUIRE(record != nullptr);
    CHECK(record->record_type == "example.org.photo/1");
    CHECK(record->field_count == 2);
    const auto key = f.w.keys.open_vault_key();
    const auto vault = kanhe::client::read_vault(served.session, id, key);
    CHECK(vault.fields.size() == 2);
    const auto files = kanhe::client::record_files(served.session, id);
    REQUIRE(files.size() == 1);
    CHECK(files[0].kept);
    const auto content = kanhe::client::open_record_file(served.session, id, files[0], vault, key);
    CHECK(std::string(content.begin(), content.end()) == photo);
    // The upload is gone; a prepared registration is approved once.
    CHECK(prepare({{"place", "Again"}}, one).status == 400);
    CHECK(approve(f.w, token, prepared, f.alice).status == 404);
}

TEST_CASE("uploads are for people who register, and for themselves only", "[console][documents]") {
    FirstRunWorld f;
    Served served(f);
    const std::string token = f.made["session"].get<std::string>();
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind(), token).status == 200);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(upload(f.w, viewer, "photo.jpg", "x").status == 403);
    CHECK(upload(f.w, token, "../photo.jpg", "x").status == 400);
    CHECK(upload(f.w, token, "", "x").status == 400);
    // Another user's upload is not this one's to attach.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    const auto theirs = json_of(upload(f.w, member, "photo.jpg", "theirs"));
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "record.register"},
                       {"kind", "example.org.photo/1"},
                       {"fields", {{"place", "Harbour"}}},
                       {"files", {theirs["upload"]}}},
                      token)
              .status == 400);
}

TEST_CASE("a thing's page shows private data to those allowed", "[console][things]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string photo = "the photo itself";
    const auto id = register_photo(f, owner, photo);
    const std::string path = "/console/api/records/" + kanhe::to_hex(id.bytes());

    const auto page = json_of(f.w.get(path, owner));
    CHECK(page["type"] == "example.org.photo/1");
    CHECK(page["kind"] == "Photo");
    CHECK(page["metadata"]["caption"] == "sunset");
    CHECK(page["registrant"]["name"] == "Alice");
    REQUIRE(page["files"].size() == 1);
    CHECK(page["files"][0]["kept"] == true);
    CHECK(page["private"]["allowed"] == true);
    REQUIRE(page["private"]["fields"].size() == 2);
    const auto file = f.w.get(path + "/files/0", owner);
    REQUIRE(file.status == 200);
    CHECK(std::string(file.body.begin(), file.body.end()) == photo);
    CHECK(header(file, "Content-Disposition") == "attachment; filename*=UTF-8''photo.jpg");

    // A viewer sees what the ledger holds, never the private data.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto seen = json_of(f.w.get(path, viewer));
    CHECK(seen["private"]["allowed"] == false);
    CHECK(seen["private"]["fields"].is_null());
    CHECK(f.w.get(path + "/files/0", viewer).status == 403);
    // A member whose delegations do not cover the type is not allowed either.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(json_of(f.w.get(path, member))["private"]["allowed"] == false);
    // Locked: the owner is told so.
    f.w.keys.lock();
    CHECK(json_of(f.w.get(path, owner))["private"]["locked"] == true);
    CHECK(f.w.get(path + "/files/0", owner).status == 423);
    CHECK(f.w.get(path + "/files/9", owner).status == 404);
    CHECK(f.w.get("/console/api/records/" + std::string(64, '0'), owner).status == 404);
}

TEST_CASE("a claim confirms a condition on a document's fields, checked against them",
          "[console][claims]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const auto id = register_photo(f, owner, "the photo itself");
    const std::string record = kanhe::to_hex(id.bytes());
    CHECK(json_of(f.w.get("/console/api/records/" + record, owner))["may_claim"] == true);
    auto prepare = [&](nlohmann::json conditions, bool allow_no, const std::string& as) {
        return f.w.post_as("/console/api/prepare",
                           {{"action", "claim.issue"},
                            {"record", record},
                            {"conditions", std::move(conditions)},
                            {"subject", "the harbour photo"},
                            {"allow_no", allow_no}},
                           as);
    };
    const nlohmann::json before{{{"field", "taken"}, {"op", "<"}, {"value", "2026-12-01"}},
                                {{"field", "place"}, {"op", "exists"}, {"value", ""}}};
    const auto prepared_answer = prepare(before, false, owner);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = json_of(prepared_answer);
    CHECK(prepared["summary"]["record_type"] == "kanhe.claim/1");
    CHECK(prepared["summary"]["claim"]["text"] == "taken is below 2026-12-01 and place is given");
    CHECK(prepared["summary"]["claim"]["holds"] == true);
    // The claim's own fields are the values it checked, never shown publicly.
    CHECK(prepared["summary"]["metadata"].empty());
    const auto approved = approve(f.w, owner, prepared, f.alice);
    REQUIRE(approved.status == 201);
    const std::string claim = json_of(approved)["statement_id"].get<std::string>();
    const auto page = json_of(f.w.get("/console/api/records/" + claim, owner));
    CHECK(page["claim"]["text"] == "taken is below 2026-12-01 and place is given");
    CHECK(page["claim"]["status"] == "standing");
    CHECK(page["claim"]["source"] == record);
    CHECK(page["claim"]["subject"] == "the harbour photo");
    CHECK(page["may_claim"] == false); // a claim is no source

    // Not holding: no claim, unless asked for one that says so.
    const nlohmann::json after{{{"field", "taken"}, {"op", ">"}, {"value", "2027-01-01"}}};
    CHECK(prepare(after, false, owner).status == 422);
    const auto no = prepare(after, true, owner);
    REQUIRE(no.status == 200);
    CHECK(json_of(no)["summary"]["claim"]["holds"] == false);
    // Conditions of the wrong shape, and people who may not read the fields.
    CHECK(prepare({{{"field", "place"}, {"op", ">"}, {"value", "\"A\""}}}, false, owner).status ==
          400);
    CHECK(prepare({{{"field", "place"}, {"op", "~"}, {"value", "A"}}}, false, owner).status == 400);
    CHECK(prepare(nlohmann::json::array(), false, owner).status == 400);
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(prepare(before, false, viewer).status == 403);
    CHECK(json_of(f.w.get("/console/api/records/" + record, viewer))["may_claim"] == false);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "claim.issue"}, {"record", claim}, {"conditions", before}}, owner)
              .status == 409);
}

TEST_CASE("a proof discloses the fields and files chosen, and verifies", "[console][things]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string photo = "the photo itself";
    const auto id = register_photo(f, owner, photo);
    const auto record = kanhe::to_hex(id.bytes());

    const auto made =
        proof(f.w, owner, {{"record", record}, {"disclose", {"taken"}}, {"files", true}});
    REQUIRE(made.status == 200);
    CHECK(header(made, "Content-Disposition").starts_with("attachment;"));
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    options.attachment_contents["photo.jpg"] = kanhe::Bytes(photo.begin(), photo.end());
    const auto report = kanhe::ledger::verify_bundle(provider(), made.body, options);
    REQUIRE(report);
    REQUIRE(report->disclosed_fields.size() == 1);
    CHECK(report->disclosed_fields[0].name == "taken");
    REQUIRE(report->attachments.size() == 1);
    CHECK(report->attachments[0].status == kanhe::protocol::AttachmentStatus::verified);
    // A forged photo is caught.
    options.attachment_contents["photo.jpg"] =
        kanhe::as_bytes("a forged photo") | std::ranges::to<kanhe::Bytes>();
    const auto forged = kanhe::ledger::verify_bundle(provider(), made.body, options);
    REQUIRE(forged);
    CHECK(forged->attachments[0].status == kanhe::protocol::AttachmentStatus::mismatch);

    // A viewer may prove what the ledger holds, and disclose nothing.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(proof(f.w, viewer, {{"record", record}}).status == 200);
    CHECK(proof(f.w, viewer, {{"record", record}, {"disclose", {"taken"}}}).status == 403);
    CHECK(proof(f.w, owner, {{"record", record}, {"disclose", {"colour"}}}).status == 400);
    CHECK(proof(f.w, owner, {{"record", std::string(64, '0')}}).status == 404);
}

} // namespace console_tests
