// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "actions.hpp"

#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/common.hpp>

namespace console_tests {

http::Response approve(ConsoleWorld& w, const std::string& token, const nlohmann::json& prepared,
                       const kanhe::test::SoftPasskey& passkey) {
    const auto challenge =
        *kanhe::from_base64url(prepared["public_key"]["challenge"].get<std::string>());
    const auto proof = passkey.sign(provider(), challenge);
    return w.post_as("/console/api/approve",
                     {{"prepared", prepared["prepared"]},
                      {"credential_id", kanhe::to_base64url(proof.credential_id)},
                      {"authenticator_data", kanhe::to_base64url(proof.authenticator_data)},
                      {"client_data_json", kanhe::to_base64url(proof.client_data_json)},
                      {"signature", kanhe::to_base64url(proof.signature)}},
                     token);
}

http::Response upload(ConsoleWorld& w, const std::string& token, const std::string& name,
                      std::string_view content) {
    auto r = request("POST", "/console/api/uploads?name=" + name, "localhost:7470", w.origin);
    r.path = "/console/api/uploads";
    r.query["name"] = name;
    r.headers.emplace_back("authorization", "Bearer " + token);
    r.body.assign(content.begin(), content.end());
    return w.web.handle(r);
}

const nlohmann::json& photo_kind() {
    static const nlohmann::json kind{{"sheet", 1},
                                     {"kind", "document"},
                                     {"type", "example.org.photo/1"},
                                     {"name", "Photo"},
                                     {"fields",
                                      {{{"name", "place"}, {"required", true}},
                                       {{"name", "taken"}, {"type", "date"}},
                                       {{"name", "caption"}, {"private", false}}}},
                                     {"files", "required"}};
    return kind;
}

kanhe::protocol::Id register_photo(FirstRunWorld& f, const std::string& token,
                                   const std::string& photo) {
    REQUIRE(f.w.post_as("/console/api/kinds", photo_kind(), token).status == 200);
    const auto file = json_of(upload(f.w, token, "photo.jpg", photo));
    const auto prepared = f.w.post_as(
        "/console/api/prepare",
        {{"action", "record.register"},
         {"kind", "example.org.photo/1"},
         {"fields",
          {{"place", "Victoria Harbour"}, {"taken", "2026-10-16"}, {"caption", "sunset"}}},
         {"files", {file["upload"]}}},
        token);
    REQUIRE(prepared.status == 200);
    const auto approved = approve(f.w, token, json_of(prepared), f.alice);
    REQUIRE(approved.status == 201);
    return *kanhe::protocol::to_id(
        *kanhe::from_hex(json_of(approved)["statement_id"].get<std::string>()));
}

http::Response post_async(ConsoleWorld& w, const std::string& path, const std::string& token,
                          const nlohmann::json& body) {
    const auto r = json_request("POST", path, body, token, w.origin);
    std::optional<http::Response> answer;
    w.web.handle(r, [&](http::Response response) { answer = std::move(response); });
    REQUIRE(answer);
    return std::move(*answer);
}

http::Response proof(ConsoleWorld& w, const std::string& token, const nlohmann::json& body) {
    return post_async(w, "/console/api/proof", token, body);
}

#if defined(BO_PROGRAM)

std::string lending_source() {
    std::ifstream in(std::filesystem::path(KANHE_TESTVECTORS_DIR).parent_path() / "examples" /
                         "lending" / "lending.bo",
                     std::ios::binary);
    std::stringstream out;
    out << in.rdbuf();
    return out.str();
}

std::string deploy(FirstRunWorld& f, const std::string& token, const std::string& source) {
    const auto prepared = f.w.post_as("/console/api/prepare",
                                      {{"action", "contract.deploy"}, {"source", source}}, token);
    REQUIRE(prepared.status == 200);
    const auto done = approve(f.w, token, json_of(prepared), f.alice);
    REQUIRE(done.status == 201);
    return json_of(done)["statement_id"].get<std::string>();
}

std::string act(FirstRunWorld& f, const std::string& token, nlohmann::json intent) {
    const auto prepared = f.w.post_as("/console/api/prepare", intent, token);
    INFO(body(prepared));
    REQUIRE(prepared.status == 200);
    CHECK(json_of(prepared)["summary"]["dry_run"]["verdict"] == "accept");
    const auto done = approve(f.w, token, json_of(prepared), f.alice);
    INFO(body(done));
    REQUIRE(done.status == 201);
    return json_of(done)["statement_id"].get<std::string>();
}

void put(const std::filesystem::path& path, const kanhe::Bytes& content) {
    std::filesystem::create_directories(path.parent_path());
    kanhe::client::write_file(path, content, true);
}

std::string actor_of(FirstRunWorld& f, const std::string& token, const std::string& name) {
    const auto people = json_of(f.w.get("/console/api/people", token));
    for (const auto& u : people["users"]) {
        if (u["name"] == name && u["actor"].is_string()) {
            return u["actor"].get<std::string>();
        }
    }
    FAIL("no actor for " + name);
    return {};
}

std::pair<std::string, std::string> add_person(FirstRunWorld& f, const std::string& owner,
                                               const std::string& name,
                                               const kanhe::test::SoftPasskey& key,
                                               const nlohmann::json& may) {
    const auto invited =
        f.w.post_as("/console/api/people", {{"invite", name}, {"role", "member"}}, owner);
    REQUIRE(invited.status == 200);
    const std::string link = json_of(invited)["link"].get<std::string>();
    const auto enrolled = f.w.enroll(key, link.substr(link.find("khi_")), name);
    REQUIRE(enrolled.status == 200);
    const std::string token = json_of(enrolled)["session"].get<std::string>();
    const std::vector<nlohmann::json> steps{
        {{"action", "person.register"}, {"user", name}},
        {{"action", "person.presence"}, {"user", name}},
        {{"action", "person.delegate"}, {"user", name}, {"may", may}}};
    for (const nlohmann::json& intent : steps) {
        const auto prepared = f.w.post_as("/console/api/prepare", intent, owner);
        INFO(body(prepared));
        REQUIRE(prepared.status == 200);
        const auto done = approve(f.w, owner, json_of(prepared), f.alice);
        INFO(body(done));
        REQUIRE(done.status == 201);
    }
    return {token, actor_of(f, owner, name)};
}

#endif

} // namespace console_tests
