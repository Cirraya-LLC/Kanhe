// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/evidence.hpp>
#include <kanhe/core/protocol/log.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/verify.hpp>
#include <kanhe/node/keeper.hpp>
#include <kanhe/search/index.hpp>

#include "actions.hpp"

namespace console_tests {

TEST_CASE("the rules routes run the compiler in a child process", "[console][rules]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    const std::string source = lending_source();

    const auto read = f.w.post_as("/console/api/rules/from", {{"source", source}}, owner);
    REQUIRE(read.status == 200);
    const auto sheet = json_of(read);
    REQUIRE(sheet["fits"] == true);
    const auto written = f.w.post_as("/console/api/rules/form", {{"sheet", sheet["sheet"]}}, owner);
    REQUIRE(written.status == 200);
    CHECK(json_of(written)["ok"] == true);
    CHECK(json_of(written)["source"].get<std::string>().starts_with("contract Lending\n"));
    const auto chinese = f.w.post_as(
        "/console/api/rules/form", {{"sheet", sheet["sheet"]}, {"language", "zh-Hant-HK"}}, owner);
    CHECK(json_of(chinese)["source"].get<std::string>().starts_with("合約 Lending\n"));
    // The text view's keywords in another language.
    const auto simplified = json_of(f.w.post_as(
        "/console/api/rules/fmt", {{"source", source}, {"language", "zh-Hans-CN"}}, owner));
    CHECK(simplified["ok"] == true);
    CHECK(simplified["source"].get<std::string>().find("合约 Lending\n") != std::string::npos);

    CHECK(json_of(f.w.post_as("/console/api/rules/check", {{"source", source}}, owner))["ok"] ==
          true);
    const auto text = json_of(f.w.post_as("/console/api/rules/explain",
                                          {{"source", source}, {"language", "zh-Hans-CN"}}, owner));
    CHECK(text["text"].get<std::string>().find("Lending") != std::string::npos);
    const auto tested =
        json_of(f.w.post_as("/console/api/rules/test", {{"source", source}}, owner));
    CHECK(tested["passed"] == 3);
    CHECK(tested["failed"] == 0);
    const auto packs = f.w.get("/console/api/rules/packs", owner);
    REQUIRE(packs.status == 200);
    CHECK(json_of(packs)["packs"].size() >= 4);

    // Limits and roles.
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", std::string(300'000, 'x')}}, owner)
              .status == 413);
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", source}, {"language", "fr"}}, owner)
              .status == 400);
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(f.w.post_as("/console/api/rules/check", {{"source", source}}, member).status == 403);
    CHECK(f.w.get("/console/api/rules", member).status == 200);
}

TEST_CASE("rules are deployed and retired with a passkey tap", "[console][rules]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    // Rules that do not build are not prepared.
    const auto broken = f.w.post_as(
        "/console/api/prepare", {{"action", "contract.deploy"}, {"source", "parties we\n"}}, owner);
    CHECK(broken.status == 422);

    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto prepared_answer =
        f.w.post_as("/console/api/prepare",
                    {{"action", "contract.deploy"}, {"source", lending_source()}}, owner);
    REQUIRE(prepared_answer.status == 200);
    const auto prepared = json_of(prepared_answer);
    CHECK(prepared["summary"]["type"] == "contract-deploy");
    CHECK(prepared["summary"]["name"] == "Lending");
    CHECK(prepared["summary"]["code_sha256"].get<std::string>().size() == 64);
    REQUIRE(approve(f.w, owner, prepared, f.alice).status == 201);

    const auto listed = json_of(f.w.get("/console/api/rules", owner));
    REQUIRE(listed["contracts"].size() == 1);
    const auto contract = listed["contracts"][0];
    CHECK(contract["name"] == "Lending");
    CHECK(contract["retired"] == false);

    const auto retire = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.retire"}, {"contract", contract["id"]}, {"reason", "replaced"}},
        owner);
    REQUIRE(retire.status == 200);
    CHECK(json_of(retire)["summary"]["name"] == "Lending");
    REQUIRE(approve(f.w, owner, json_of(retire), f.alice).status == 201);
    CHECK(json_of(f.w.get("/console/api/rules", owner))["contracts"][0]["retired"] == true);
    // Retired once.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.retire"}, {"contract", contract["id"]}}, owner)
              .status == 409);
    // Only owners and admins deploy.
    const std::string member = f.w.session_for("Mia", console::Role::member);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.deploy"}, {"source", lending_source()}}, member)
              .status == 403);
}

namespace {

std::string golden_source(const std::string& name) {
    std::ifstream in(std::filesystem::path(KANHE_TESTVECTORS_DIR).parent_path() / "tests" / "bo" /
                         "golden" / "form" / name / "source.bo",
                     std::ios::binary);
    std::stringstream out;
    out << in.rdbuf();
    return out.str();
}

} // namespace

TEST_CASE("a thing with rules: created, acted on, and answered by hand, each with a tap",
          "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, golden_source("requests"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string partner(64, '2');

    // The contract's page: what its calls take.
    const auto page = f.w.get("/console/api/rules/" + contract + "?language=zh-Hant-HK", owner);
    REQUIRE(page.status == 200);
    const auto calls = json_of(page)["calls"];
    REQUIRE(calls.size() >= 3);
    CHECK(calls[0]["function"] == "create");
    std::vector<std::string> names;
    for (const auto& in : calls[0]["inputs"]) {
        names.push_back(in["name"].get<std::string>());
    }
    CHECK(names == std::vector<std::string>{"note", "we", "partner"});

    // Values that do not go into the call, each named.
    const auto bad = f.w.post_as("/console/api/prepare",
                                 {{"action", "contract.create"},
                                  {"contract", contract},
                                  {"function", "create"},
                                  {"values", {{"we", "xyz"}, {"partner", partner}}}},
                                 owner);
    CHECK(bad.status == 422);
    CHECK(json_of(bad)["problems"].size() == 2);

    const std::string thing =
        act(f, owner,
            {{"action", "contract.create"},
             {"contract", contract},
             {"function", "create"},
             {"values", {{"note", "first"}, {"we", ours}, {"partner", partner}}}});
    auto view = json_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "active");
    CHECK(view["instance"]["reference"].is_null());
    CHECK(view["case"].is_null());
    REQUIRE(view["history"].size() == 1);
    CHECK(view["history"][0]["function"] == "create");
    CHECK(view["history"][0]["in_person"] == true);
    CHECK(view["history"][0]["by"] == "Alice");
    CHECK(view["state"]["fields"].dump().find("first") != std::string::npos);
    CHECK(view["may_act"] == true);

    // An action that makes a request, then its answer by hand.
    const auto first_head = view["instance"]["head"];
    nlohmann::json share{{"action", "contract.call"},
                         {"instance", thing},
                         {"function", "share"},
                         {"expected_head", "0"}};
    CHECK(f.w.post_as("/console/api/prepare", share, owner).status == 409);
    share["expected_head"] = 0;
    CHECK(f.w.post_as("/console/api/prepare", share, owner).status == 409);
    share["expected_head"] = first_head;
    act(f, owner, share);
    view = json_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "shared");
    REQUIRE(view["requests"].size() == 1);
    CHECK(view["requests"][0]["kind"] == "sync");
    CHECK(view["requests"][0]["delegated"] == true);
    const std::string request = view["requests"][0]["id"].get<std::string>();
    const auto work = json_of(f.w.get("/console/api/automation?work=1", owner));
    REQUIRE(work["requests"].size() == 1);
    CHECK(work["requests"][0]["id"] == request);
    CHECK(work["requests"][0]["instance"] == thing);
    nlohmann::json reply{{"action", "request.answer"},
                         {"request", request},
                         {"status", "done"},
                         {"expected_head", first_head}};
    CHECK(f.w.post_as("/console/api/prepare", reply, owner).status == 409);
    reply["expected_head"] = view["instance"]["head"];
    act(f, owner, reply);
    CHECK(json_of(f.w.get("/console/api/automation?work=1", owner))["requests"].empty());
    view = json_of(f.w.get("/console/api/instances/" + thing, owner));
    CHECK(view["instance"]["status"] == "synced");
    CHECK(view["requests"].empty());
    REQUIRE(view["history"].size() == 3);
    CHECK(view["history"][2]["answer"]["kind"] == "sync");
    CHECK(view["history"][2]["answer"]["call"] == view["history"][1]["index"]);
    // Answered once; and the contract refuses an action from the wrong
    // state, in the reader's words, before any tap.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "request.answer"}, {"request", request}, {"status", "done"}},
                      owner)
              .status == 409);
    const auto refused = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.call"}, {"instance", thing}, {"function", "share"}}, owner);
    CHECK(refused.status == 422);
    CHECK(json_of(refused)["dry_run"]["verdict"] == "refuse");
    CHECK(json_of(refused)["dry_run"]["code"].get<std::string>().starts_with("bo:"));

    // Its proof: every call, verified as anyone would.
    const auto made = proof(f.w, owner, {{"instance", thing}});
    REQUIRE(made.status == 200);
    kanhe::protocol::VerifyOptions options;
    options.expected_ledger = served.session.state().ledger_id();
    const auto report = kanhe::ledger::verify_contract_evidence(provider(), made.body, options);
    REQUIRE(report);

    // A viewer reads it, and acts on nothing.
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    CHECK(json_of(f.w.get("/console/api/instances/" + thing, viewer))["may_act"] == false);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.call"}, {"instance", thing}, {"function", "close"}},
                      viewer)
              .status == 403);
    CHECK(f.w.get("/console/api/instances/" + std::string(64, '0'), owner).status == 404);
}

TEST_CASE("a case and its documents are exported at the tree reviewed together",
          "[console][instances][things]") {
    using Json = nlohmann::json;
    FirstRunWorld f;
    Served served(f);
    auto& ledger = served.session.ledger();
    const std::string owner = f.made["session"].get<std::string>();
    const auto viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto photo = kanhe::to_hex(register_photo(f, owner, "private contents").bytes());
    const auto contract = deploy(f, owner, golden_source("requests"));
    const Json create{{"action", "contract.create"},
                      {"contract", contract},
                      {"function", "create"},
                      {"reference", "review"},
                      {"values",
                       {{"note", "first"},
                        {"we", kanhe::to_hex(ledger.id().bytes())},
                        {"partner", std::string(64, '2')}}}};
    const auto instance = act(f, owner, create);
    const auto first = proof(f.w, owner, {{"instance", instance}});
    REQUIRE(first.status == 200);
    const auto before = served.session.state().statement_count();
    for (const Json& bad : Json::array({nullptr, -1, 0, "1", 1.5, false})) {
        CHECK(proof(f.w, owner, {{"instance", instance}, {"expected_statements", bad}}).status ==
              400);
    }
    CHECK(proof(f.w, owner, {{"record", photo}, {"expected_statements", "1"}}).status == 400);

    // The checkpoint covers the case and the photo, but another write has
    // advanced the ledger. An individual proof can still use the old tree.
    static_cast<void>(act(f, owner, create));
    const auto size = served.session.state().statement_count();
    REQUIRE(size > before);
    const Json request_case{{"instance", instance}, {"expected_statements", size}};
    const Json request_doc{{"record", photo}, {"expected_statements", size}};
    CHECK(proof(f.w, owner, {{"instance", instance}, {"expected_statements", before}}).status ==
          409);
    CHECK(proof(f.w, owner, {{"record", photo}, {"expected_statements", before}}).status == 409);
    CHECK(proof(f.w, viewer, {{"record", photo}}).status == 200);
    CHECK(proof(f.w, viewer, request_doc).status == 409);
    CHECK(proof(f.w, viewer,
                {{"record", photo}, {"expected_statements", size}, {"disclose", {"taken"}}})
              .status == 403);
    CHECK(proof(f.w, owner, request_case).status == 503);
    int checkpoints = 0;
    f.w.web.set_checkpointer([&](auto done) {
        ++checkpoints;
        http::Response r;
        r.status = 503;
        done(std::move(r));
    });
    CHECK(proof(f.w, viewer, request_case).status == 409);
    CHECK(checkpoints == 0);
    CHECK(proof(f.w, owner, request_case).status == 503);
    CHECK(checkpoints == 1);
    f.w.web.set_checkpointer([&](auto done) {
        ++checkpoints;
        REQUIRE(ledger.checkpoint(f.w.keys.open("log")));
        http::Response r;
        r.status = 200;
        done(std::move(r));
    });
    const auto refreshed = proof(f.w, owner, request_case);
    REQUIRE(refreshed.status == 200);
    CHECK(checkpoints == 2);
    const auto document = proof(f.w, viewer, request_doc);
    REQUIRE(document.status == 200);
    const auto decoded = kanhe::protocol::decode_bundle(document.body);
    REQUIRE(decoded);
    CHECK(decoded->disclosures.empty());
    const auto at = kanhe::protocol::parse_checkpoint(decoded->checkpoint);
    REQUIRE(at);
    CHECK(at->checkpoint.tree_size == ledger.size());
    CHECK(at->checkpoint.tree_size > size);
    CHECK(served.session.state().statement_count() == size);
    CHECK(proof(f.w, viewer, request_case).status == 200);
    CHECK(checkpoints == 2);

    // Neither a stale response from an evidence source nor an append while
    // the writer is preparing the answer can silently change the set.
    f.w.web.set_instance_evidence([&](const auto&, auto done) { done(first.body); });
    CHECK(proof(f.w, owner, request_case).status == 409);
    f.w.web.set_instance_evidence([&](const auto&, auto done) {
        static_cast<void>(act(f, owner, create));
        done(refreshed.body);
    });
    CHECK(proof(f.w, owner, request_case).status == 409);
}

TEST_CASE("a call that needs another ledger's consent is not prepared", "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, lending_source());
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string camera = act(f, owner,
                                   {{"action", "contract.create"},
                                    {"contract", contract},
                                    {"function", "create"},
                                    {"values", {{"name", "Camera X100"}, {"owner", ours}}}});
    const std::string friend_ledger(64, '7');
    const auto lend = f.w.post_as("/console/api/prepare",
                                  {{"action", "contract.call"},
                                   {"instance", camera},
                                   {"function", "lend"},
                                   {"values", {{"counterparty", friend_ledger}}}},
                                  owner);
    CHECK(lend.status == 409);
    const auto declined = json_of(lend);
    CHECK(declined["error"]["code"] == "consent_needed");
    CHECK(declined["dry_run"]["needs"] == nlohmann::json::array({friend_ledger}));
}

TEST_CASE("a time rule that is due is shown, and called with a tap", "[console][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const std::string contract = deploy(f, owner, golden_source("time"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    // Due long ago: three days overdue now, so the rule suspends it.
    const std::string plan =
        act(f, owner,
            {{"action", "contract.create"},
             {"contract", contract},
             {"function", "create"},
             {"values", {{"due", "2026-01-01"}, {"we", ours}, {"customer", ours}}}});
    auto view = json_of(f.w.get("/console/api/instances/" + plan, owner));
    REQUIRE(view["due"].size() == 1);
    CHECK(view["due"][0]["function"] == "when.suspend");
    const auto queue = json_of(f.w.get("/console/api/automation?work=1", owner));
    REQUIRE(queue["due"].size() == 1);
    CHECK(queue["due"][0]["function"] == "when.suspend");
    CHECK(queue["due"][0]["time"].is_number_unsigned());
    CHECK(queue["due"][0]["time"] < queue["time"]);
    // The console's machine, which the node runs as the keeper, may make
    // that call: its delegation covers it.
    served.session.ledger().read_state([&](const kanhe::protocol::LedgerState& state) {
        std::optional<kanhe::protocol::Id> machine;
        for (const auto& [key, a] : state.actors()) {
            if (a.display_name == "console") {
                machine = kanhe::protocol::Id(a.id);
            }
        }
        REQUIRE(machine);
        kanhe::node::DueOptions options;
        options.now = kanhe::ledger::SystemClock{}.now();
        options.keeper = machine;
        options.expiries = false;
        const auto work = kanhe::node::find_due(provider(), state, options);
        REQUIRE(work);
        REQUIRE(work->rules.size() == 1);
        CHECK(work->rules[0].function == "when.suspend");
    });
    act(f, owner, {{"action", "contract.call"}, {"instance", plan}, {"function", "when.suspend"}});
    view = json_of(f.w.get("/console/api/instances/" + plan, owner));
    CHECK(view["instance"]["status"] == "suspended");
}

TEST_CASE("a referenced case follows signed record links and the current person's grant",
          "[console][instances][search][people]") {
    using Json = nlohmann::json;
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto photo = kanhe::to_hex(register_photo(f, owner, "private contents").bytes());
    const std::string contract = deploy(f, owner, R"(contract Review
parties we

thing Item
  source_record text
  reviewer person
  next_action text = "finish"
  next_role text = "reviewer"
  remaining number = 1
  receipt_id text = ""

can finish by we with note_record text
  requires not note_record = ""
  remaining = 0
  receipt_id = "done"
  next_role = ""
  next_action = ""
  active -> closed
)");
    const auto bob_key = passkey(3);
    Json may{{"act", true},
             {"contracts", Json::array({contract})},
             {"functions", Json::array({"finish"})}};
    const auto [bob, reviewer] = add_person(f, owner, "Bob", bob_key, may);
    const auto people = json_of(f.w.get("/console/api/people", owner));
    REQUIRE(people["contracts"].size() == 1);
    CHECK(std::ranges::contains(people["contracts"][0]["functions"], Json("finish")));

    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    Json start{{"action", "contract.create"},
               {"contract", contract},
               {"function", "create"},
               {"values", {{"source_record", photo}, {"reviewer", reviewer}, {"we", ours}}}};
    start["reference"] = 123;
    CHECK(f.w.post_as("/console/api/prepare", start, owner).status == 400);
    start["reference"] = std::string(1025, 'x');
    CHECK(f.w.post_as("/console/api/prepare", start, owner).status == 400);
    start["reference"] = "Review-7";
    CHECK(f.w.post_as("/console/api/prepare", start, bob).status == 409);
    const auto creating = f.w.post_as("/console/api/prepare", start, owner);
    INFO(body(creating));
    REQUIRE(creating.status == 200);
    CHECK(json_of(creating)["summary"]["reference"] == "Review-7");
    const auto created = approve(f.w, owner, json_of(creating), f.alice);
    REQUIRE(created.status == 201);
    const std::string thing = json_of(created)["statement_id"].get<std::string>();
    const std::string path = "/console/api/instances/" + thing;
    const auto page = json_of(f.w.get(path, bob));
    CHECK(page["instance"]["reference"] == "Review-7");
    const auto& detail = page["case"];
    CHECK(detail["statement_count"] == served.session.state().statement_count());
    CHECK(detail["next_action"] == "finish");
    CHECK(detail["next_role"] == "reviewer");
    CHECK(detail["remaining"] == 1);
    CHECK(detail["pending"] == 0);
    REQUIRE(detail["people"].size() == 1);
    CHECK(detail["people"][0]["id"] == reviewer);
    CHECK(detail["people"][0]["name"] == "Bob");
    CHECK(detail["people"][0]["reader"] == true);
    REQUIRE(detail["records"].size() == 1);
    CHECK(detail["records"][0]["id"] == photo);
    CHECK(detail["records"][0]["field"] == "source_record");
    CHECK(detail["records"][0]["type"] == "example.org.photo/1");
    CHECK(detail["records"][0]["at"] == page["history"][0]["index"]);
    CHECK(detail["more_records"] == false);
    CHECK(page["history"][0]["records"] == Json::array({photo}));
    const std::string viewer = f.w.session_for("Vera", console::Role::viewer);
    const auto read_only = json_of(f.w.get(path, viewer));
    CHECK(read_only["case"]["people"][0]["reader"] == false);
    CHECK(read_only.dump().find("private contents") == std::string::npos);
    CHECK(read_only.dump().find("Victoria Harbour") == std::string::npos);
    for (const auto& call : read_only["calls"]) {
        CHECK(call["delegated"] == false);
    }

    // Another creation may use the same label. Unreferenced work never
    // displaces either of the two distinct things from an indexed page.
    const auto other = act(f, owner, start);
    start.erase("reference");
    static_cast<void>(act(f, owner, start));
    const std::string work = "/console/api/search/instances?work=1";
    const auto missing = f.w.get(work, bob);
    REQUIRE(missing.status == 503);
    CHECK(json_of(missing)["error"]["code"] == "index_unavailable");
    auto index = kanhe::search::Index::open(served.session.ledger(),
                                            kanhe::search::Index::file_for(f.w.dir.path));
    REQUIRE(index);
    f.w.web.set_search(index->get());
    CHECK(f.w.get(work + "&limit=101", bob).status == 400);
    const auto first = json_of(f.w.get(work + "&limit=1", bob));
    REQUIRE(first["instances"].size() == 1);
    CHECK(first["instances"][0]["id"] == other);
    CHECK(first["complete"] == false);
    CHECK(first["scan"] == "partial");
    REQUIRE(first["next"].is_string());
    const auto second = json_of(f.w.get(work + "&cursor=" + first["next"].get<std::string>(), bob));
    REQUIRE(second["instances"].size() == 1);
    CHECK(second["instances"][0]["id"] == thing);
    CHECK(second["instances"][0]["people"] == detail["people"]);
    CHECK(second["instances"][0]["remaining"] == 1);
    CHECK(second["instances"][0]["last_index"] == page["instance"]["head"]);
    CHECK_FALSE(second["instances"][0].contains("fields"));
    CHECK(second["scan"] == "complete");
    CHECK(second["complete"] == true);
    CHECK(second["as_of"] == served.session.ledger().size());

    // Making proofs adds a state commitment to the index, but leaves the
    // reviewed statements and outstanding actions alone.
    const auto revision = served.session.state().statement_count();
    REQUIRE(served.session.ledger().checkpoint(f.w.keys.open("log")));
    REQUIRE(served.session.ledger().size() > revision);
    CHECK(json_of(f.w.get(path, bob))["case"]["statement_count"] == revision);
    const auto after_proof = json_of(f.w.get(work, bob));
    CHECK(after_proof["as_of"] == served.session.ledger().size());
    CHECK(after_proof["complete"] == true);
    CHECK(after_proof["instances"].size() == 2);

    // The newest grant is for another function. A real signed call must
    // still select the earlier, applicable one.
    may["functions"] = Json::array({"unknown"});
    Json grant{{"action", "person.delegate"}, {"user", "Bob"}, {"may", may}};
    CHECK(f.w.post_as("/console/api/prepare", grant, owner).status == 400);
    grant["may"]["functions"] = Json::array({"create"});
    const auto granting = f.w.post_as("/console/api/prepare", grant, owner);
    REQUIRE(granting.status == 200);
    CHECK(json_of(granting)["summary"]["may"]["functions"] == Json::array({"create"}));
    REQUIRE(approve(f.w, owner, json_of(granting), f.alice).status == 201);
    const auto finishing = f.w.post_as("/console/api/prepare",
                                       {{"action", "contract.call"},
                                        {"instance", thing},
                                        {"function", "finish"},
                                        {"expected_head", page["instance"]["head"]},
                                        {"values", {{"note_record", photo}}}},
                                       bob);
    INFO(body(finishing));
    REQUIRE(finishing.status == 200);
    REQUIRE(approve(f.w, bob, json_of(finishing), bob_key).status == 201);
    const auto closed = json_of(f.w.get(path, owner));
    CHECK(closed["instance"]["final"] == true);
    CHECK(closed["case"]["remaining"] == 0);
    CHECK(closed["case"]["receipt_id"] == "done");
    CHECK(closed["case"]["records"].size() == 1);
    CHECK(closed["history"][1]["records"] == Json::array({photo}));
    const auto left = json_of(f.w.get(work, bob));
    REQUIRE(left["instances"].size() == 1);
    CHECK(left["instances"][0]["id"] == other);
    const auto all = json_of(f.w.get("/console/api/search/instances?reference=Review-7", bob));
    CHECK(all["instances"].size() == 2);

    // An external caller can supply a non-existent or malformed reference.
    // The console must not offer an apparently complete proof set.
    start["reference"] = "Unresolved";
    for (const auto& broken : {std::string(64, 'e'), std::string("missing")}) {
        start["values"]["source_record"] = broken;
        const auto unresolved = act(f, owner, start);
        const auto result = json_of(f.w.get("/console/api/instances/" + unresolved, bob));
        CHECK(result["case"]["more_records"] == true);
        CHECK(result["case"]["records"].empty());
    }
}

TEST_CASE("a contract's proposal waits for approvals, listed for those who may approve it",
          "[console][approvals][instances]") {
    FirstRunWorld f;
    Served served(f);
    const std::string owner = f.made["session"].get<std::string>();
    f.w.clock.set(kanhe::ledger::SystemClock{}.now());
    const auto bob_key = passkey(2);
    const auto [bob, bob_actor] =
        add_person(f, owner, "Bob", bob_key,
                   {{"act", true}, {"functions", nlohmann::json::array({"approve"})}});
    const std::string alice = actor_of(f, owner, "Alice");
    const std::string contract = deploy(f, owner, golden_source("approvals"));
    const std::string ours = kanhe::to_hex(served.session.state().ledger_id().bytes());
    const std::string thing = act(f, owner,
                                  {{"action", "contract.create"},
                                   {"contract", contract},
                                   {"function", "create"},
                                   {"reference", "Review-1"},
                                   {"values",
                                    {{"amount", "HKD 2_000_000"},
                                     {"directors", nlohmann::json::array({alice, bob_actor})},
                                     {"we", ours}}}});
    // Alice disburses above the line: kept as a proposal, her approval
    // counted.
    const auto proposing = f.w.post_as(
        "/console/api/prepare",
        {{"action", "contract.call"}, {"instance", thing}, {"function", "disburse"}}, owner);
    INFO(body(proposing));
    REQUIRE(proposing.status == 200);
    const auto proposed_events = json_of(proposing)["summary"]["dry_run"]["events"];
    CHECK(std::ranges::contains(proposed_events, nlohmann::json("propose")));
    REQUIRE(approve(f.w, owner, json_of(proposing), f.alice).status == 201);

    // Bob may approve it, and his approval completes it; Alice, who
    // proposed it, may not again.
    const auto bobs = json_of(f.w.get("/console/api/approvals", bob));
    REQUIRE(bobs["proposals"].size() == 1);
    const nlohmann::json proposal = bobs["proposals"][0];
    CHECK(proposal["function"] == "disburse");
    CHECK(proposal["instance"] == thing);
    CHECK(proposal["may_approve"] == true);
    CHECK(proposal["completes"] == true);
    CHECK(proposal["by"]["id"] == alice);
    REQUIRE(proposal["approvals"].size() == 1);
    CHECK(proposal["approvals"][0]["in_person"] == true);
    CHECK(json_of(f.w.get("/console/api/approvals", owner))["proposals"].empty());
    CHECK(json_of(f.w.get("/console/api/home", bob))["approvals"]["waiting"] == 1);
    const auto page = json_of(f.w.get("/console/api/instances/" + thing, owner));
    REQUIRE(page["proposals"].size() == 1);
    CHECK(proposal["head"] == page["instance"]["head"]);
    CHECK(page["case"]["pending"] == 1);
    CHECK(page["proposals"][0]["may_approve"] == false);
    CHECK(page["proposals"][0]["code"].get<std::string>().starts_with("bo:approved"));

    // A proposal the thing does not keep is refused before any tap.
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.approve"},
                       {"instance", thing},
                       {"function", "disburse"},
                       {"arguments", "a0"}},
                      bob)
              .status == 409);
    CHECK(f.w.post_as("/console/api/prepare",
                      {{"action", "contract.approve"},
                       {"instance", thing},
                       {"function", "disburse"},
                       {"arguments", proposal["arguments_cbor"]},
                       {"expected_head", 0}},
                      bob)
              .status == 409);
    // Bob's approval, his own call of approve, confirmed in person.
    const auto approving = f.w.post_as("/console/api/prepare",
                                       {{"action", "contract.approve"},
                                        {"instance", thing},
                                        {"function", "disburse"},
                                        {"arguments", proposal["arguments_cbor"]},
                                        {"expected_head", proposal["head"]},
                                        {"language", "en"}},
                                       bob);
    INFO(body(approving));
    REQUIRE(approving.status == 200);
    CHECK(json_of(approving)["summary"]["function"] == "approve");
    const auto approve_events = json_of(approving)["summary"]["dry_run"]["events"];
    CHECK(std::ranges::contains(approve_events, nlohmann::json("approve")));
    const auto done = approve(f.w, bob, json_of(approving), bob_key);
    INFO(body(done));
    REQUIRE(done.status == 201);
    CHECK(json_of(f.w.get("/console/api/instances/" + thing, owner))["instance"]["status"] ==
          "disbursed");
    CHECK(json_of(f.w.get("/console/api/approvals", bob))["proposals"].empty());
}

} // namespace console_tests
