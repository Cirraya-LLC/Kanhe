// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <cstddef>
#include <filesystem>
#include <format>
#include <string>
#include <string_view>
#include <utility>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/console/activity.hpp>
#include <kanhe/console/projects.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>

#include "world.hpp"

namespace console_tests {

namespace {

// A change uses the revision a person actually saw. A rejected edit must
// leave that revision and the contents intact, including personal notices.
struct ProjectTeam {
    using Json = nlohmann::json;
    ConsoleWorld w;
    const std::string path = "/console/api/projects";
    const std::string manager = w.session_for("Olive", console::Role::admin);
    const std::string author = w.session_for("Ali", console::Role::member);
    const std::string other = w.session_for("Jo", console::Role::member);
    const std::string viewer = w.session_for("Val", console::Role::viewer);
    const std::string ali = account(author);
    const std::string jo = account(other);
    Json project;
    Json revision;

    Json view(const std::string& token) {
        const auto result = w.get(path, token);
        REQUIRE(result.status == 200);
        return json_of(result);
    }

    std::string account(const std::string& token) {
        return view(token).at("me").get<std::string>();
    }

    Json post(const std::string& token, Json edit, int expected = 200) {
        if (edit.at("action") != "create_project" && edit.at("action") != "read") {
            edit["project"] = project;
            if (!edit.contains("revision")) {
                edit["revision"] = revision;
            }
        }
        const auto file = w.state / "projects.json";
        const auto before = expected != 200 && std::filesystem::exists(file)
                                ? kanhe::client::read_file(file)
                                : kanhe::Bytes{};
        const auto result = w.post_as(path, edit, token);
        INFO(edit.dump());
        INFO(body(result));
        REQUIRE(result.status == expected);
        const auto answer = json_of(result);
        if (expected == 200 && edit.at("action") != "read") {
            project = answer.at("project");
            revision = answer.at("revision");
        } else if (!before.empty()) {
            CHECK(kanhe::client::read_file(file) == before);
        }
        return answer;
    }

    void create() {
        post(manager, {{"action", "create_project"},
                       {"title", "Field work"},
                       {"start", "2028-02-29"},
                       {"due", "2028-03-02"}});
        REQUIRE(revision == 1);
    }
};

} // namespace

TEST_CASE("projects enforce console roles and reject ambiguous edits", "[console][projects]") {
    ProjectTeam team;
    auto& w = team.w;
    const auto& path = team.path;
    CHECK(w.get(path, "").status == 401);
    CHECK(w.get(path + "/work", "").status == 401);
    CHECK(w.post_as(path + "/work", {}, team.manager).status == 405);
    CHECK(w.post_as(path, "bad shape", team.manager).status == 400);
    CHECK(w.post_as(path, std::string(128 * 1024, 'x'), team.manager).status == 413);
    auto cross = request("POST", path, "localhost:7470", "https://elsewhere.example");
    cross.headers.emplace_back("authorization", "Bearer " + team.manager);
    CHECK(w.web.handle(cross).status == 403);
    CHECK(team.view(team.viewer)["write"] == false);
    CHECK(team.view(team.author)["manage"] == false);
    CHECK(team.view(team.manager)["people"].size() == 3);
    for (const auto& token : {team.viewer, team.author}) {
        team.post(token, {{"action", "create_project"}, {"title", "No"}}, 403);
    }
    team.create();
    for (const auto& invalid : {"2026-02-29", "2027-1-15", "0000-04-04", "2028-03-00", "2030-04-31",
                                "2029-12-11T23:00"}) {
        team.post(team.manager, {{"action", "edit_project"}, {"due", invalid}}, 400);
    }
    team.post(team.manager, {{"action", "edit_project"}, {"start", "2029-01-01"}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "  "}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"spent", 100}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"estimate", -1}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"estimate", 0.2}}, 400);
    team.post(team.author, {{"action", "create_task"}, {"title", "Check"}, {"case_id", "ref"}},
              400);
    team.post(team.viewer, {{"action", "comment"}, {"text", "No"}}, 403);
    const auto created = team.post(team.author, {{"action", "create_task"},
                                                 {"title", "Inspect"},
                                                 {"owner", team.ali},
                                                 {"estimate", 90},
                                                 {"description", "Keep this out of Home"},
                                                 {"case_id", std::string(64, 'a')},
                                                 {"record_id", std::string(64, 'b')}});
    const auto& task = created.at("task");
    team.post(team.other, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"owner", team.jo}}, 403);
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 30}});
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 0}}, 400);
    team.post(team.author, {{"action", "log_time"}, {"task", task}, {"minutes", 10000000}}, 409);
    const auto stale = team.post(team.manager,
                                 {{"action", "edit_task"},
                                  {"task", task},
                                  {"revision", created.at("revision")},
                                  {"status", "done"}},
                                 409);
    CHECK(stale["error"]["code"] == "stale");
    CHECK(team.view(team.viewer)["projects"][0]["tasks"][0]["spent"] == 30);
    const auto summary = w.get(path + "/work", team.author);
    REQUIRE(summary.status == 200);
    CHECK(header(summary, "Cache-Control") == "no-store");
    CHECK(body(summary).find("Keep this out of Home") == std::string::npos);
    CHECK(json_of(summary)["items"][0]["mine"] == true);
    team.post(team.manager, {{"action", "archive_project"}});
    CHECK(json_of(w.get(path + "/work", team.author))["items"].empty());
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 409);
    team.post(team.author, {{"action", "restore_project"}}, 403);
    team.post(team.manager, {{"action", "restore_project"}});
    CHECK(team.view(team.manager)["projects"][0]["tasks"][0]["status"] == "todo");
    const auto archivedTask =
        team.post(team.manager,
                  {{"action", "create_task"}, {"title", "Finished"}, {"status", "done"}})
            .at("task");
    team.post(
        team.other,
        {{"action", "edit_task"}, {"task", archivedTask}, {"owner", team.jo}, {"status", "todo"}},
        403);
}

TEST_CASE("prerequisite changes cannot strand work in progress or create a cycle",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto& user = team.manager;
    const auto first =
        team.post(user, {{"action", "create_task"}, {"title", "Arrange"}}).at("task");
    const auto second =
        team.post(user, {{"action", "create_task"}, {"title", "Review"}, {"depends", {first}}})
            .at("task");
    const auto last = team.post(user, {{"action", "create_task"},
                                       {"title", "Finish"},
                                       {"milestone", true},
                                       {"depends", {second}}})
                          .at("task");
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"depends", {last}}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"depends", {first}}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", last}, {"depends", {first, first}}}, 400);
    for (const auto& state : {"doing", "done"}) {
        team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", state}}, 409);
    }
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "done"}});
    team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", "doing"}});
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "todo"}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", second}, {"status", "done"}});
    team.post(user, {{"action", "edit_task"}, {"task", first}, {"status", "cancelled"}}, 409);
    team.post(user, {{"action", "edit_task"}, {"task", last}, {"status", "done"}});
    CHECK(json_of(team.w.get(team.path + "/work", user))["items"].empty());
    team.create();
    team.post(user, {{"action", "create_task"}, {"title", "Other"}, {"depends", {first}}}, 404);
}

TEST_CASE("handovers require the recipient and a current offer, even after a role change",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto task =
        team.post(team.manager, {{"action", "create_task"}, {"title", "Oversee"}}).at("task");
    team.post(team.author,
              {{"action", "edit_task"}, {"task", task}, {"owner", team.ali}, {"status", "done"}},
              403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"owner", team.ali}});
    const auto offer = [&] {
        team.post(team.author, {{"action", "offer"},
                                {"task", task},
                                {"to", team.jo},
                                {"note", "Read the shared draft"}});
    };
    const auto owner = [&] {
        return team.view(team.viewer)["projects"][0]["tasks"][0]["owner"];
    };
    offer();
    CHECK(owner() == team.ali);
    CHECK(json_of(team.w.get(team.path + "/work", team.other))["items"][0]["incoming"] == true);
    team.post(team.manager, {{"action", "accept"}, {"task", task}}, 403);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 409);
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"owner", ""}}, 409);
    team.post(team.other, {{"action", "decline"}, {"task", task}});
    CHECK(owner() == team.ali);

    offer();
    auto users = console::load_people(team.w.state);
    users.find("Ali")->role = console::Role::viewer;
    console::save_people(team.w.state, users);
    team.post(team.other, {{"action", "accept"}, {"task", task}}, 409);
    team.post(team.author, {{"action", "cancel_offer"}, {"task", task}}, 403);
    team.post(team.manager, {{"action", "cancel_offer"}, {"task", task}});
    users.find("Ali")->role = console::Role::member;
    console::save_people(team.w.state, users);
    offer();
    team.post(team.other, {{"action", "accept"}, {"task", task}});
    CHECK(owner() == team.jo);
    team.post(team.other, {{"action", "accept"}, {"task", task}}, 409);
    team.post(team.author, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);

    // Replacing an account under the same label preserves historical
    // ownership but must not transfer either its work or its notices.
    team.w.clock.advance(1000);
    users.find("Jo")->created = team.w.clock.now();
    console::save_people(team.w.state, users);
    CHECK(team.w.get(team.path, team.other).status == 401);
    const auto replacement = team.w.sessions.create("Jo");
    const auto fresh = team.view(replacement);
    CHECK(fresh["me"] != team.jo);
    CHECK(fresh["notifications"].empty());
    CHECK(json_of(team.w.get(team.path + "/work", replacement))["items"][0]["former"] == true);
    team.post(replacement, {{"action", "edit_task"}, {"task", task}, {"status", "done"}}, 403);
    team.post(team.manager, {{"action", "edit_task"}, {"task", task}, {"owner", fresh["me"]}});
    CHECK(owner() == fresh["me"]);
}

TEST_CASE("discussion respects thread boundaries and private read markers", "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto task =
        team.post(team.author, {{"action", "create_task"}, {"title", "Proofread"}}).at("task");
    const auto original = team.post(team.author, {{"action", "comment"},
                                                  {"task", task},
                                                  {"text", "A sentence to retract"},
                                                  {"mentions", {team.jo}}})
                              .at("comment");
    const auto notes = team.view(team.other)["notifications"];
    REQUIRE(notes.size() == 1);
    CHECK(notes[0]["action"] == "mention");
    CHECK_FALSE(notes[0].contains("to"));
    CHECK(team.view(team.viewer)["notifications"].empty());
    const auto revision = team.revision;
    team.post(team.author, {{"action", "read"}, {"notification", notes[0]["id"]}}, 404);
    team.post(team.other, {{"action", "read"}, {"notification", notes[0]["id"]}});
    const auto seen = team.view(team.other);
    CHECK(seen["notifications"][0]["read"] == true);
    CHECK(seen["projects"][0]["revision"] == revision);
    team.post(team.author, {{"action", "comment"}, {"text", "New"}, {"mentions", {team.jo}}});
    team.post(team.author,
              {{"action", "read"}, {"notification", "all"}, {"through", notes[0]["id"]}}, 404);
    team.post(team.other,
              {{"action", "read"}, {"notification", "all"}, {"through", notes[0]["id"]}});
    CHECK(team.view(team.other)["notifications"][0]["read"] == false);
    team.post(team.other,
              {{"action", "comment"}, {"text", "Wrong discussion"}, {"reply", original}}, 409);
    team.post(team.other, {{"action", "edit_comment"}, {"comment", original}, {"text", "No"}}, 403);
    team.post(
        team.author,
        {{"action", "edit_comment"}, {"comment", original}, {"text", "Replacement sentence"}});
    team.post(team.other,
              {{"action", "comment"}, {"task", task}, {"text", "Reply"}, {"reply", original}});
    CHECK(team.view(team.author)["notifications"][0]["action"] == "reply");
    team.post(team.manager, {{"action", "remove_comment"}, {"comment", original}});
    team.post(team.other,
              {{"action", "comment"}, {"task", task}, {"text", "Late"}, {"reply", original}}, 409);
    const auto after = team.view(team.viewer)["projects"][0];
    CHECK(after["comments"][0]["removed"] == true);
    CHECK(after["comments"][0]["text"] == "");
    CHECK(after["comments"][0]["mentions"].empty());
    CHECK(after["comments"][2]["reply"] == original);
    CHECK(after.dump().find("sentence") == std::string::npos);
    for (const auto& event : console::read_activity(team.w.state, 30)) {
        CHECK(event.detail.dump().find("sentence") == std::string::npos);
    }
}

TEST_CASE("a discussion update cannot leave only some of its recipients notified",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    team.post(team.manager, {{"action", "comment"}, {"text", "Initial discussion"}});
    const auto file = team.w.state / "projects.json";
    auto state = Json::parse(kanhe::client::read_file(file));
    auto& project = state["projects"][0];
    auto& comments = project["comments"];
    auto entry = comments.at(0);
    const Json post{
        {"action", "comment"}, {"text", "Check this"}, {"mentions", {team.ali, team.jo}}};

    SECTION("the workspace is one byte short even after expiring older history") {
        // Measure the actual edit with both notices and only its newest event.
        team.post(team.manager, post);
        auto minimum = Json::parse(kanhe::client::read_file(file));
        REQUIRE(minimum["notifications"].size() == 2);
        auto& events = minimum["projects"][0]["events"];
        events.erase(events.begin() + 1, events.end());
        team.revision = project["revision"];

        // The final newline takes the encoded file one byte over the ordinary budget.
        constexpr std::size_t budget = 8 * 1024 * 1024 - 128 * 1024;
        const auto padding = budget - minimum.dump().size();
        entry["text"] = std::string(4096, 'x');
        const auto width = entry.dump().size() + 1; // Include the comma.
        for (std::size_t i = 0; i < padding / width; ++i) {
            entry["id"] = std::format("{:064x}", i + 1);
            comments.push_back(entry);
        }
        project["description"] = std::string(padding % width, 'x');
    }
    SECTION("the discussion alone has more recipients than the shared inbox allows") {
        auto users = console::load_people(team.w.state);
        for (unsigned i = 1; i <= 2048; ++i) {
            const auto name = std::format("Participant{}", i);
            users.users.push_back({name, console::Role::member, i, {}, {}, {}});
            entry["id"] = std::format("{:064x}", i);
            entry["author"] = std::format("{}:{}", i, name);
            comments.push_back(entry);
        }
        console::save_people(team.w.state, users);
    }
    kanhe::client::write_file(file, kanhe::as_bytes(state.dump()), true);
    CHECK(team.post(team.manager, post, 409)["error"]["code"] == "limit");

    // An administrator can still withdraw an old comment in either case.
    team.post(team.manager, {{"action", "remove_comment"}, {"comment", comments[1]["id"]}});
    CHECK(team.view(team.manager)["projects"][0]["comments"][1]["removed"] == true);
}

TEST_CASE("schedules require a complete seven-day window and a daily capacity",
          "[console][projects]") {
    ProjectTeam team;
    const auto view = team.view(team.viewer);
    const auto invalid = [&](std::string_view start, unsigned capacity) {
        INFO(start);
        INFO(capacity);
        try {
            static_cast<void>(console::project_schedule(view, start, capacity));
            FAIL("accepted an invalid schedule");
        } catch (const console::ProjectError& e) {
            CHECK(e.status == 400);
            CHECK(e.code == "invalid_argument");
        }
    };
    for (const auto* date : {"", "0000-01-01", "2026-02-29", "2100-02-29", "2028-02-3",
                             "2028/02/03", "2028-02-29Z", "9999-12-26"}) {
        invalid(date, 480);
    }
    invalid("2028-02-29", 0);
    invalid("2028-02-29", 1441);
    CHECK(console::project_schedule(view, "0001-01-01", 1)["days"][0] == "0001-01-01");
    const auto last = console::project_schedule(view, "9999-12-25", 1440);
    CHECK(last["days"][6] == "9999-12-31");
    CHECK(last["me"] == view["me"]);
    CHECK(last["role"] == "viewer");
    CHECK(last["capacity"] == 1440);
    REQUIRE(last["people"].size() == 3);
    for (const auto& person : last["people"]) {
        CHECK(person["tasks"].empty());
        CHECK(person["minutes"] == nlohmann::json::array({0, 0, 0, 0, 0, 0, 0}));
    }
}

TEST_CASE("a schedule spreads remaining work across projects, even past the last visible day",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    const auto first = team.project;
    const auto& user = team.manager;
    const auto task = team.post(user, {{"action", "create_task"},
                                       {"title", "Prepare"},
                                       {"owner", team.ali},
                                       {"status", "doing"},
                                       {"estimate", 105},
                                       {"start", "2028-02-20"},
                                       {"due", "2028-03-01"}})
                          .at("task");
    team.post(user, {{"action", "log_time"}, {"task", task}, {"minutes", 4}});
    team.post(team.author, {{"action", "offer"}, {"task", task}, {"to", team.jo}});
    for (const auto* closed : {"done", "cancelled"}) {
        team.post(user, {{"action", "create_task"},
                         {"title", "Closed"},
                         {"status", closed},
                         {"owner", team.ali},
                         {"due", "2028-02-29"},
                         {"estimate", 11}});
    }
    team.post(user, {{"action", "create_project"}, {"title", "Second"}});
    const auto second = team.project;
    team.post(user, {{"action", "create_task"},
                     {"title", "Deliver"},
                     {"owner", team.ali},
                     {"due", "2028-02-29"},
                     {"estimate", 500}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Start"},
                     {"owner", team.ali},
                     {"start", "2028-03-01"},
                     {"estimate", 27}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Review"},
                     {"status", "blocked"},
                     {"owner", team.ali},
                     {"start", "2028-03-04"},
                     {"due", "2028-03-08"},
                     {"estimate", 16}});
    team.post(user, {{"action", "create_task"}, {"title", "Later"}, {"start", "2028-03-06"}});
    team.create();
    team.post(user, {{"action", "create_task"}, {"title", "Old"}, {"owner", team.ali}});
    team.post(user, {{"action", "archive_project"}});
    const auto view = team.view(team.author);
    const auto report = console::project_schedule(view, "2028-02-28", 480);
    CHECK(report["days"] == Json::array({"2028-02-28", "2028-02-29", "2028-03-01", "2028-03-02",
                                         "2028-03-03", "2028-03-04", "2028-03-05"}));
    REQUIRE(report["people"].size() == 3);
    const auto& ali = report["people"][0];
    CHECK(ali["id"] == team.ali);
    CHECK(ali["minutes"] == Json::array({34, 534, 60, 0, 0, 4, 3}));
    const auto& tasks = ali["tasks"];
    REQUIRE(tasks.size() == 4);
    CHECK(tasks[0]["project"] == first);
    CHECK(tasks[0]["id"] == task);
    CHECK(tasks[0]["reason"] == "planned");
    CHECK(tasks[0]["minutes"] == Json::array({34, 34, 33, 0, 0, 0, 0}));
    CHECK(tasks[3]["project"] == second);
    CHECK(tasks[3]["name"] == "Second");
    CHECK(tasks[3]["title"] == "Review");
    CHECK(tasks[3]["minutes"] == Json::array({0, 0, 0, 0, 0, 4, 3}));
    CHECK(report["people"][1]["id"] == team.jo);
    CHECK(report["people"][1]["tasks"].empty());
    CHECK(view == team.view(team.author));
}

TEST_CASE("a schedule separates unassigned work, old accounts and tasks without usable estimates",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    const auto& user = team.manager;
    team.post(user, {{"action", "create_task"},
                     {"title", "Past"},
                     {"owner", team.jo},
                     {"due", "2028-02-27"},
                     {"estimate", 100}});
    team.post(user, {{"action", "create_task"}, {"title", "No date"}, {"estimate", 50}});
    const auto spent = team.post(user, {{"action", "create_task"},
                                        {"title", "Revisit"},
                                        {"due", "2028-03-01"},
                                        {"estimate", 10}})
                           .at("task");
    team.post(user, {{"action", "log_time"}, {"task", spent}, {"minutes", 11}});
    team.post(user, {{"action", "create_task"},
                     {"title", "Long"},
                     {"start", "0001-01-01"},
                     {"due", "9999-12-31"},
                     {"estimate", 2}});
    auto users = console::load_people(team.w.state);
    team.w.clock.advance(1);
    users.find("Jo")->created = team.w.clock.now();
    console::save_people(team.w.state, users);
    const auto report = console::project_schedule(team.view(user), "2028-02-28", 480);
    const auto& rows = report["people"];
    REQUIRE(rows.size() == 5);
    CHECK(rows[1]["name"] == "Jo");
    CHECK(rows[1]["id"] != team.jo);
    CHECK(rows[1]["former"] == false);
    CHECK(rows[1]["tasks"].empty());
    CHECK(rows[3]["id"] == team.jo);
    CHECK(rows[3]["name"] == "Jo");
    CHECK(rows[3]["former"] == true);
    CHECK(rows[3]["tasks"][0]["reason"] == "late");
    CHECK(rows[3]["minutes"] == Json::array({0, 0, 0, 0, 0, 0, 0}));
    CHECK(rows[4]["id"] == "");
    CHECK(rows[4]["name"] == "");
    CHECK(rows[4]["former"] == false);
    REQUIRE(rows[4]["tasks"].size() == 3);
    CHECK(rows[4]["tasks"][0]["reason"] == "undated");
    CHECK(rows[4]["tasks"][1]["reason"] == "unestimated");
    CHECK(rows[4]["minutes"] == Json::array({1, 1, 0, 0, 0, 0, 0}));
}

TEST_CASE("a long backlog keeps handovers and urgent work at the top of the queue",
          "[console][projects]") {
    using Json = nlohmann::json;
    ProjectTeam team;
    team.create();
    team.post(team.manager, {{"action", "create_task"}, {"title", "Routine"}});
    const auto transfer = team.post(team.manager, {{"action", "create_task"},
                                                   {"title", "Review"},
                                                   {"owner", team.ali},
                                                   {"description", "Review the full design"}})
                              .at("task");
    team.post(team.author, {{"action", "offer"},
                            {"task", transfer},
                            {"to", team.jo},
                            {"note", "Read the shared draft"}});
    const auto urgent =
        team.post(team.manager,
                  {{"action", "create_task"}, {"title", "Repair"}, {"priority", "urgent"}})
            .at("task");

    // Seed a long prefix in one write, keeping the actual handover and notices.
    const auto file = team.w.state / "projects.json";
    auto state = Json::parse(kanhe::client::read_file(file));
    auto& tasks = state.at("projects").at(0).at("tasks");
    auto backlog = Json::array();
    for (unsigned i = 0; i < 201; ++i) {
        auto copy = tasks.at(0);
        copy["id"] = std::format("{:064x}", i + 1);
        backlog.push_back(std::move(copy));
    }
    tasks.insert(tasks.begin(), backlog.begin(), backlog.end());
    kanhe::client::write_file(file, kanhe::as_bytes(state.dump()), true);

    const auto reply = team.w.get(team.path + "/work", team.other);
    REQUIRE(reply.status == 200);
    const auto queue = json_of(reply);
    CHECK(queue.at("complete") == false);
    const auto& items = queue.at("items");
    REQUIRE(items.size() == 200);
    CHECK(items[0]["id"] == transfer);
    CHECK(items[0]["incoming"] == true);
    CHECK(items[1]["id"] == urgent);
    CHECK_FALSE(items[0].contains("description"));
    CHECK(body(reply).find("Read the shared draft") == std::string::npos);
    CHECK(team.view(team.other)["projects"][0]["tasks"].size() == 204);
}

TEST_CASE("independent tasks still validate every key and discussion reference",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    // A same-sized object with a different key is still missing the title.
    team.post(team.manager, {{"action", "create_task"}, {"description", "No title"}}, 400);
    team.post(team.manager, {{"action", "create_task"}, {"title", "Room"}, {"depends", {"bad"}}},
              400);
    const auto task =
        team.post(team.manager, {{"action", "create_task"}, {"title", "Room"}}).at("task");
    team.post(team.manager, {{"action", "comment"},
                             {"task", task},
                             {"mentions", {team.jo}},
                             {"text", "Please check the room"}});
    REQUIRE_FALSE(team.view(team.other).at("notifications").empty());
    const auto file = team.w.state / "projects.json";
    auto changed = nlohmann::json::parse(kanhe::client::read_file(file));
    auto& project = changed.at("projects").at(0);
    auto& room = project.at("tasks").at(0);
    SECTION("an extra field") {
        room["surplus"] = 1;
    }
    SECTION("an extra field replacing a required field") {
        room.erase("priority");
        room["surplus"] = 1;
    }
    SECTION("a comment with no corresponding task") {
        project.at("comments").at(0)["task"] = std::string(64, 'e');
    }
    SECTION("a notification with no corresponding task") {
        changed.at("notifications").at(0)["task"] = std::string(64, 'e');
    }
    kanhe::client::write_file(file, kanhe::as_bytes(changed.dump()), true);
    CHECK(team.w.get(team.path, team.manager).status == 500);
}

TEST_CASE("a damaged project file cannot silently become an empty workspace",
          "[console][projects]") {
    ProjectTeam team;
    team.create();
    const auto file = team.w.state / "projects.json";
    const auto broken = kanhe::as_bytes(R"({"version":1,"projects":[{}],"notifications":[]})");
    kanhe::client::write_file(file, broken, true);
    CHECK(team.w.get(team.path, team.author).status == 500);
    CHECK(team.w.get(team.path + "/work", team.author).status == 500);
    team.post(team.manager, {{"action", "create_project"}, {"title", "Fresh"}}, 500);
    const auto duplicate =
        kanhe::as_bytes(R"({"version":1,"projects":[{}],"projects":[],"notifications":[]})");
    kanhe::client::write_file(file, duplicate, true);
    CHECK(team.w.get(team.path, team.author).status == 500);
}

} // namespace console_tests
