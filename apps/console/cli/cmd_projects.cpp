// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Project commands administer this console's editable work as @cli. They use
// the page's revision and permission checks, without a person's session.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include <kanhe/client/support.hpp>
#include <kanhe/console/projects.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/ledger/environment.hpp>

#include "console_commands.hpp"
#include "json_output.hpp"
#include "registry.hpp"
#include "serve.hpp"

namespace kanhe::cli {
namespace {

using Data = nlohmann::json;

std::filesystem::path project_directory(const Args& args) {
    const auto dir = args.console_ledger();
    require_ledger_directory(dir);
    const auto state = console::state_directory(dir);
    std::filesystem::create_directories(state);
    return state;
}

const std::string& text(const Data& row, const char* key) {
    return row.at(key).get_ref<const std::string&>();
}

const Data& find_item(const Data& list, const std::string& id, std::string_view kind) {
    for (const auto& item : list) {
        if (item.at("id") == id) {
            return item;
        }
    }
    throw CommandError{"no such " + std::string(kind) + " (use the full ID)"};
}

// Names are a typing convenience. The shared editor checks the exact account
// key again under the directory lock, even when the name was just reissued.
std::string account(const Data& people, const std::string& requested) {
    for (const auto& person : people) {
        if (person.at("name") == requested || person.at("id") == requested) {
            return text(person, "id");
        }
    }
    throw UsageError{"unknown or ineligible person (see project people)"};
}

Data project_list(const Data& projects) {
    Data rows = Data::array();
    for (const auto& item : projects) {
        const auto& tasks = item.at("tasks");
        const auto done = std::ranges::count_if(
            tasks, [](const auto& task) { return task.at("status") == "done"; });
        rows.push_back({{"id", item.at("id")},
                        {"title", item.at("title")},
                        {"revision", item.at("revision")},
                        {"archived", item.at("archived")},
                        {"start", item.at("start")},
                        {"due", item.at("due")},
                        {"tasks", tasks.size()},
                        {"done", done}});
    }
    return rows;
}

Data task_list(const Args& args, const Data& tasks, const Data& people) {
    auto owner = args.get("owner");
    // A former assignee's exact key still identifies their tasks. Names and
    // new assignments always resolve against the current roster.
    if (owner && !owner->empty() &&
        std::ranges::none_of(tasks, [&](const Data& task) { return task.at("owner") == *owner; })) {
        owner = account(people, *owner);
    }
    const auto status = args.get("status");
    if (status && *status != "todo" && *status != "doing" && *status != "blocked" &&
        *status != "done" && *status != "cancelled") {
        throw UsageError{"--status must be todo, doing, blocked, done or cancelled"};
    }
    Data rows = Data::array();
    for (const auto& task : tasks) {
        if ((!owner || task.at("owner") == *owner) && (!status || task.at("status") == *status)) {
            rows.push_back(task);
        }
    }
    return rows;
}

Data selection(const Args& args, const Data& view) {
    const auto group = args.spec().path.front();
    const auto verb = args.spec().path.back();
    const auto& ids = args.positional();
    if (verb == "people" || verb == "notifications") {
        return view.at(verb);
    }
    if (verb == "schedule") {
        const auto capacity =
            client::parse_number(args.get("capacity").value_or("480"), "--capacity");
        if (capacity < 1 || capacity > 1440) {
            throw UsageError{"--capacity must be 1 to 1440 minutes"};
        }
        try {
            return console::project_schedule(view, args.need("start"),
                                             static_cast<unsigned>(capacity));
        } catch (const console::ProjectError& e) {
            if (e.status == 400) {
                throw UsageError{e.what()};
            }
            throw;
        }
    }
    if (group == "project" && verb == "list") {
        return project_list(view.at("projects"));
    }
    const auto& project = find_item(view.at("projects"), ids.front(), "project");
    if (group == "project") {
        return verb == "show" ? project : project.at("events");
    }
    if (group == "task") {
        const auto& tasks = project.at("tasks");
        if (verb == "show") {
            return find_item(tasks, ids[1], "task");
        }
        return task_list(args, tasks, view.at("people"));
    }
    const auto& comments = project.at("comments");
    if (verb == "show") {
        return find_item(comments, ids[1], "comment");
    }
    if (const auto task = args.get("task")) {
        find_item(project.at("tasks"), *task, "task");
        Data rows = Data::array();
        for (const auto& entry : comments) {
            if (entry.at("task") == *task) {
                rows.push_back(entry);
            }
        }
        return rows;
    }
    return comments;
}

void print_schedule(const Data& schedule) {
    const auto& days = schedule.at("days");
    const auto capacity = schedule.at("capacity").get<std::uint64_t>();
    std::println("{} to {}  capacity {} min per person per day",
                 days.front().get_ref<const std::string&>(),
                 days.back().get_ref<const std::string&>(), capacity);
    if (schedule.at("people").empty()) {
        std::println("none");
        return;
    }
    for (const auto& day : days) {
        std::print(" {:>7}", std::string_view(day.get_ref<const std::string&>()).substr(5));
    }
    std::println("  Person / project / task");
    auto totals = [](const Data& row) {
        for (const auto& minutes : row.at("minutes")) {
            std::print(" {:>7}", minutes.get<std::uint64_t>());
        }
    };
    for (const auto& person : schedule.at("people")) {
        const auto& id = text(person, "id");
        totals(person);
        std::println("  {}{}", id.empty() ? "unassigned" : id,
                     person.at("former") == true ? " (former)" : "");
        for (const auto& task : person.at("tasks")) {
            totals(task);
            std::println("    {} / {} ({})", task.at("name").dump(), task.at("title").dump(),
                         text(task, "reason"));
        }
        if (!id.empty() && person.at("former") == false) {
            for (std::size_t i = 0; i < days.size(); ++i) {
                const auto minutes = person.at("minutes").at(i).get<std::uint64_t>();
                if (minutes > capacity) {
                    std::println("  {} over capacity by {} min",
                                 days.at(i).get_ref<const std::string&>(), minutes - capacity);
                }
            }
        }
    }
}

void print_task(const Data& task) {
    std::println("{}  {}  {}  {}  {}  {}", text(task, "id"), text(task, "status"),
                 text(task, "priority"), task.at("title").dump(),
                 text(task, "owner").empty() ? "unassigned" : text(task, "owner"),
                 text(task, "due").empty() ? "no deadline" : text(task, "due"));
}

void print_row(const Args& args, const Data& row) {
    const auto group = args.spec().path.front();
    const auto verb = args.spec().path.back();
    if (group == "task") {
        print_task(row);
        if (verb == "show") {
            std::println("  {} minutes logged, {} estimated", row.at("spent").dump(),
                         row.at("estimate").dump());
            for (const auto key : {"description", "start", "milestone", "depends", "case_id",
                                   "record_id", "handoff"}) {
                std::println("  {}: {}", key, row.at(key).dump());
            }
        }
    } else if (group == "comment") {
        std::println("{}  {}  {}  {}", text(row, "id"), text(row, "author"),
                     text(row, "task").empty() ? "project" : text(row, "task"),
                     row.at("removed") == true ? "[removed]" : row.at("text").dump());
        if (verb == "show") {
            std::println("  reply: {}  mentions: {}", row.at("reply").dump(),
                         row.at("mentions").dump());
        }
    } else if (verb == "people") {
        std::println("{}  {}", text(row, "id"), text(row, "name"));
    } else if (verb == "activity" || verb == "notifications") {
        if (verb == "notifications") {
            std::println("{}  {}  project {}", text(row, "id"),
                         row.at("read") == true ? "read" : "new", text(row, "project"));
        }
        std::println("{}  {}  {}  {}", client::format_time(row.at("at").get<protocol::Timestamp>()),
                     text(row, "actor"), text(row, "action"),
                     text(row, "task").empty() ? "project" : text(row, "task"));
        if (row.contains("minutes")) {
            std::println("  {} min", row.at("minutes").dump());
        }
        for (const auto key : {"to", "comment"}) {
            if (row.contains(key)) {
                std::println("  {} {}", key, text(row, key));
            }
        }
    } else {
        std::println("{}  revision {}  {}  {}", text(row, "id"), row.at("revision").dump(),
                     row.at("archived") == true ? "archived" : "active", row.at("title").dump());
        if (verb == "show") {
            std::println("  {}  start: {}  due: {}", row.at("description").dump(),
                         text(row, "start"), text(row, "due"));
            for (const auto& task : row.at("tasks")) {
                print_task(task);
            }
            std::println("  {} comments, {} recent changes", row.at("comments").size(),
                         row.at("events").size());
        }
    }
}

std::vector<std::string> replacement(const Args& args, std::string_view key) {
    auto list = args.all(key);
    if (list.size() == 1 && list.front().empty()) {
        return {};
    }
    if (std::ranges::any_of(list, [](const auto& value) { return value.empty(); })) {
        throw UsageError{"use --" + std::string(key) + "= alone to clear the list"};
    }
    return list;
}

void set_people(const Args& args, const std::filesystem::path& state, Data& body) {
    if (!args.has("owner") && !args.has("to") && !args.has("mention")) {
        return;
    }
    const auto view = console::project_view(state, std::nullopt);
    const auto& people = view.at("people");
    if (const auto owner = args.get("owner")) {
        body["owner"] = owner->empty() ? "" : account(people, *owner);
    }
    if (args.has("to")) {
        body["to"] = account(people, args.need("to"));
    }
    if (args.has("mention")) {
        auto mentions = replacement(args, "mention");
        for (auto& person : mentions) {
            person = account(people, person);
        }
        body["mentions"] = std::move(mentions);
    }
}

Data edit(const Args& args, const std::filesystem::path& state) {
    const auto group = args.spec().path.front();
    const auto verb = args.spec().path.back();
    const auto& ids = args.positional();
    if (verb == "read") {
        return {{"action", "read"}, {"notification", ids.front()}};
    }
    Data body = Data::object();
    if (!ids.empty()) {
        body["project"] = ids.front();
        body["revision"] = client::parse_number(args.need("revision"), "--revision");
    }
    if (ids.size() == 2) {
        body[group] = ids[1];
    }
    for (const auto key :
         {"title", "description", "start", "due", "priority", "status", "note", "text"}) {
        if (const auto value = args.get(key)) {
            body[key] = *value;
        }
    }
    // A missing shell variable must not move a reply to another discussion.
    for (const auto key : {"task", "reply"}) {
        if (args.has(key)) {
            body[key] = args.need(key);
        }
    }
    if (const auto id = args.get("case")) {
        body["case_id"] = *id;
    }
    if (const auto id = args.get("record")) {
        body["record_id"] = *id;
    }
    for (const auto key : {"minutes", "estimate"}) {
        if (const auto value = args.get(key)) {
            body[key] = client::parse_number(*value, std::string("--") + key);
        }
    }
    if (const auto flag = args.get("milestone")) {
        if (*flag != "yes" && *flag != "no") {
            throw UsageError{"--milestone must be yes or no"};
        }
        body["milestone"] = *flag == "yes";
    }
    if (args.has("depends")) {
        body["depends"] = replacement(args, "depends");
    }
    set_people(args, state, body);
    if (verb == "cancel") {
        body["action"] = "edit_task";
        body["status"] = "cancelled";
    } else if (verb == "log") {
        body["action"] = "log_time";
    } else if (verb == "cancel-offer") {
        body["action"] = "cancel_offer";
    } else if (verb == "offer") {
        body["action"] = "offer";
    } else if (verb == "add") {
        body["action"] = "comment";
    } else {
        body["action"] = std::string(verb) + "_" + std::string(group);
    }
    return body;
}

} // namespace

int cmd_project_view(const Args& args) {
    const auto rows = selection(args, console::project_view(project_directory(args), std::nullopt));
    if (args.json()) {
        print_json(rows);
    } else if (args.spec().path.back() == "schedule") {
        print_schedule(rows);
    } else if (!rows.is_array()) {
        print_row(args, rows);
    } else if (rows.empty()) {
        std::println("none");
    } else {
        for (const auto& row : rows) {
            print_row(args, row);
        }
    }
    return exit_ok;
}

int cmd_project_change(const Args& args) {
    const auto state = project_directory(args);
    ledger::SystemClock clock;
    ledger::SystemEntropy entropy;
    try {
        const auto change = edit(args, state);
        const auto result = console::change_project(state, std::nullopt, change, clock, entropy);
        if (args.json()) {
            print_json(result);
        } else if (change.at("action") == "read") {
            std::println("marked as read");
        } else {
            std::println("project {}  revision {}", text(result, "project"),
                         result.at("revision").dump());
            for (const auto key : {"task", "comment"}) {
                if (!text(result, key).empty()) {
                    std::println("{} {}", key, text(result, key));
                }
            }
        }
    } catch (const console::ProjectError& e) {
        if (e.status == 400) {
            throw UsageError{e.what()};
        }
        if (e.code == "stale") {
            throw CommandError{"stale project revision. Review project show and retry the change"};
        }
        throw CommandError{e.what()};
    }
    return exit_ok;
}

} // namespace kanhe::cli
