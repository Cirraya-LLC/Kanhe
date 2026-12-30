// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "project_validation.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <initializer_list>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <kanhe/console/users.hpp>
#include <kanhe/core/cbor.hpp>

namespace kanhe::console::planning {

namespace {

using Names = std::initializer_list<std::string_view>;
using Ids = std::set<std::string_view>;

void require(bool ok, const char* message) {
    if (!ok) {
        throw ProjectError(400, "invalid_argument", message);
    }
}

void fields(const Json& value, Names required, Names optional = {}) {
    require(value.is_object(), "expected an object");
    for (const auto key : required) {
        if (!value.contains(key)) {
            throw ProjectError(400, "invalid_argument", "missing " + std::string(key));
        }
    }
    // Required names are distinct. Once all are present, a same-sized
    // object cannot contain another key. Most saved records take this path.
    if (value.size() == required.size()) {
        return;
    }
    for (auto it = value.begin(); it != value.end(); ++it) {
        const auto& key = it.key();
        require(std::ranges::contains(required, key) || std::ranges::contains(optional, key),
                "unexpected field for this action");
    }
}

const std::string& string(const Json& value) {
    require(value.is_string(), "expected a string");
    return value.get_ref<const std::string&>();
}

void text(const Json& value, std::size_t limit, bool needed, bool lines) {
    const auto& s = string(value);
    require(s.size() <= limit && cbor::is_valid_utf8(s), "invalid or oversized UTF-8 text");
    require(!needed || s.find_first_not_of(" \t\n\r") != std::string::npos,
            "a title or comment must contain text");
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        require((c >= 0x20 && c != 0x7f) || (lines && (c == '\n' || c == '\r' || c == '\t')),
                "unexpected control character in text");
    }
}

void number(const Json& value, std::uint64_t low = 0, std::uint64_t high = max_integer) {
    require(value.is_number_integer() &&
                (value.is_number_unsigned() || value.get<std::int64_t>() >= 0) &&
                value.get<std::uint64_t>() >= low && value.get<std::uint64_t>() <= high,
            "integer value is out of range");
}

std::string_view date(const Json& value, std::string_view key) {
    const auto field = value.find(key);
    if (field == value.end()) {
        return {};
    }
    const auto& s = string(*field);
    if (!s.empty()) {
        static_cast<void>(project_day(s));
    }
    return s;
}

const std::string& id(const Json& value, bool optional = false) {
    const auto& s = string(value);
    require((optional && s.empty()) ||
                (s.size() == 64 && s.find_first_not_of("0123456789abcdef") == std::string::npos),
            "an ID has 64 lowercase hexadecimal digits");
    return s;
}

/// A historical author or owner can be absent from today's roster. Live
/// references supplied in an edit are checked against the current roster.
void account(std::string_view key, bool allow_cli, bool optional = false) {
    if ((optional && key.empty()) || (allow_cli && key == cli)) {
        return;
    }
    const auto pos = key.find(':');
    require(pos != std::string_view::npos && pos > 0 && (pos == 1 || key[0] != '0') &&
                valid_user_name(key.substr(pos + 1)),
            "expected an account key");
    std::uint64_t created = 0;
    const auto end = key.data() + pos;
    const auto result = std::from_chars(key.data(), end, created);
    require(result.ec == std::errc{} && result.ptr == end, "invalid account creation time");
}

void distinct(const Json& array, bool people) {
    require(array.is_array() && array.size() <= 64, "a list may have up to 64 entries");
    Ids seen;
    for (const auto& entry : array) {
        const auto& key = string(entry);
        if (people) {
            account(key, false);
        } else {
            id(entry);
        }
        // A single prerequisite or mention needs no allocation.
        require(array.size() == 1 || seen.insert(key).second, "duplicate entry in a list");
    }
}

void basics(const Json& v) {
    if (const auto title = v.find("title"); title != v.end()) {
        text(*title, 256, true, false);
    }
    if (const auto description = v.find("description"); description != v.end()) {
        text(*description, 8192, false, true);
    }
    const auto start = date(v, "start");
    const auto due = date(v, "due");
    require(start.empty() || due.empty() || start <= due, "the due date precedes the start");
}

void task_fields(const Json& v) {
    basics(v);
    if (const auto status = v.find("status"); status != v.end()) {
        require(std::ranges::contains(Names{"todo", "doing", "blocked", "done", "cancelled"},
                                      string(*status)),
                "unknown task status");
    }
    if (const auto priority = v.find("priority"); priority != v.end()) {
        require(std::ranges::contains(Names{"low", "normal", "high", "urgent"}, string(*priority)),
                "unknown task priority");
    }
    if (const auto owner = v.find("owner"); owner != v.end()) {
        account(string(*owner), false, true);
    }
    if (const auto milestone = v.find("milestone"); milestone != v.end()) {
        require(milestone->is_boolean(), "milestone must be true or false");
    }
    if (const auto depends = v.find("depends"); depends != v.end()) {
        distinct(*depends, false);
    }
    for (const auto* key : {"case_id", "record_id"}) {
        if (const auto field = v.find(key); field != v.end()) {
            id(*field, true);
        }
    }
    if (const auto estimate = v.find("estimate"); estimate != v.end()) {
        number(*estimate, 0, max_minutes);
    }
}

void history(const Json& item, Ids& ids) {
    require(ids.insert(id(item.at("id"))).second, "duplicate ID");
    account(string(item.at("author")), true);
    number(item.at("created"));
    if (const auto updated = item.find("updated"); updated != item.end()) {
        number(*updated);
    }
}

using Tasks = std::map<std::string_view, std::size_t>;

Tasks check_tasks(const Json& tasks, Ids& ids) {
    require(tasks.is_array() && tasks.size() <= max_tasks, "invalid task list");
    Tasks index;
    bool has_dependencies = false;
    for (const auto& task : tasks) {
        fields(task, {"id", "title", "description", "start", "due", "owner", "status", "priority",
                      "milestone", "depends", "case_id", "record_id", "estimate", "spent", "author",
                      "created", "updated", "handoff"});
        history(task, ids);
        task_fields(task);
        has_dependencies = has_dependencies || !task.at("depends").empty();
        number(task.at("spent"), 0, max_minutes);
        index.emplace(string(task.at("id")), index.size());
        const auto& handoff = task.at("handoff");
        if (!handoff.is_null()) {
            fields(handoff, {"from", "to", "note", "at"});
            account(string(handoff.at("from")), true);
            account(string(handoff.at("to")), false);
            text(handoff.at("note"), 2048, false, true);
            number(handoff.at("at"));
            require(task.at("owner") != "" && task.at("status") != "done" &&
                        task.at("status") != "cancelled" &&
                        handoff.at("from") != handoff.at("to") &&
                        task.at("owner") != handoff.at("to"),
                    "invalid handover");
        }
    }

    // Comments, activity and notifications still need the complete task
    // index. A project with no edges needs no graph or second task scan.
    if (!has_dependencies) {
        return index;
    }

    // Recheck the entire graph on an edit, including tasks which depend on
    // the one being changed. Kahn's algorithm needs no recursion for a long chain.
    std::vector<std::size_t> left(tasks.size());
    std::vector<std::vector<std::size_t>> dependent(tasks.size());
    std::vector<std::size_t> ready;
    ready.reserve(tasks.size());
    for (std::size_t i = 0; i < tasks.size(); ++i) {
        const auto& task = tasks[i];
        const auto& status = string(task.at("status"));
        const bool started = status == "doing" || status == "done";
        for (const auto& ref : task.at("depends")) {
            const auto source = index.find(string(ref));
            if (source == index.end()) {
                missing("a prerequisite is not in this project");
            }
            if (started && tasks[source->second].at("status") != "done") {
                conflict("work in progress or done requires completed prerequisites");
            }
            dependent[source->second].push_back(i);
            ++left[i];
        }
        if (left[i] == 0) {
            ready.push_back(i);
        }
    }
    for (std::size_t i = 0; i < ready.size(); ++i) {
        for (const auto next : dependent[ready[i]]) {
            if (--left[next] == 0) {
                ready.push_back(next);
            }
        }
    }
    if (ready.size() != tasks.size()) {
        conflict("task dependencies would form a cycle");
    }
    return index;
}

void check_comments(const Json& comments, const Tasks& tasks, Ids& ids) {
    require(comments.is_array() && comments.size() <= max_comments, "invalid discussion");
    // Replies must follow a comment in the same discussion. Retraction after
    // the fact leaves a placeholder so earlier replies still have a parent.
    std::map<std::string_view, std::string_view> threads;
    for (const auto& comment : comments) {
        fields(comment, {"id", "task", "author", "text", "mentions", "reply", "created", "edited",
                         "removed"});
        history(comment, ids);
        number(comment.at("edited"));
        const auto& task = id(comment.at("task"), true);
        require(task.empty() || tasks.contains(task), "no task for this discussion");
        const auto& reply = id(comment.at("reply"), true);
        require(reply.empty() || (threads.contains(reply) && threads.at(reply) == task),
                "the reply belongs to a different discussion");
        threads.emplace(string(comment.at("id")), task);
        distinct(comment.at("mentions"), true);
        require(comment.at("removed").is_boolean(), "invalid retraction");
        if (comment.at("removed").get<bool>()) {
            require(comment.at("text") == "" && comment.at("mentions").empty(),
                    "an old comment must leave only a placeholder");
        } else {
            text(comment.at("text"), 4096, true, true);
        }
    }
}

void activity(const Json& entry, Ids& ids, const Tasks& tasks, bool personal) {
    require(ids.insert(id(entry.at("id"))).second, "duplicate activity ID");
    const auto& task = id(entry.at("task"), true);
    require(task.empty() || tasks.contains(task), "no task for this activity");
    const auto& action = string(entry.at("action"));
    require(std::ranges::contains(Names{"create_project", "edit_project", "archive_project",
                                        "restore_project", "create_task", "edit_task", "log_time",
                                        "offer", "accept", "decline", "cancel_offer", "comment",
                                        "edit_comment", "remove_comment"},
                                  action) ||
                (personal && (action == "mention" || action == "reply")),
            "unknown activity");
    account(string(entry.at("actor")), true);
    number(entry.at("at"));
}

} // namespace

std::chrono::sys_days project_day(std::string_view value) {
    const auto digits = [&](std::size_t at, std::size_t count) {
        int n = 0;
        for (const char c : value.substr(at, count)) {
            require(c >= '0' && c <= '9', "use YYYY-MM-DD for a date");
            n = n * 10 + (c - '0');
        }
        return n;
    };
    require(value.size() == 10 && value[4] == '-' && value[7] == '-', "use YYYY-MM-DD for a date");
    const int year = digits(0, 4);
    const auto day = std::chrono::year{year} / digits(5, 2) / digits(8, 2);
    require(year > 0 && day.ok(), "the calendar date does not exist");
    return std::chrono::sys_days{day};
}

void validate_state(const Json& state) {
    fields(state, {"version", "projects", "notifications"});
    number(state.at("version"), 1, 1);
    const auto& projects = state.at("projects");
    require(projects.is_array() && projects.size() <= max_projects, "invalid project list");
    Ids ids;
    std::map<std::string_view, Tasks> index;
    for (const auto& project : projects) {
        fields(project, {"id", "title", "description", "start", "due", "archived", "revision",
                         "created", "updated", "author", "tasks", "comments", "events"});
        history(project, ids);
        basics(project);
        number(project.at("revision"), 1);
        require(project.at("archived").is_boolean(), "invalid archive state");
        auto tasks = check_tasks(project.at("tasks"), ids);
        check_comments(project.at("comments"), tasks, ids);
        const auto& events = project.at("events");
        require(events.is_array() && events.size() <= max_events, "invalid project activity");
        for (const auto& event : events) {
            fields(event, {"id", "task", "action", "actor", "at"}, {"minutes", "comment", "to"});
            activity(event, ids, tasks, false);
            if (event.contains("minutes")) {
                number(event.at("minutes"), 1, max_minutes);
            }
            if (event.contains("comment")) {
                id(event.at("comment"));
            }
            if (event.contains("to")) {
                account(string(event.at("to")), false);
            }
        }
        index.emplace(string(project.at("id")), std::move(tasks));
    }
    const auto& notifications = state.at("notifications");
    require(notifications.is_array() && notifications.size() <= max_notifications,
            "invalid notification list");
    std::map<std::string_view, std::size_t> count;
    for (const auto& item : notifications) {
        fields(item, {"id", "task", "action", "actor", "at", "project", "to", "read"});
        const auto project = index.find(id(item.at("project")));
        require(project != index.end(), "no project for this notification");
        activity(item, ids, project->second, true);
        const auto& to = string(item.at("to"));
        account(to, true);
        require(item.at("read").is_boolean() && ++count[to] <= per_person &&
                    to != string(item.at("actor")),
                "invalid notification");
    }
}

Json parse_input(ByteView bytes) {
    require(!bytes.empty() && bytes.size() <= max_bytes &&
                !std::ranges::contains(bytes, std::uint8_t{0}),
            "invalid project JSON");
    // A duplicate key could hide a different action or replace a whole
    // task list. Check keys before the JSON library collapses duplicates.
    using Event = Json::parse_event_t;
    std::vector<std::set<std::string>> keys;
    const auto check = [&](int depth, Event event, const Json& value) {
        require(depth <= 10, "project JSON is nested too deeply");
        if (event == Event::object_start) {
            keys.emplace_back();
        } else if (event == Event::object_end) {
            keys.pop_back();
        } else if (event == Event::key) {
            require(keys.back().size() < 32 && keys.back().insert(string(value)).second,
                    "too many or duplicate project fields");
        }
        return true;
    };
    auto input = Json::parse(bytes.begin(), bytes.end(), check, false);
    require(input.is_object(), "expected a project JSON object");
    return input;
}

Json parse_state(ByteView bytes) {
    auto state = parse_input(bytes);
    validate_state(state);
    return state;
}

void validate_change(const Json& command) {
    require(command.is_object() && command.contains("action"), "expected a project action");
    const auto& action = string(command.at("action"));
    if (action == "read") {
        fields(command, {"action", "notification"}, {"through"});
        if (command.contains("through")) {
            require(command.at("notification") == "all", "only an inbox read takes a cutoff");
            id(command.at("through"));
        }
        if (command.at("notification") != "all") {
            id(command.at("notification"));
        }
        return;
    }
    if (action == "create_project") {
        fields(command, {"action", "title"}, {"description", "start", "due"});
        basics(command);
        return;
    }
    require(command.contains("project") && command.contains("revision"),
            "an edit needs a project and its revision");
    id(command.at("project"));
    number(command.at("revision"), 1);
    if (action == "archive_project" || action == "restore_project") {
        fields(command, {"action", "project", "revision"});
    } else if (action == "edit_project") {
        fields(command, {"action", "project", "revision"},
               {"title", "description", "start", "due"});
        require(command.size() > 3, "supply the project fields to edit");
        basics(command);
    } else if (action == "create_task" || action == "edit_task") {
        const Names editable{"title",   "description", "start",     "due",
                             "owner",   "status",      "priority",  "milestone",
                             "depends", "case_id",     "record_id", "estimate"};
        if (action == "create_task") {
            fields(command, {"action", "project", "revision", "title"}, editable);
        } else {
            fields(command, {"action", "project", "revision", "task"}, editable);
            require(command.size() > 4, "supply the task fields to edit");
            id(command.at("task"));
        }
        task_fields(command);
    } else if (action == "log_time") {
        fields(command, {"action", "project", "revision", "task", "minutes"});
        id(command.at("task"));
        number(command.at("minutes"), 1, max_minutes);
    } else if (action == "offer") {
        fields(command, {"action", "project", "revision", "task", "to"}, {"note"});
        id(command.at("task"));
        account(string(command.at("to")), false);
        if (command.contains("note")) {
            text(command.at("note"), 2048, false, true);
        }
    } else if (action == "accept" || action == "decline" || action == "cancel_offer") {
        fields(command, {"action", "project", "revision", "task"});
        id(command.at("task"));
    } else if (action == "comment" || action == "edit_comment" || action == "remove_comment") {
        if (action == "comment") {
            fields(command, {"action", "project", "revision", "text"},
                   {"task", "mentions", "reply"});
            if (command.contains("reply")) {
                id(command.at("reply"), true);
            }
        } else {
            if (action == "edit_comment") {
                fields(command, {"action", "project", "revision", "comment", "text"},
                       {"task", "mentions"});
            } else {
                fields(command, {"action", "project", "revision", "comment"}, {"task"});
            }
            id(command.at("comment"));
        }
        if (command.contains("task")) {
            id(command.at("task"), true);
        }
        if (command.contains("text")) {
            text(command.at("text"), 4096, true, true);
        }
        if (command.contains("mentions")) {
            distinct(command.at("mentions"), true);
        }
    } else {
        require(false, "unknown project action");
    }
}

} // namespace kanhe::console::planning
