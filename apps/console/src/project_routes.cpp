// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

#include <kanhe/console/console.hpp>
#include <kanhe/console/projects.hpp>

#include "project_validation.hpp"
#include "responses.hpp"

namespace kanhe::console {
namespace {

using Json = nlohmann::json;
constexpr std::size_t queue_limit = 200;

Json schedule_request(const http::Request& request, const Json& view) {
    const auto start = request.query.find("start");
    const auto limit = request.query.find("capacity");
    if (start == request.query.end() ||
        request.query.size() != (limit == request.query.end() ? 1U : 2U)) {
        throw ProjectError(400, "invalid_argument",
                           "provide a start date and optional daily capacity");
    }
    unsigned capacity = 480;
    if (limit != request.query.end()) {
        const auto& value = limit->second;
        const auto* end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data(), end, capacity);
        if (parsed.ec != std::errc{} || parsed.ptr != end) {
            throw ProjectError(400, "invalid_argument", "capacity must be a number of minutes");
        }
    }
    return project_schedule(view, start->second, capacity);
}

const std::string& field(const Json& row, const char* name) {
    return row.at(name).get_ref<const std::string&>();
}

// The queue needs enough for the next step, without copying discussions,
// descriptions or handover notes into its response. Rank before limiting
// so a routine backlog cannot hide a requested transfer or an urgent task.
Json project_work(const Json& view) {
    struct Row {
        const Json* project;
        const Json* task;
        bool incoming;
        bool mine;
        bool waiting;
    };
    const auto& me = field(view, "me");
    std::map<std::string_view, std::string_view> names;
    for (const auto& person : view.at("people")) {
        names.emplace(field(person, "id"), field(person, "name"));
    }
    std::vector<Row> rows;
    for (const auto& project : view.at("projects")) {
        if (project.at("archived") == true) {
            continue;
        }
        std::set<std::string_view> done;
        for (const auto& task : project.at("tasks")) {
            if (task.at("status") == "done") {
                done.insert(field(task, "id"));
            }
        }
        for (const auto& task : project.at("tasks")) {
            if (task.at("status") == "done" || task.at("status") == "cancelled") {
                continue;
            }
            const auto& handoff = task.at("handoff");
            const bool incoming =
                view.at("write") == true && !handoff.is_null() && handoff.at("to") == me;
            const bool mine = view.at("write") == true && task.at("owner") == me;
            const auto& links = task.at("depends");
            const bool waiting = std::any_of(links.begin(), links.end(), [&](const Json& id) {
                return !done.contains(id.get_ref<const std::string&>());
            });
            rows.push_back({&project, &task, incoming, mine, waiting});
        }
    }
    const auto rank = [](const Row& row) {
        const std::string_view due = field(*row.task, "due");
        const bool urgent = field(*row.task, "priority") == "urgent";
        return std::tuple{!row.incoming, !urgent, !row.mine,
                          due.empty(),   due,     std::string_view(field(*row.task, "id"))};
    };
    const auto count = std::min(rows.size(), queue_limit);
    std::ranges::partial_sort(rows, rows.begin() + static_cast<std::ptrdiff_t>(count),
                              std::ranges::less{}, rank);
    auto items = Json::array();
    for (std::size_t i = 0; i < count; ++i) {
        const auto& [project, entry, incoming, mine, waiting] = rows[i];
        const Json& task = *entry;
        const auto& owner = field(task, "owner");
        const auto person = names.find(owner);
        items.push_back({{"project", project->at("id")},
                         {"name", project->at("title")},
                         {"id", task.at("id")},
                         {"title", task.at("title")},
                         {"owner", person == names.end() ? std::string_view{} : person->second},
                         {"former", !owner.empty() && person == names.end()},
                         {"mine", mine},
                         {"incoming", incoming},
                         {"handoff", !task.at("handoff").is_null()},
                         {"waiting", waiting},
                         {"status", task.at("status")},
                         {"due", task.at("due")},
                         {"priority", task.at("priority")}});
    }
    std::size_t unread = 0;
    std::string latest;
    for (const auto& note : view.at("notifications")) {
        if (note.at("read") == false && ++unread == 1) {
            latest = field(note, "id");
        }
    }
    return {{"items", std::move(items)},
            {"role", view.at("role")},
            {"complete", count == rows.size()},
            {"unread", unread},
            {"latest", latest}};
}

} // namespace

http::Response Console::projects_route(const http::Request& request) const {
    auto who = authenticate(request);
    if (auto* refused = std::get_if<http::Response>(&who)) {
        return std::move(*refused);
    }
    const Signed& login = std::get<Signed>(who);
    const ProjectSession session{login.user, login.session.created};
    const bool work = request.path.ends_with("/work");
    const bool schedule = request.path.ends_with("/schedule");
    try {
        if (request.method == "GET") {
            auto view = project_view(services_.directory, session);
            if (work) {
                view = project_work(view);
            } else if (schedule) {
                view = schedule_request(request, view);
            }
            view["time"] = services_.clock->now();
            return json(200, view);
        }
        if (work || schedule || request.method != "POST") {
            auto refused = error(405, "unsupported", "method not allowed");
            refused.headers.emplace_back("Allow", work || schedule ? "GET" : "GET, POST");
            return refused;
        }
        if (request.body.size() > 128 * 1024) {
            return error(413, "too_large", "a project edit is too large");
        }
        const auto edit = planning::parse_input(request.body);
        return json(200, change_project(services_.directory, session, edit, *services_.clock,
                                        *services_.entropy));
    } catch (const ProjectError& problem) {
        return error(problem.status, problem.code, problem.what());
    }
}

} // namespace kanhe::console
