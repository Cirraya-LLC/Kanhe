// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include <kanhe/console/projects.hpp>

#include "project_validation.hpp"

namespace kanhe::console {
namespace {

using planning::Json;
using planning::project_day;
using std::chrono::days;
using std::chrono::sys_days;
constexpr int week = 7;
using Minutes = std::array<std::uint64_t, week>;

std::string_view text(const Json& row, const char* name) {
    return row.at(name).get_ref<const std::string&>();
}

struct Allocation {
    std::string_view reason;
    Minutes minutes{};
};

std::optional<Allocation> allocation(const Json& task, sys_days start) {
    const auto begin = text(task, "start");
    const auto due = text(task, "due");
    if (begin.empty() && due.empty()) {
        return Allocation{"undated"};
    }
    const auto first = project_day(begin.empty() ? due : begin);
    if (first >= start + days{week}) {
        return std::nullopt;
    }
    const auto last = begin.empty() || due.empty() ? first : project_day(due);
    if (last < start) {
        return Allocation{"late"};
    }
    const auto estimate = task.at("estimate").get<std::uint64_t>();
    const auto spent = task.at("spent").get<std::uint64_t>();
    if (estimate <= spent) {
        return Allocation{"unestimated"};
    }

    // Divide over all remaining days, including those after this window.
    // Assign any extra minutes to the earliest days and visit at most seven.
    const auto from = std::max(start, first);
    const auto offset = static_cast<std::size_t>((from - start).count());
    const auto span = static_cast<std::uint64_t>((last - from).count()) + 1;
    const auto remaining = estimate - spent;
    Allocation result{"planned"};
    for (std::size_t i = 0; i < span && offset + i < result.minutes.size(); ++i) {
        result.minutes[offset + i] = remaining / span + (i < remaining % span ? 1U : 0U);
    }
    return result;
}

struct Person {
    std::string_view id;
    std::string_view name;
    bool former;
    Minutes minutes{};
    Json tasks = Json::array();
};

} // namespace

nlohmann::json project_schedule(const Json& view, std::string_view start, unsigned capacity) {
    if (capacity == 0 || capacity > 1440) {
        throw ProjectError(400, "invalid_argument", "daily capacity must be 1 to 1440 minutes");
    }
    const auto first = project_day(start);
    auto dates = Json::array();
    for (int i = 0; i < week; ++i) {
        const std::chrono::year_month_day date{first + days{i}};
        const auto year = static_cast<int>(date.year());
        if (year > 9999) {
            throw ProjectError(400, "invalid_argument", "the schedule extends past 9999-12-31");
        }
        dates.push_back(std::format("{:04}-{:02}-{:02}", year, static_cast<unsigned>(date.month()),
                                    static_cast<unsigned>(date.day())));
    }

    std::vector<Person> people;
    std::map<std::string_view, std::size_t> index;
    const auto person = [&](std::string_view id, std::string_view name, bool former) -> Person& {
        const auto [where, added] = index.try_emplace(id, people.size());
        if (added) {
            people.push_back({id, name, former});
        }
        return people[where->second];
    };
    for (const auto& member : view.at("people")) {
        person(text(member, "id"), text(member, "name"), false);
    }
    for (const auto& project : view.at("projects")) {
        if (project.at("archived") == true) {
            continue;
        }
        for (const auto& task : project.at("tasks")) {
            if (task.at("status") == "done" || task.at("status") == "cancelled") {
                continue;
            }
            const auto work = allocation(task, first);
            if (!work) {
                continue;
            }
            const auto owner = text(task, "owner");
            const auto name = owner.empty() ? owner : owner.substr(owner.find(':') + 1);
            auto& row = person(owner, name, !owner.empty());
            for (std::size_t i = 0; i < row.minutes.size(); ++i) {
                row.minutes[i] += work->minutes[i];
            }
            row.tasks.push_back({{"project", project.at("id")},
                                 {"name", project.at("title")},
                                 {"id", task.at("id")},
                                 {"title", task.at("title")},
                                 {"minutes", work->minutes},
                                 {"reason", work->reason}});
        }
    }

    // Current people first, then former owners, then unassigned work.
    std::ranges::sort(people, {}, [](const Person& p) {
        return std::tuple{p.id.empty(), p.former, p.name, p.id};
    });
    Json result{{"me", view.at("me")}, {"role", view.at("role")}, {"capacity", capacity}};
    result["days"] = std::move(dates);
    auto rows = Json::array();
    for (auto& entry : people) {
        rows.push_back({{"id", entry.id},
                        {"name", entry.name},
                        {"former", entry.former},
                        {"minutes", entry.minutes}});
        rows.back()["tasks"] = std::move(entry.tasks);
    }
    result["people"] = std::move(rows);
    return result;
}

} // namespace kanhe::console
