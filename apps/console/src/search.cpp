// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Searches and reports for the console's page: the node's search index, read
// with the HTTP API's query parameters (search/query.hpp), for anyone signed
// in. The index holds only what the ledger holds in the clear; a thing's page
// still decides who sees its private fields.

#include <chrono>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

#include <kanhe/console/console.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/search/index.hpp>
#include <kanhe/search/query.hpp>

#include "cases.hpp"
#include "responses.hpp"

namespace kanhe::console {

http::Response Console::search_route(const http::Request& request) const {
    auto who = authenticate(request);
    if (auto* refused = std::get_if<http::Response>(&who)) {
        return std::move(*refused);
    }
    search::Index* index = search_index();
    const ledger::Ledger* served = ledger();
    const std::string_view path = request.path;
    const bool work = path == "/console/api/search/instances" && request.query.contains("work");
    if (index == nullptr || served == nullptr) {
        return error(503,
                     path == "/console/api/search/instances" && index == nullptr
                         ? "index_unavailable"
                         : "unavailable",
                     "this console's node keeps no search index");
    }
    // What was just registered here is found at once (a first bulk build
    // stays the follower's, so searches never block on it).
    if (index->as_of() < served->size()) {
        static_cast<void>(index->catch_up(std::chrono::seconds(2)));
    }
    search::Params params;
    bool csv = false;
    for (const auto& [name, value] : request.query) {
        if (work && name == "work") {
            if (value != "1") {
                return error(400, "invalid_argument", "work must be 1");
            }
            continue;
        }
        if (name == "format") {
            if (value != "csv" && value != "json") {
                return error(400, "invalid_argument", "format is csv or json");
            }
            csv = value == "csv";
            continue;
        }
        params.emplace_back(name, value);
    }
    auto refused = [](const std::string& problem) {
        return json(400, {{"error", {{"code", "invalid_argument"}, {"message", problem}}}});
    };
    auto search_error = [](const Error& e) {
        switch (e.code) {
        case Errc::unsupported:
            return error(422, "unsupported", e.detail);
        case Errc::unavailable:
            return error(503, "unavailable", e.detail);
        default:
            return error(400, "invalid_argument", e.detail);
        }
    };
    auto report = [&](const Result<search::Report>& r, std::string_view of) {
        if (!r) {
            return search_error(r.error());
        }
        if (csv) {
            const std::string text = search::to_csv(*r);
            return download(Bytes(text.begin(), text.end()), std::string(of) + "-report.csv",
                            "text/csv; charset=utf-8");
        }
        return json(200, search::to_json(*r));
    };
    if (path == "/console/api/search/records") {
        const auto q = search::parse_record_search(params);
        if (const auto* problem = std::get_if<std::string>(&q)) {
            return refused(*problem);
        }
        const auto& s = std::get<search::RecordSearch>(q);
        const auto page = index->records(s.filter, s.page);
        return page ? json(200, search::to_json(*page)) : search_error(page.error());
    }
    if (path == "/console/api/search/instances") {
        auto q = search::parse_instance_search(params);
        if (const auto* problem = std::get_if<std::string>(&q)) {
            return refused(*problem);
        }
        auto& s = std::get<search::InstanceSearch>(q);
        if (work) {
            if (s.filter.final.value_or(false) || csv || s.page.limit > 100) {
                return refused("the work list reads up to 100 unfinished cases as JSON");
            }
            s.filter.final = false;
            s.filter.referenced = true;
        }
        const auto page = index->instances(s.filter, s.page);
        if (!page) {
            return search_error(page.error());
        }
        using Json = nlohmann::json;
        bool current = page->as_of == served->size();
        Json out;
        if (work) {
            const Signed& signer = std::get<Signed>(who);
            const People people = load_people(services_.directory);
            const User* reader = people.find(signer.user);
            const std::string actor = reader && signer.role != Role::viewer ? reader->actor : "";
            Json rows = Json::array();
            // The index supplies candidates. Never mix their old references
            // and positions with progress from a newer instance head.
            served->read_state([&](const protocol::LedgerState& state) {
                for (const auto& r : page->rows) {
                    const auto* i = state.instance(r.id);
                    if (!i || !r.reference || i->head != r.last_index || i->final) {
                        current = false;
                        continue;
                    }
                    Json row = case_progress(state, i->state.value(), actor);
                    row.update(
                        Json{{"id", to_hex(r.id.bytes())},
                             {"reference", *r.reference},
                             {"contract", to_hex(r.contract.bytes())},
                             {"contract_name", r.contract_name ? Json(*r.contract_name) : Json()},
                             {"status", r.status ? Json(*r.status) : Json()},
                             {"final", i->final},
                             {"last_index", i->head},
                             {"open_requests", i->open_requests.size()}});
                    rows.push_back(std::move(row));
                }
            });
            // The index counts log entries, including state commitments.
            current = current && page->as_of == served->size();
            out = {{"instances", std::move(rows)},
                   {"as_of", page->as_of},
                   {"next", page->next ? Json(*page->next) : Json()}};
        } else {
            out = search::to_json(*page);
        }
        out["time"] = services_.clock->now();
        out["complete"] = current && !page->next;
        out["scan"] = !current ? "lagging" : page->next ? "partial" : "complete";
        return json(200, out);
    }
    if (path == "/console/api/reports/records") {
        const auto q = search::parse_record_report(params);
        if (const auto* problem = std::get_if<std::string>(&q)) {
            return refused(*problem);
        }
        const auto& s = std::get<search::RecordReport>(q);
        return report(index->report(s.filter, s.report), "records");
    }
    const auto q = search::parse_instance_report(params);
    if (const auto* problem = std::get_if<std::string>(&q)) {
        return refused(*problem);
    }
    const auto& s = std::get<search::InstanceReport>(q);
    return report(index->report(s.filter, s.report), "things");
}

} // namespace kanhe::console
