// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// The console's first views, read from the ledger the node serves under its
// readers' lock. Lists are hints: a thing's page fetches the thing's
// evidence from /v1 and verifies it in the browser.

#include <algorithm>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

#include <kanhe/client/errors.hpp>
#include <kanhe/client/readiness.hpp>
#include <kanhe/client/views.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/node/approvals.hpp>

#include "responses.hpp"

namespace kanhe::console {

namespace {

/// At most this many of each kind in a list, newest first.
constexpr std::size_t list_limit = 500;

nlohmann::json actor_name(const protocol::LedgerState& state, const protocol::Id& id) {
    const protocol::ActorState* actor = state.actor(id);
    return {{"id", client::id_json(id)},
            {"name", actor != nullptr ? nlohmann::json(actor->display_name) : nlohmann::json()}};
}

} // namespace

namespace {

/// Why there is no ledger to read: locked (the API opens once unlocked), or
/// not there yet.
http::Response no_ledger(const KeyStore* keys) {
    if (keys != nullptr && keys->initialized() && !keys->unlocked()) {
        return error(423, "locked", "the console is locked: unlock it first");
    }
    return error(503, "unavailable", "the console has no ledger yet");
}

} // namespace

http::Response Console::node_route(const Signed& who) const {
    const ledger::Ledger* served = nullptr;
    RuntimeStatus runtime;
    {
        const std::lock_guard lock(api_mutex_);
        served = ledger_;
        runtime = runtime_;
    }
    if (served == nullptr) {
        return no_ledger(services_.keys);
    }
    using Json = nlohmann::json;
    Json out{{"node", runtime ? runtime() : Json(nullptr)},
             {"ledger_id", client::id_json(served->id())},
             {"entries", served->size()},
             {"observed_at", services_.clock->now()},
             {"backup", nullptr},
             {"last_restore_drill", nullptr},
             {"build_provenance", "not-checked"}};
    // Even when history no longer validates, the operator needs to see
    // what happened. Do not summarize an unusable ledger as trusted.
    if (out["node"].is_object() && !out["node"]["available"].get<bool>()) {
        return json(200, out);
    }
    const bool manages = may_hold_keys(who.role);
    const auto dir = services_.directory.parent_path();
    served->read_state(
        [&](const protocol::LedgerState& state) { out["organization"] = state.organization(); });
    out["manages"] = manages;
    out["trust"] = client::trust_coverage(*served, manages ? std::optional(dir) : std::nullopt);
    out["long_term"] = long_term_status();
    out["readiness"] = manages ? client::post_quantum_readiness(*served, dir) : Json(nullptr);
    // Show the outcome of the last backup without names, paths or diagnostics.
    // A recorded success alone cannot attest to the file on disk today.
    try {
        const BackupStatus status = load_backup_status(services_.directory);
        const auto backup = backup_view(status);
        out["backup"] = {{"folder", backup.at("folder")},
                         {"at", backup.at("at")},
                         {"size", backup.at("size")},
                         {"overdue", backup.at("overdue")},
                         {"problem", !backup.at("problem").is_null()}};
        if (const auto& d = status.drill;
            d && d->ledger_id == out["ledger_id"].get_ref<const std::string&>()) {
            out["last_restore_drill"] = {
                {"at", d->at}, {"created", d->created}, {"entries", d->entries}};
        }
    } catch (const client::ActionError&) {
        // No access to the backup status.
    } catch (const std::exception&) {
        // A damaged status file must not hide the node's validation report.
    }
    return json(200, out);
}

http::Response Console::home_route(const Signed& who) const {
    const ledger::Ledger* const served = ledger();
    if (served == nullptr) {
        return no_ledger(services_.keys);
    }
    // What follows statements sent for approval and registered since.
    follow_up();
    nlohmann::json out;
    // What waits for this person's approval, and what they sent for it
    // (spec v0.20): counts for Home, the list on its own screen.
    const People people = load_people(services_.directory);
    const User* user = people.find(who.user);
    std::optional<protocol::Id> actor;
    if (user != nullptr && !user->actor.empty()) {
        if (const auto bytes = from_hex(user->actor)) {
            if (auto id = protocol::to_id(*bytes)) {
                actor = *id;
            }
        }
    }
    const std::filesystem::path ledger_dir = services_.directory.parent_path();
    nlohmann::json approvals;
    served->read_state([&](const protocol::LedgerState& state) {
        std::size_t waiting = 0;
        std::size_t sent = 0;
        for (const auto& [id, held] : node::held_statements(ledger_dir)) {
            if (actor && node::may_approve(*services_.provider, state, held, *actor)) {
                ++waiting;
            }
            // Theirs, or (for an owner) the organization's.
            const auto parsed =
                protocol::parse_statement(*services_.provider, held.statement, state.hash());
            const protocol::ActorState* by = parsed && parsed->statement.actor_id
                                                 ? state.actor(*parsed->statement.actor_id)
                                                 : nullptr;
            const bool theirs =
                by != nullptr && ((actor && parsed->statement.actor_id == actor) ||
                                  (who.role == Role::owner && by->is_organization()));
            sent += theirs ? 1U : 0U;
        }
        if (actor) {
            for (const nlohmann::json& p : proposals_json(state, actor, std::nullopt, "en")) {
                waiting += p.value("may_approve", false) ? 1U : 0U;
            }
        }
        approvals = {{"waiting", waiting}, {"sent", sent}};
    });
    served->read_state([&](const protocol::LedgerState& state) {
        std::size_t open_requests = 0;
        for (const auto& [key, request] : state.requests()) {
            open_requests += request.open() ? 1U : 0U;
        }
        out = {
            {"ledger",
             {{"id", client::id_json(state.ledger_id())}, {"organization", state.organization()}}},
            {"you", {{"user", who.user}, {"role", name_of(who.role)}}},
            {"counts",
             {{"actors", state.actors().size()},
              {"records", state.records().size()},
              {"contracts", state.contracts().size()},
              {"instances", state.instances().size()},
              {"open_requests", open_requests}}}};
    });
    out["approvals"] = std::move(approvals);
    out["backup"] = backup_view();
    // Reminders for the long term (spec v0.21): a log key that a quantum
    // computer could forge, and time-stamp authorities' certificates that
    // expire within 90 days.
    const nlohmann::json long_term = long_term_status();
    if (long_term.is_object()) {
        const auto log_key = long_term.find("log_key");
        out["long_term"] = {{"log_key_classical", log_key != long_term.end() &&
                                                      log_key->is_object() &&
                                                      !log_key->value("post_quantum", false)},
                            {"certificates_expiring",
                             long_term.value("certificates_expiring", nlohmann::json::array())}};
    }
    return json(200, out);
}

http::Response Console::things_route(const http::Request& request) const {
    auto who = authenticate(request);
    if (auto* refused = std::get_if<http::Response>(&who)) {
        return std::move(*refused);
    }
    const ledger::Ledger* const served = ledger();
    if (served == nullptr) {
        return no_ledger(services_.keys);
    }
    nlohmann::json records = nlohmann::json::array();
    nlohmann::json instances = nlohmann::json::array();
    bool more = false;
    served->read_state([&](const protocol::LedgerState& state) {
        std::vector<const protocol::RecordState*> rs;
        for (const auto& [key, r] : state.records()) {
            rs.push_back(&r);
        }
        std::ranges::sort(rs, std::greater{}, &protocol::RecordState::registered_at_index);
        more = rs.size() > list_limit;
        rs.resize(std::min(rs.size(), list_limit));
        for (const protocol::RecordState* r : rs) {
            records.push_back({{"id", client::id_json(r->id)},
                               {"type", r->record_type},
                               {"state", r->state},
                               {"revoked", r->revoked},
                               {"superseded", r->superseded_by.has_value()},
                               {"registrant", actor_name(state, r->registrant)},
                               {"endorsements", r->endorsements.size()},
                               {"index", r->registered_at_index}});
        }
        std::vector<const protocol::InstanceState*> is;
        for (const auto& [key, i] : state.instances()) {
            is.push_back(&i);
        }
        std::ranges::sort(is, std::greater{}, &protocol::InstanceState::head);
        more = more || is.size() > list_limit;
        is.resize(std::min(is.size(), list_limit));
        for (const protocol::InstanceState* i : is) {
            const protocol::ContractState* contract = state.contract(i->contract);
            instances.push_back(
                {{"id", client::id_json(i->id)},
                 {"contract", client::id_json(i->contract)},
                 {"contract_name", contract != nullptr && contract->name
                                       ? nlohmann::json(*contract->name)
                                       : nlohmann::json()},
                 {"status", i->status ? nlohmann::json(*i->status) : nlohmann::json()},
                 {"final", i->final},
                 {"open_requests", i->open_requests.size()},
                 {"head", i->head}});
        }
    });
    return json(200, {{"records", records}, {"instances", instances}, {"more", more}});
}

} // namespace kanhe::console
