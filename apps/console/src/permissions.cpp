// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// A grant has one scope. The console and the browser both derive its
// permissions from that scope, including who must approve its use.

#include <algorithm>
#include <array>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <kanhe/console/people.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/protocol/access.hpp>
#include <kanhe/core/protocol/contracts.hpp>

namespace kanhe::console {

namespace {

using protocol::StatementType;

constexpr std::array people_types{StatementType::actor_register, StatementType::actor_revoke,
                                  StatementType::delegation_grant, StatementType::delegation_revoke,
                                  StatementType::actor_set_presence};

bool has(const protocol::Scope& scope, StatementType type) {
    return std::ranges::contains(scope.statement_types, type);
}

} // namespace

std::vector<std::string> mechanism_record_types() {
    return {std::string(protocol::access_grant_type), std::string(protocol::access_receipt_type),
            std::string(protocol::access_request_type),
            std::string(protocol::contract_consent_type)};
}

protocol::Scope scope_of(const Permissions& p) {
    protocol::Scope scope;
    auto add = [&](StatementType t) {
        if (!std::ranges::contains(scope.statement_types, t)) {
            scope.statement_types.push_back(t);
        }
    };
    if (p.register_documents || p.act) {
        add(StatementType::record_register);
    }
    if (p.endorse) {
        add(StatementType::record_endorse);
    }
    if (p.revoke) {
        add(StatementType::record_revoke);
    }
    if (p.act) {
        add(StatementType::contract_call);
    }
    if (p.rules) {
        add(StatementType::contract_deploy);
        add(StatementType::contract_retire);
    }
    if (p.people) {
        for (const StatementType t : people_types) {
            add(t);
        }
    }
    if (scope.statement_types.empty()) {
        throw std::invalid_argument("choose at least one thing they may do");
    }
    std::ranges::sort(scope.statement_types);
    // Documents of the chosen kinds (or any), and always the mechanisms'
    // own records: consents, and access requests, grants, and receipts. One
    // list covers every record statement the scope allows, so acting (which
    // registers the mechanisms' records) without registering documents
    // leaves no documents to endorse or revoke.
    const bool documents = p.register_documents || p.endorse || p.revoke;
    if (p.act && !p.register_documents && (p.endorse || p.revoke)) {
        throw std::invalid_argument("to endorse or revoke documents while acting under rules, "
                                    "they must register documents too: grant either apart");
    }
    if (!documents || p.kinds) {
        std::vector<std::string> types =
            documents && p.kinds ? *p.kinds : std::vector<std::string>{};
        for (std::string& t : mechanism_record_types()) {
            if (!std::ranges::contains(types, t)) {
                types.push_back(std::move(t));
            }
        }
        std::ranges::sort(types);
        scope.record_types = std::move(types);
    }
    if (p.contracts && (p.act || p.rules)) {
        std::vector<protocol::Id> contracts = *p.contracts;
        std::ranges::sort(contracts, {}, [](const protocol::Id& id) { return to_hex(id.bytes()); });
        contracts.erase(std::ranges::unique(contracts).begin(), contracts.end());
        if (contracts.empty()) {
            throw std::invalid_argument("choose at least one set of rules, or all");
        }
        scope.contracts = std::move(contracts);
    }
    if (p.functions) {
        if (!p.act || p.functions->empty()) {
            throw std::invalid_argument("choose at least one function for acting under rules");
        }
        scope.functions = *p.functions;
        std::ranges::sort(*scope.functions);
        if (std::ranges::adjacent_find(*scope.functions) != scope.functions->end()) {
            throw std::invalid_argument("choose each function once");
        }
    }
    scope.not_after = p.until;
    scope.may_delegate = p.people;
    scope.require_presence = true;
    if (p.approvals) {
        // As the scope encodes it: approvers ascending, each once; the
        // ledger checks who they are when it takes the grant.
        protocol::ApprovalRule rule = *p.approvals;
        std::ranges::sort(rule.approvers, {},
                          [](const protocol::Id& id) { return to_hex(id.bytes()); });
        rule.approvers.erase(std::ranges::unique(rule.approvers).begin(), rule.approvers.end());
        if (rule.needed < 1 || rule.needed > protocol::max_rule_approvers ||
            rule.approvers.size() < rule.needed ||
            rule.approvers.size() > protocol::max_rule_approvers) {
            throw std::invalid_argument("approvals: choose at least as many people as must "
                                        "approve, 1 to 16");
        }
        if (rule.within < protocol::min_approval_window ||
            rule.within > protocol::max_approval_window) {
            throw std::invalid_argument("approvals come within 1 minute to 30 days");
        }
        scope.approvals = std::move(rule);
    }
    return scope;
}

Permissions permissions_of(const protocol::Scope& scope) {
    Permissions p;
    const auto mechanisms = mechanism_record_types();
    if (scope.record_types) {
        std::vector<std::string> kinds;
        for (const std::string& t : *scope.record_types) {
            if (!std::ranges::contains(mechanisms, t)) {
                kinds.push_back(t);
            }
        }
        p.kinds = kinds;
        p.register_documents = has(scope, StatementType::record_register) && !kinds.empty();
    } else {
        p.register_documents = has(scope, StatementType::record_register);
    }
    p.endorse = has(scope, StatementType::record_endorse);
    p.revoke = has(scope, StatementType::record_revoke);
    p.act = has(scope, StatementType::contract_call);
    p.contracts = scope.contracts;
    p.functions = scope.functions;
    p.rules =
        has(scope, StatementType::contract_deploy) || has(scope, StatementType::contract_retire);
    p.people = std::ranges::any_of(people_types, [&](StatementType t) { return has(scope, t); });
    p.until = scope.not_after;
    p.in_person = scope.require_presence;
    p.may_delegate = scope.may_delegate;
    p.approvals = scope.approvals;
    for (const StatementType t : scope.statement_types) {
        const bool covered =
            t == StatementType::record_register || t == StatementType::record_endorse ||
            t == StatementType::record_revoke || t == StatementType::contract_call ||
            t == StatementType::contract_deploy || t == StatementType::contract_retire ||
            std::ranges::contains(people_types, t);
        if (!covered) {
            p.other.emplace_back(protocol::name(t));
        }
    }
    return p;
}

nlohmann::json permissions_json(const Permissions& p) {
    nlohmann::json contracts;
    if (p.contracts) {
        contracts = nlohmann::json::array();
        for (const protocol::Id& c : *p.contracts) {
            contracts.push_back(to_hex(c.bytes()));
        }
    }
    return {{"register", p.register_documents},
            {"kinds", p.kinds ? nlohmann::json(*p.kinds) : nlohmann::json()},
            {"endorse", p.endorse},
            {"revoke", p.revoke},
            {"act", p.act},
            {"contracts", contracts},
            {"functions", p.functions ? nlohmann::json(*p.functions) : nlohmann::json()},
            {"rules", p.rules},
            {"people", p.people},
            {"until", p.until ? nlohmann::json(*p.until) : nlohmann::json()},
            {"in_person", p.in_person},
            {"may_delegate", p.may_delegate},
            {"approvals", p.approvals ? rule_json(*p.approvals) : nlohmann::json()},
            {"other", p.other}};
}

nlohmann::json rule_json(const protocol::ApprovalRule& rule) {
    nlohmann::json approvers = nlohmann::json::array();
    for (const protocol::Id& a : rule.approvers) {
        approvers.push_back(to_hex(a.bytes()));
    }
    return {{"k", rule.needed},
            {"approvers", approvers},
            {"within", rule.within},
            {"without_presence", rule.without_presence}};
}

nlohmann::json scope_json(const protocol::Scope& scope) {
    nlohmann::json types = nlohmann::json::array();
    for (const StatementType t : scope.statement_types) {
        types.push_back(std::string(protocol::name(t)));
    }
    nlohmann::json contracts;
    if (scope.contracts) {
        contracts = nlohmann::json::array();
        for (const protocol::Id& c : *scope.contracts) {
            contracts.push_back(to_hex(c.bytes()));
        }
    }
    auto optional_list = [](const std::optional<std::vector<std::string>>& list) {
        return list ? nlohmann::json(*list) : nlohmann::json();
    };
    return {{"types", types},
            {"record_types", optional_list(scope.record_types)},
            {"contracts", contracts},
            {"functions", optional_list(scope.functions)},
            {"request_kinds", optional_list(scope.request_kinds)},
            {"not_before", scope.not_before ? nlohmann::json(*scope.not_before) : nlohmann::json()},
            {"not_after", scope.not_after ? nlohmann::json(*scope.not_after) : nlohmann::json()},
            {"may_delegate", scope.may_delegate},
            {"require_presence", scope.require_presence},
            {"approvals", scope.approvals ? rule_json(*scope.approvals) : nlohmann::json()}};
}

} // namespace kanhe::console
