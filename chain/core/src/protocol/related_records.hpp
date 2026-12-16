// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <algorithm>
#include <optional>
#include <vector>

#include <kanhe/core/protocol/claims.hpp>

namespace kanhe::protocol::detail {

// The ledger passes a span. The verifier projects the same statements from
// the replayed history without copying their bodies, credentials or scripts.
std::optional<Id> find_claim_source(const auto& events) {
    for (const Statement& s : events) {
        const auto* body = std::get_if<RecordRegisterBody>(&s.body);
        if (body != nullptr && body->record_type == claim_type && body->metadata) {
            if (auto claim = decode_claim(*body->metadata)) {
                return claim->source;
            }
        }
    }
    return std::nullopt;
}

std::vector<Id> collect_related_records(const auto& events, const Id& ledger) {
    std::vector<Id> out;
    auto add = [&](const Id& id) {
        if (!std::ranges::contains(out, id)) {
            out.push_back(id);
        }
    };
    if (const auto source = find_claim_source(events)) {
        add(*source);
    }
    // The record's own registration is its first event; a later one in its
    // history registered the version that superseded it (v0.10), whose
    // sources are that version's.
    if (!events.empty()) {
        if (const auto* r = std::get_if<RecordRegisterBody>(&events.front().body)) {
            for (const Source& s : r->sources) {
                if (s.ledger == ledger) {
                    add(s.record);
                }
            }
        }
    }
    for (const Statement& statement : events) {
        if (statement.provenance && statement.provenance->script) {
            add(*statement.provenance->script);
        }
    }
    return out;
}

} // namespace kanhe::protocol::detail
