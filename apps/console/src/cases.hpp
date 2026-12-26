// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/state.hpp>
#include <kanhe/core/protocol/statement.hpp>

namespace kanhe::console {

/// Public Bo field conventions shared by the queue and a single case. These
/// hints neither authorize an action nor disclose a document's private data.
/// A role names a field holding one person or a list of people.
inline nlohmann::json case_progress(const protocol::LedgerState& state, const cbor::Value& value,
                                    std::string_view reader) {
    using Json = nlohmann::json;
    const auto* pending = value.find("pending");
    Json out{{"next_action", nullptr},
             {"next_role", nullptr},
             {"remaining", nullptr},
             {"people", Json::array()},
             {"pending", pending && pending->as_array() ? pending->as_array()->size() : 0U}};
    const auto* fields = value.find("fields");
    if (fields == nullptr || fields->as_map() == nullptr) {
        return out;
    }
    for (const auto* key : {"next_action", "next_role"}) {
        if (const auto* v = fields->find(key);
            v && v->as_text() && v->as_text()->size() <= protocol::max_function_name) {
            out[key] = *v->as_text();
        }
    }
    if (const auto* v = fields->find("remaining")) {
        // Do not round an integer in the browser or present a negative
        // sentinel as a count.
        if (const auto n = v->as_uint64(); n && *n < (std::uint64_t{1} << 53)) {
            out["remaining"] = *n;
        }
    }
    if (!out["next_role"].is_string()) {
        return out;
    }
    const auto& role = out["next_role"].get_ref<const std::string&>();
    const auto* assigned = role.empty() ? nullptr : fields->find(std::string_view(role));
    if (assigned == nullptr) {
        return out;
    }
    auto add = [&](const cbor::Value& v) {
        if (!v.as_bytes()) {
            return;
        }
        const auto id = protocol::to_id(*v.as_bytes());
        const auto* actor = id ? state.actor(*id) : nullptr;
        if (!actor || actor->kind != protocol::ActorKind::person || actor->revoked) {
            return;
        }
        const std::string hex = to_hex(id->bytes());
        out["people"].push_back(
            {{"id", hex}, {"name", actor->display_name}, {"reader", hex == reader}});
    };
    if (const auto* people = assigned->as_array()) {
        // Never give a partial roster for an unexpectedly large field.
        if (people->size() <= 64) {
            for (const auto& person : *people) {
                add(person);
            }
        }
    } else {
        add(*assigned);
    }
    return out;
}

} // namespace kanhe::console
