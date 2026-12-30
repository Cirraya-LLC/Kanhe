// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include "held.hpp"

#include <string>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <kanhe/core/bytes.hpp>
#include <kanhe/core/error.hpp>
#include <kanhe/core/protocol/state.hpp>

namespace console_tests {

http::Response HeldAtNode::answer(int status, const nlohmann::json& value) {
    http::Response r;
    r.status = status;
    const std::string text = value.dump();
    r.body.assign(text.begin(), text.end());
    return r;
}

http::Response HeldAtNode::progress_answer(kanhe::Result<kanhe::node::HeldProgress> progress) {
    if (!progress) {
        return answer(409, {{"error", {{"message", progress.error().detail}}}});
    }
    REQUIRE(kanhe::node::apply_held_changes(dir, progress->changes));
    if (progress->verdict == kanhe::node::HeldProgress::Verdict::ready) {
        const auto registered = ledger.submit(progress->held.statement, progress->approvals);
        if (!registered) {
            return answer(409, {{"error", {{"message", registered.error().detail}}}});
        }
        REQUIRE(kanhe::node::apply_held_changes(
            dir, desk.registered(progress->id, registered->index, clock.now())));
        return answer(201, {{"statement_id", kanhe::to_hex(registered->statement_id.bytes())},
                            {"index", registered->index}});
    }
    nlohmann::json held;
    ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
        held = kanhe::node::held_json(provider(), s, progress->id, progress->held);
    });
    held["status"] = "waiting";
    return answer(202, held);
}

void HeldAtNode::serve(console::Console& web) {
    web.set_approvals(console::ApprovalHooks{
        [this](kanhe::Bytes hold_request, auto respond) {
            auto candidate = kanhe::node::decode_hold_request(hold_request);
            REQUIRE(candidate);
            candidate->preparer = "console";
            kanhe::Result<kanhe::node::HeldProgress> progress =
                kanhe::fail(kanhe::Errc::unavailable, "no state");
            ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                progress = desk.hold(provider(), s, std::move(*candidate), clock.now());
            });
            respond(progress_answer(std::move(progress)));
        },
        [this](const kanhe::protocol::Id& statement, kanhe::Bytes approval, auto respond) {
            kanhe::Result<kanhe::node::HeldProgress> progress =
                kanhe::fail(kanhe::Errc::unavailable, "no state");
            ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                progress = desk.approve(provider(), s, statement, approval, clock.now());
            });
            respond(progress_answer(std::move(progress)));
        },
        [this](const kanhe::protocol::Id& statement, auto respond) {
            auto changes = desk.withdraw(statement, clock.now());
            if (!changes) {
                respond(answer(404, {{"error", {{"message", changes.error().detail}}}}));
                return;
            }
            REQUIRE(kanhe::node::apply_held_changes(dir, *changes));
            http::Response gone;
            gone.status = 204;
            respond(std::move(gone));
        },
        [this](const kanhe::protocol::Id& statement, const kanhe::protocol::Id& approver,
               auto respond) {
            kanhe::Result<std::vector<kanhe::node::HeldChange>> changes =
                kanhe::fail(kanhe::Errc::unavailable, "no state");
            ledger.read_state([&](const kanhe::protocol::LedgerState& s) {
                changes = desk.decline(provider(), s, statement, approver, clock.now());
            });
            if (!changes) {
                respond(answer(409, {{"error", {{"message", changes.error().detail}}}}));
                return;
            }
            REQUIRE(kanhe::node::apply_held_changes(dir, *changes));
            respond(answer(200, {{"declined", true}}));
        }});
}

} // namespace console_tests
