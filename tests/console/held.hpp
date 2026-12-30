// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <filesystem>
#include <utility>

#include <nlohmann/json.hpp>

#include <kanhe/ledger/ledger.hpp>
#include <kanhe/node/approvals.hpp>

#include "world.hpp"

namespace console_tests {

/// The node's held statements (spec v0.20) as the console's approval hooks
/// reach them: an ApprovalDesk on the ledger, its files in the ledger's
/// folder; a statement whose rules are met is registered with its
/// approvals, as POST /v1/approvals and /v1/approvals/ID answer.
struct HeldAtNode {
    kanhe::ledger::Ledger& ledger;
    kanhe::ledger::Clock& clock;
    std::filesystem::path dir;
    kanhe::node::ApprovalDesk desk;

    HeldAtNode(kanhe::ledger::Ledger& on, kanhe::ledger::Clock& at, std::filesystem::path in)
        : ledger(on), clock(at), dir(std::move(in)), desk(dir) {}

    void serve(console::Console& web);

    static http::Response answer(int status, const nlohmann::json& value);

private:
    http::Response progress_answer(kanhe::Result<kanhe::node::HeldProgress> progress);
};

} // namespace console_tests
