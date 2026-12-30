// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Plan and carry out long-term key transitions for a console.

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <print>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <kanhe/client/approvals.hpp>
#include <kanhe/client/long_term.hpp>
#include <kanhe/console/activity.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/core/protocol/keys.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/node/long_term.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "serve.hpp"
#include "support.hpp"

namespace kanhe::cli {

namespace {

std::optional<crypto::PublicKey> console_sealed_key(const console::KeyStore& keys,
                                                    std::string_view name) {
    for (const console::SealedKeyInfo& k : keys.keys()) {
        if (k.name == name) {
            return k.public_key;
        }
    }
    return std::nullopt;
}

void settle_console_long_term_keys(const protocol::LedgerState& state,
                                   const console::KeyStore& keys) {
    auto settle = [&](std::string_view current, std::string_view next, std::string_view retired,
                      const crypto::PublicKey& in_effect) {
        const auto made = console_sealed_key(keys, next);
        if (!made || *made != in_effect) {
            return;
        }
        const auto kept = console_sealed_key(keys, current);
        if (kept && *kept != *made) {
            keys.seal(retired, keys.open(current));
        }
        if (!kept || *kept != *made) {
            keys.seal(current, keys.open(next));
        }
        static_cast<void>(keys.remove_key(next));
    };
    settle(console::log_key_name, console::next_log_key_name, console::retired_log_key_name,
           state.log_key());
    settle(console::root_key_name, console::next_root_key_name, console::retired_root_key_name,
           state.root_key());
}

std::string long_term_key_words(const Session& session, const crypto::PublicKey& key) {
    const protocol::Id kid =
        unwrap(protocol::key_id(session.provider(), session.state().hash(), key), "key id");
    return std::format("{} {}", crypto::name(key.algorithm), short_id(kid));
}

Json long_term_key_entry(const Session& session, const crypto::PublicKey& key) {
    Json out = public_key_json(key);
    out["kid"] = id_json(
        unwrap(protocol::key_id(session.provider(), session.state().hash(), key), "key id"));
    return out;
}

Json long_term_step_json(const Session& session, const client::LongTermStep& s) {
    Json out{{"step", s.name}, {"status", s.status}};
    if (s.name != "checkpoint") {
        out["from"] = s.from ? long_term_key_entry(session, *s.from) : Json(nullptr);
        out["to"] = s.to ? long_term_key_entry(session, *s.to)
                         : Json{{"algorithm", crypto::name(console::long_term_algorithm)}};
        out["statement_id"] = s.statement ? id_json(*s.statement) : Json(nullptr);
        out["index"] = s.index ? Json(*s.index) : Json(nullptr);
    } else {
        out["tree_size"] = s.tree_size ? Json(*s.tree_size) : Json(nullptr);
    }
    if (s.error) {
        out["error"] = *s.error;
    }
    return out;
}

void print_long_term_step(const Session& session, const client::LongTermStep& s) {
    const std::string_view title = s.name == "rotate-log-key"    ? "log key:   "
                                   : s.name == "rotate-root-key" ? "root key:  "
                                                                 : "checkpoint:";
    if (s.name == "checkpoint") {
        if (s.status == "made" || s.status == "done") {
            std::println("  {} size {}, signed with the log key in effect{}", title,
                         s.tree_size.value_or(0), s.status == "done" ? " (made before)" : "");
        } else if (s.status == "failed") {
            std::println("  {} not made: {}", title, s.error.value_or(""));
        } else {
            std::println("  {} one with the new log key", title);
        }
        return;
    }
    const std::string from = s.from ? long_term_key_words(session, *s.from) : std::string("?");
    const std::string to = s.to ? long_term_key_words(session, *s.to)
                                : std::format("a new {} key, sealed in the console",
                                              crypto::name(console::long_term_algorithm));
    if (s.status == "kept") {
        std::println("  {} {} is post-quantum already: kept", title, from);
    } else if (s.status == "done") {
        std::println("  {} {} (rotated before)", title, to);
    } else if (s.status == "rotated") {
        std::println("  {} rotated at index {}: {} -> {}", title, s.index.value_or(0), from, to);
    } else if (s.status == "sent-for-approval") {
        std::println("  {} {} -> {}: sent for approval", title, from, to);
    } else {
        std::println("  {} {} -> {}", title, from, to);
    }
}

std::vector<std::pair<std::string, protocol::Id>> console_held_rotations(Session& session) {
    std::vector<std::pair<std::string, protocol::Id>> out;
    const auto listed = client::list_held(session, std::nullopt, false, 0);
    const protocol::Id& ledger_id = session.state().ledger_id();
    for (const auto& item : listed["approvals"]) {
        if (!item.is_object() || item.value("state", std::string()) != "open") {
            continue;
        }
        const std::string type = item.value("type", std::string());
        if (type != "ledger-rotate-log-key" && type != "actor-rotate-key") {
            continue;
        }
        const protocol::Id id = client::held_id(session, item.value("id", std::string()));
        const auto file = client::fetch_held(session, id);
        if (const auto which = client::long_term_rotation(file.statement.statement, ledger_id)) {
            out.emplace_back(*which == "rotate-log-key" ? "the log key's rotation"
                                                        : "the root key's rotation",
                             id);
        }
    }
    return out;
}

} // namespace

int cmd_console_long_term(const Args& args) {
    const bool dry_run = args.has("dry-run");
    const bool remote = server_option(args).has_value();
    const std::filesystem::path ledger_dir = args.console_ledger();
    const std::filesystem::path state_dir = console::state_directory(ledger_dir);
    if (!remote) {
        require_ledger_directory(ledger_dir);
        if (const auto pid = running_console(state_dir)) {
            throw CommandError{std::format(
                "the console runs (process {}): stop it first (kanhe-console stop), pass "
                "--server, or convert from Settings in the browser",
                *pid)};
        }
    }
    if (!args.has("for-approval") && args.has("approval-note")) {
        throw UsageError{"--approval-note goes with --for-approval"};
    }
    if (const auto note = args.get("approval-note");
        note && (note->empty() || note->size() > 1000)) {
        throw UsageError{"--approval-note is 1 to 1,000 bytes"};
    }
    console::KeyStore keys(state_dir);
    unlock_console_keys(keys, args);

    std::unique_ptr<Session> opened;
    if (remote || args.has("ledger") ||
        (std::getenv("KANHE_LEDGER") != nullptr && *std::getenv("KANHE_LEDGER") != '\0')) {
        opened = std::make_unique<Session>(args);
    } else {
        opened = std::make_unique<Session>(ledger_dir);
        client::ApprovalMode mode;
        mode.hint = "add --for-approval";
        if (const auto file = args.get("for-approval")) {
            mode.send = true;
            if (!file->empty()) {
                mode.file = *file;
            }
        }
        mode.note = args.get("approval-note");
        mode.preparer = "cli";
        opened->set_approval_mode(std::move(mode));
    }
    Session& session = *opened;

    if (!dry_run) {
        settle_console_long_term_keys(session.state(), keys);
    }
    const protocol::LedgerState& state = session.state();
    const protocol::Id ledger_id = state.ledger_id();
    const crypto::PublicKey current_root = state.root_key();
    const crypto::PublicKey current_log = state.log_key();

    auto wanted_log = console_sealed_key(keys, console::next_log_key_name);
    if (!wanted_log && state.log_keys().size() > 1 &&
        node::post_quantum_algorithm(current_log.algorithm)) {
        wanted_log = current_log;
    }
    auto wanted_root = console_sealed_key(keys, console::next_root_key_name);
    if (!wanted_root && state.root_keys().size() > 1 &&
        node::post_quantum_algorithm(current_root.algorithm)) {
        wanted_root = current_root;
    }

    std::vector<client::LongTermStep> steps =
        client::plan_long_term(state, wanted_root, wanted_log);
    client::LongTermStep& log_step = steps[0];
    client::LongTermStep& root_step = steps[1];
    client::LongTermStep& made = steps[2];
    const bool rotates = client::long_term_rotates(steps);

    if (!rotates && ((log_step.status == "kept" && root_step.status == "kept") ||
                     client::long_term_checkpointed(session.ledger()).has_value())) {
        throw CommandError{std::format(
            "the root key and the log key are post-quantum already ({}, {}): nothing to convert",
            long_term_key_words(session, current_root), long_term_key_words(session, current_log))};
    }
    if (rotates) {
        const auto sealed_root = console_sealed_key(keys, console::root_key_name);
        if (!sealed_root || *sealed_root != current_root) {
            throw CommandError{"this console does not hold the organization's root key in effect: "
                               "prepare the ledger with kanhe ledger long-term instead"};
        }
        const auto held = console_held_rotations(session);
        if (!held.empty()) {
            throw CommandError{std::format(
                "{} ({}) waits for the guardians' approvals: approve it (kanhe approval give {}), "
                "or withdraw it (kanhe approval withdraw {}), then run this again",
                held.front().first, hex_id(held.front().second), short_id(held.front().second),
                short_id(held.front().second))};
        }
    }
    if (!remote && !rotates && !console_sealed_key(keys, console::log_key_name)) {
        throw CommandError{"this console holds no sealed log key to sign the checkpoint"};
    }

    const protocol::GuardianSetting* guardians = state.guardians();
    const bool guarded = guardians != nullptr && guardians->guardians.has_value();
    if (rotates && guarded && !dry_run && !session.approval_mode().send) {
        throw UsageError{"guardians guard the rotations of the root and log keys (" +
                         client::rule_text(session, *guardians->guardians) +
                         "): add --for-approval, and run this again once each rotation is "
                         "registered"};
    }

    auto remaining_json = [&] {
        Json out = Json::array();
        for (const client::LongTermStep& s : steps) {
            if (s.status == "planned" || s.status == "sent-for-approval" || s.status == "failed") {
                out.push_back(s.name);
            }
        }
        return out;
    };
    auto remaining_words = [&] {
        std::string out;
        for (const client::LongTermStep& s : steps) {
            if (s.status == "planned" || s.status == "sent-for-approval" || s.status == "failed") {
                const std::string_view words = s.name == "rotate-log-key" ? "the log key's rotation"
                                               : s.name == "rotate-root-key"
                                                   ? "the root key's rotation"
                                                   : "the checkpoint";
                out += (out.empty() ? "" : ", ") + std::string(words);
            }
        }
        return out;
    };
    auto result_json = [&] {
        Json out{{"ledger_id", id_json(ledger_id)},
                 {"dry_run", dry_run},
                 {"algorithm", crypto::name(console::long_term_algorithm)}};
        Json list = Json::array();
        for (const client::LongTermStep& s : steps) {
            list.push_back(long_term_step_json(session, s));
        }
        out["steps"] = std::move(list);
        out["guardians"] =
            guarded ? Json{{"k", guardians->guardians->needed},
                           {"of", guardians->guardians->approvers.size()},
                           {"summary", client::rule_text(session, *guardians->guardians)}}
                    : Json(nullptr);
        out["remaining"] = remaining_json();
        return out;
    };

    if (dry_run) {
        if (args.json()) {
            Json out = result_json();
            out["long_term"] =
                Json::parse(node::long_term_json(session.ledger(), session.now()).dump());
            print_json(out);
            return exit_ok;
        }
        std::println("the plan for ledger {} ({}):", short_id(ledger_id), state.organization());
        for (const client::LongTermStep& s : steps) {
            print_long_term_step(session, s);
        }
        if (guarded && rotates) {
            std::println("guardians guard both rotations ({}): each goes for approval "
                         "(--for-approval), and this runs again once each is registered",
                         client::rule_text(session, *guardians->guardians));
        }
        std::println("nothing was changed (--dry-run)");
        return exit_ok;
    }

    std::vector<std::string> sealed_names;
    for (auto [step, next_name] : {std::pair{&log_step, console::next_log_key_name},
                                   std::pair{&root_step, console::next_root_key_name}}) {
        if (step->status != "planned" || step->to) {
            continue;
        }
        const auto generated = unwrap(
            crypto::openssl::KeyPair::generate(console::long_term_algorithm), "generating the key");
        keys.seal(next_name, generated);
        step->to = generated.public_key();
        sealed_names.emplace_back(next_name);
    }

    client::ApprovalMode mode = session.approval_mode();
    client::LongTermStep* sending = nullptr;
    mode.sent = [&](const client::SentForApproval& sent) {
        sending->status = "sent-for-approval";
        sending->statement = sent.statement;
        if (args.json()) {
            protocol::Timestamp lapses = 0;
            for (const protocol::RuleTally& r : sent.tally.rules) {
                lapses = lapses == 0 ? r.lapses_at : std::min(lapses, r.lapses_at);
            }
            Json out = result_json();
            out["sent_for_approval"] = {{"step", sending->name},
                                        {"statement_id", id_json(sent.statement)},
                                        {"where", sent.file          ? "file"
                                                  : session.remote() ? "server"
                                                                     : "ledger directory"},
                                        {"file", sent.file ? Json(sent.file->string()) : Json()},
                                        {"rules", tally_json(session, sent.tally)},
                                        {"lapses_at", iso_time(lapses)}};
            out["keys_sealed"] = sealed_names;
            print_json(out);
        } else {
            print_sent_for_approval(args, session, sent);
            std::println("Once it is registered, run kanhe-console long-term again: it goes on "
                         "with what remains ({}).",
                         remaining_words());
        }
        throw CommandFinished{0};
    };
    session.set_approval_mode(std::move(mode));

    ledger::SystemClock clock;
    for (client::LongTermStep* s : {&log_step, &root_step}) {
        if (s->status != "planned") {
            continue;
        }
        sending = s;
        const auto root_signer = keys.open(console::root_key_name);
        const protocol::Id id = session.submit(root_signer, client::long_term_body(ledger_id, *s),
                                               std::nullopt, std::nullopt, std::nullopt);
        s->status = "rotated";
        s->statement = id;
        s->index = session.state().statement_index(id);
        settle_console_long_term_keys(session.state(), keys);
        console::record_activity(
            state_dir,
            {clock.now(),
             "cli",
             s->name == "rotate-log-key" ? "long-term.log-key" : "long-term.root-key",
             {{"statement", hex_id(id)}, {"key", s->name == "rotate-log-key" ? "log" : "top"}}});
    }

    if (const auto covered = client::long_term_checkpointed(session.ledger())) {
        made.status = "done";
        made.tree_size = *covered;
    } else if (session.remote()) {
        try {
            made.tree_size = session.checkpoint(LogKey{}).checkpoint.tree_size;
            made.status = "made";
        } catch (const CommandError& e) {
            made.status = "failed";
            made.error = e.message + " (restart the console so its server loads the rotated log "
                                     "key, then run this again)";
        }
    } else {
        session.require_primary();
        const auto log_signer = keys.open(console::log_key_name);
        made.tree_size =
            unwrap(session.ledger().checkpoint(log_signer), "checkpointing with the new log key")
                .checkpoint.tree_size;
        made.status = "made";
    }

    const Json long_term =
        Json::parse(node::long_term_json(session.ledger(), session.now()).dump());
    if (args.json()) {
        Json out = result_json();
        out["keys_sealed"] = sealed_names;
        out["long_term"] = long_term;
        print_json(out);
        return made.status == "failed" ? exit_failure : exit_ok;
    }
    std::println("ledger {} ({}):", short_id(ledger_id), state.organization());
    for (const client::LongTermStep& s : steps) {
        print_long_term_step(session, s);
    }
    if (made.status == "failed") {
        return exit_failure;
    }
    std::println("Its root and log keys are post-quantum now.");
    return exit_ok;
}

} // namespace kanhe::cli
