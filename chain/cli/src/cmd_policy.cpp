// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <print>
#include <string>
#include <utility>
#include <vector>

#include <kanhe/verifier/jcs.hpp>

#include "commands.hpp"
#include "output.hpp"
#include "policy.hpp"
#include "records.hpp"

namespace kanhe::cli {

namespace {

verifier::Requirements criteria(const Args& args) {
    verifier::Requirements r;
    if (const auto count = args.get("min-witnesses")) {
        r.min_witnesses = parse_number(*count, "--min-witnesses");
    }
    if (const auto count = args.get("min-timestamps")) {
        r.min_timestamps = parse_number(*count, "--min-timestamps");
    }
    r.require_membership = args.has("require-membership");
    r.require_current = args.has("require-current");
    r.require_attachments = args.has("require-attachments");
    return r;
}

std::string policy_text(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        throw CommandError{"not a regular policy file: " + path.string()};
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size > verifier::max_policy_bytes) {
        throw CommandError{"cannot read policy of at most 1 MiB: " + path.string()};
    }
    std::string text(static_cast<std::size_t>(size), '\0');
    std::ifstream in(path, std::ios::binary);
    if (!in.read(text.data(), static_cast<std::streamsize>(size)) || in.peek() != EOF || in.bad()) {
        throw CommandError{"cannot read policy: " + path.string()};
    }
    return text;
}

verifier::TrustPolicy decode(std::string_view text) {
    return unwrap(verifier::read_policy(shared_provider(), as_bytes(text),
                                        crypto::openssl::read_certificates),
                  "trust policy");
}

Json describe(const std::filesystem::path& path, const verifier::TrustPolicy& policy) {
    const auto& r = policy.requirements;
    const auto& o = policy.options;
    return {{"path", path.string()},
            {"name", r.name},
            {"sha256", r.sha256},
            {"revoked", policy.revoked},
            {"ledger_id", o.expected_ledger ? Json(hex_id(*o.expected_ledger)) : Json(nullptr)},
            {"min_witnesses", r.min_witnesses},
            {"min_timestamps", r.min_timestamps},
            {"require_membership", r.require_membership},
            {"require_current", r.require_current},
            {"require_attachments", r.require_attachments},
            {"witness_keys", o.trusted_witnesses.size() + o.trusted_network_witnesses.size()},
            {"timestamp_roots", o.trusted_timestamp_roots.size()},
            {"trust_nodes", o.trust_nodes.size()}};
}

void print_item(const Json& item) {
    std::println("{}  {}  {}  {}", item.at("revoked").get<bool>() ? "revoked" : "active ",
                 item.at("name").get<std::string>(), item.at("sha256").get<std::string>(),
                 item.at("path").get<std::string>());
}

int save(const Args& args, const std::filesystem::path& path, const Json& document,
         client::IfExists existing) {
    const std::string text = document.dump(2) + "\n";
    const auto policy = decode(text);
    write_file(path, as_bytes(text), true, existing);
    const auto item = describe(path, policy);
    if (args.json()) {
        print_json(item);
    } else {
        print_item(item);
    }
    return exit_ok;
}

} // namespace

std::optional<verifier::TrustPolicy> load_policy(const Args& args, std::string_view session_pin) {
    const auto path = args.get("policy");
    const auto pin = args.get("policy-sha256");
    if (!path) {
        if (pin) {
            throw UsageError{"--policy-sha256 needs --policy"};
        }
        return std::nullopt;
    }
    auto policy = decode(policy_text(*path));
    if (policy.revoked) {
        throw CommandError{"this trust policy has been revoked"};
    }
    const auto& digest = policy.requirements.sha256;
    if ((pin && *pin != digest) || (!session_pin.empty() && session_pin != digest)) {
        throw CommandError{"trust policy SHA-256 mismatch"};
    }
    return policy;
}

verifier::Requirements check_requirements(const Args& args, protocol::VerifyOptions& options) {
    auto r = criteria(args);
    if (auto policy = load_policy(args)) {
        if (args.has("min-witnesses") || args.has("min-timestamps")) {
            throw UsageError{"use --policy without separate thresholds"};
        }
        const auto applied = verifier::apply_policy(std::move(*policy), options, r);
        if (!applied) {
            throw UsageError{std::string(applied.error().detail)};
        }
    }
    return r;
}

int cmd_policy_create(const Args& args) {
    const std::filesystem::path path = args.need("out");
    if (path.extension() != ".kanhepolicy") {
        throw UsageError{"choose an --out file ending in .kanhepolicy"};
    }
    auto r = criteria(args);
    r.name = args.need("name");
    const auto document = unwrap(
        verifier::policy_json(r, verify_options(args), args.all("distrust")), "creating policy");
    return save(args, path, document, client::IfExists::fail);
}

int cmd_policy_show(const Args& args) {
    const std::filesystem::path path = args.positional().front();
    const auto text = policy_text(path);
    auto item = describe(path, decode(text));
    item["settings"] = unwrap(verifier::parse_i_json(text), "trust policy");
    if (args.json()) {
        print_json(item);
    } else {
        print_item(item);
        std::println("{}", item["settings"].dump(2));
    }
    return exit_ok;
}

int cmd_policy_list(const Args& args) {
    const std::filesystem::path dir = args.positional().front();
    std::vector<std::filesystem::path> paths;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (entry.path().extension() == ".kanhepolicy" && !entry.is_symlink() &&
            entry.is_regular_file()) {
            paths.push_back(entry.path());
        }
    }
    std::ranges::sort(paths);
    Json items = Json::array();
    for (const auto& path : paths) {
        items.push_back(describe(path, decode(policy_text(path))));
    }
    if (args.json()) {
        print_json({{"policies", items}});
    } else {
        for (const auto& item : items) {
            print_item(item);
        }
    }
    return exit_ok;
}

int cmd_policy_revoke(const Args& args) {
    const std::filesystem::path path = args.positional().front();
    if (std::filesystem::is_symlink(path)) {
        throw UsageError{"revoke the original policy file, not a symbolic link"};
    }
    const auto text = policy_text(path);
    const auto policy = decode(text);
    if (policy.revoked) {
        throw CommandError{"trust policy already revoked"};
    }
    auto document = unwrap(verifier::parse_i_json(text), "trust policy");
    document["revoked"] = true;
    return save(args, path, document, client::IfExists::replace);
}

} // namespace kanhe::cli
