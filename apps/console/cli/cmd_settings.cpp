// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Console preferences, archive links and user-defined document kinds.

#include <algorithm>
#include <filesystem>
#include <optional>
#include <print>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <kanhe/client/ranges.hpp>
#include <kanhe/console/kinds.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/settings.hpp>
#include <kanhe/ledger/storage.hpp>
#include <kanhe/node/trust.hpp>
#include <kanhe/verifier/report.hpp>

#include "console_commands.hpp"
#include "output.hpp"
#include "serve.hpp"
#include "support.hpp"

namespace kanhe::cli {

namespace {

/// The archives that keep the ledger, as Settings lists them (kanhe trust
/// archive changes them).
std::vector<node::ArchiveLink> archives_in(const std::filesystem::path& ledger) {
    auto archives = node::load_archive_links(ledger);
    if (!archives) {
        throw CommandError{(ledger / "trust" / "archives.json").string() +
                           ": the list of archives is damaged"};
    }
    return std::move(*archives);
}

Json settings_json(const console::Settings& settings,
                   const std::vector<node::ArchiveLink>& archives) {
    Json listed = Json::array();
    for (const node::ArchiveLink& a : archives) {
        listed.push_back({{"url", a.url}, {"added", verifier::iso_time(a.added)}});
    }
    return {
        {"language", settings.language ? Json(*settings.language) : Json()},
        {"backup_folder", settings.backup_folder ? Json(settings.backup_folder->string()) : Json()},
        {"archives", listed}};
}

void print_settings(const Args& args, const console::Settings& settings,
                    const std::filesystem::path& ledger) {
    const std::vector<node::ArchiveLink> archives = archives_in(ledger);
    if (args.json()) {
        print_json(settings_json(settings, archives));
        return;
    }
    std::println("language: {}", settings.language.value_or("each browser's own"));
    std::println("backup folder: {}", settings.backup_folder
                                          ? settings.backup_folder->string()
                                          : std::string("none chosen (console settings set "
                                                        "--backup-folder DIR)"));
    if (archives.empty()) {
        std::println("archives: none (kanhe trust archive add URL)");
    }
    for (const node::ArchiveLink& a : archives) {
        std::println("archive: {} (added {})", a.url, verifier::format_time(a.added));
    }
}

} // namespace

int cmd_console_settings_show(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    try {
        print_settings(args, console::load_settings(console::state_directory(dir)), dir);
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
    return exit_ok;
}

int cmd_console_settings_set(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const auto language = args.get("language");
    const auto folder = args.get("backup-folder");
    if (!language && !folder) {
        throw UsageError{"give --language, --backup-folder, or both"};
    }
    if (language && *language != "browser" && !console::valid_language(*language)) {
        throw UsageError{"--language is en, zh-Hant-HK, zh-Hans-CN, or browser"};
    }
    const std::filesystem::path state = console::state_directory(dir);
    std::filesystem::create_directories(state);
    const auto lock =
        unwrap(ledger::DirectoryLock::acquire(state), "locking the console's settings");
    console::Settings settings;
    try {
        settings = console::load_settings(state);
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
    if (language) {
        settings.language =
            *language == "browser" ? std::nullopt : std::optional<std::string>(*language);
    }
    if (folder) {
        if (*folder == "none") {
            settings.backup_folder.reset();
        } else {
            const std::filesystem::path chosen = std::filesystem::absolute(*folder);
            if (const auto problem = console::prepare_backup_folder(chosen)) {
                throw CommandError{*problem};
            }
            settings.backup_folder = chosen.lexically_normal();
        }
    }
    console::save_settings(state, settings);
    print_settings(args, settings, dir);
    return exit_ok;
}

namespace {

/// A kind sheet in the command line's JSON (keys in the sheet's order).
Json kind_value(const console::Kind& kind) {
    return Json::parse(console::kind_json(kind).dump());
}

std::vector<console::Kind> read_kinds(const std::filesystem::path& state) {
    try {
        return console::load_kinds(state);
    } catch (const std::runtime_error& e) {
        throw CommandError{e.what()};
    }
}

void print_kind(const console::Kind& kind) {
    std::println("{} ({})", kind.name, kind.type);
    if (!kind.description.empty()) {
        std::println("  {}", kind.description);
    }
    for (const console::KindField& f : kind.fields) {
        std::println("  field {:<24} {:<8} {}{}{}", f.name, console::name_of(f.type),
                     f.is_private ? "private" : "public", f.required ? ", required" : "",
                     f.provable ? ", provable as " + client::provable_encoding_text(*f.provable)
                                : std::string());
    }
    std::println(
        "  files: {}{}",
        kind.files == console::KindFiles::none       ? "none"
        : kind.files == console::KindFiles::required ? "required"
                                                     : "optional",
        kind.files != console::KindFiles::none && kind.keep_files ? ", kept with the record" : "");
    auto listed = [](const std::vector<std::string>& names) {
        std::string out;
        for (const std::string& name : names) {
            out += (out.empty() ? "" : ", ") + name;
        }
        return out;
    };
    if (!kind.printed.empty()) {
        std::println("  printed on its certificates: {}", listed(kind.printed));
    }
    if (!kind.answers.empty()) {
        std::println("  the console answers questions about: {}", listed(kind.answers));
    }
}

} // namespace

int cmd_console_kind_add(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string file = args.positional().front();
    const Bytes bytes = read_file(file);
    const auto sheet = Json::parse(bytes.begin(), bytes.end(), nullptr, false);
    console::Kind kind;
    try {
        kind = console::parse_kind(sheet);
    } catch (const std::invalid_argument& e) {
        throw UsageError{file + ": " + e.what()};
    }
    const std::filesystem::path state = console::state_directory(dir);
    std::filesystem::create_directories(state);
    const auto lock = unwrap(ledger::DirectoryLock::acquire(state), "locking the console's kinds");
    std::vector<console::Kind> kinds = read_kinds(state);
    const auto same = std::ranges::find(kinds, kind.type, &console::Kind::type);
    const bool replaced = same != kinds.end();
    if (replaced && !args.has("replace")) {
        throw CommandError{"a kind of type " + kind.type + " exists (--replace replaces it)"};
    }
    if (replaced) {
        *same = kind;
    } else {
        kinds.push_back(kind);
    }
    try {
        console::save_kinds(state, kinds);
    } catch (const std::invalid_argument& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        print_json(kind_value(kind));
    } else {
        std::println("{} the kind {} ({})", replaced ? "replaced" : "added", kind.name, kind.type);
    }
    return exit_ok;
}

int cmd_console_kind_list(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const auto kinds = read_kinds(console::state_directory(dir));
    if (args.json()) {
        Json list = Json::array();
        for (const auto& k : kinds) {
            list.push_back(kind_value(k));
        }
        print_json(list);
        return exit_ok;
    }
    if (kinds.empty()) {
        std::println("no kinds (console kind add FILE)");
    }
    for (const auto& k : kinds) {
        std::println("{:<32} {} ({} fields)", k.type, k.name, k.fields.size());
    }
    return exit_ok;
}

int cmd_console_kind_show(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const auto kinds = read_kinds(console::state_directory(dir));
    const auto found = std::ranges::find(kinds, args.positional().front(), &console::Kind::type);
    if (found == kinds.end()) {
        throw CommandError{"no kind of type " + args.positional().front()};
    }
    if (args.json()) {
        print_json(kind_value(*found));
    } else {
        print_kind(*found);
    }
    return exit_ok;
}

int cmd_console_kind_remove(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::filesystem::path state = console::state_directory(dir);
    const std::string type = args.positional().front();
    std::filesystem::create_directories(state);
    const auto lock = unwrap(ledger::DirectoryLock::acquire(state), "locking the console's kinds");
    std::vector<console::Kind> kinds = read_kinds(state);
    if (std::erase_if(kinds, [&](const console::Kind& k) { return k.type == type; }) == 0) {
        throw CommandError{"no kind of type " + type};
    }
    console::save_kinds(state, kinds);
    if (args.json()) {
        print_json({{"removed", type}});
    } else {
        std::println("removed the kind {}; its records stay on the ledger", type);
    }
    return exit_ok;
}

} // namespace kanhe::cli
