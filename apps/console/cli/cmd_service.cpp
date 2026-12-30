// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Install and manage the per-user console service.

#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <print>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include <kanhe/client/support.hpp>
#include <kanhe/console/sessions.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "support.hpp"

// POSIX process environment passed to the service manager.
extern char** environ;

namespace kanhe::cli {

namespace {

// The console as a per-user background service: a LaunchAgent on macOS, a
// systemd user unit elsewhere. It starts at login and restarts if it fails;
// `console stop` stops it until the next login. Locked at start, it signs
// nothing until a passkey's sign-in (or --unlock-file) unlocks it.

constexpr std::string_view service_label = "com.cirraya.kanhe.console";
constexpr std::string_view service_unit = "kanhe-console.service";

struct ServicePlace {
    std::filesystem::path directory;
    std::filesystem::path file;
    bool launchd = false;
};

ServicePlace service_place(const Args& args) {
    ServicePlace out;
#if defined(__APPLE__)
    out.launchd = true;
#endif
    if (const auto dir = args.get("unit-dir")) {
        out.directory = *dir;
    } else {
        const char* home = std::getenv("HOME");
        if (home == nullptr || *home == '\0') {
            throw UsageError{"no home folder: pass --unit-dir"};
        }
        if (out.launchd) {
            out.directory = std::filesystem::path(home) / "Library" / "LaunchAgents";
        } else if (const char* config = std::getenv("XDG_CONFIG_HOME");
                   config != nullptr && std::filesystem::path(config).is_absolute()) {
            out.directory = std::filesystem::path(config) / "systemd" / "user";
        } else {
            out.directory = std::filesystem::path(home) / ".config" / "systemd" / "user";
        }
    }
    out.file = out.directory /
               (out.launchd ? std::string(service_label) + ".plist" : std::string(service_unit));
    return out;
}

std::string xml_text(std::string_view text) {
    std::string out;
    for (const char c : text) {
        switch (c) {
        case '&':
            out += "&amp;";
            break;
        case '<':
            out += "&lt;";
            break;
        case '>':
            out += "&gt;";
            break;
        default:
            out += c;
        }
    }
    return out;
}

/// A systemd word: quoted, with its quotes and backslashes escaped.
std::string unit_word(std::string_view text) {
    std::string out = "\"";
    for (const char c : text) {
        if (c == '"' || c == '\\') {
            out += '\\';
        }
        out += c == '%' ? std::string("%%") : std::string(1, c);
    }
    return out + "\"";
}

std::string service_text(const ServicePlace& place, const std::vector<std::string>& command,
                         const std::filesystem::path& log) {
    if (place.launchd) {
        std::string arguments;
        for (const std::string& word : command) {
            arguments += "    <string>" + xml_text(word) + "</string>\n";
        }
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
               "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
               "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
               "<plist version=\"1.0\">\n<dict>\n"
               "  <key>Label</key>\n  <string>" +
               std::string(service_label) +
               "</string>\n"
               "  <key>ProgramArguments</key>\n  <array>\n" +
               arguments +
               "  </array>\n"
               "  <key>EnvironmentVariables</key>\n  <dict>\n"
               "    <key>KANHE_NO_BROWSER</key>\n    <string>1</string>\n  </dict>\n"
               "  <key>RunAtLoad</key>\n  <true/>\n"
               "  <key>KeepAlive</key>\n  <dict>\n"
               "    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n"
               "  <key>StandardOutPath</key>\n  <string>" +
               xml_text(log.string()) +
               "</string>\n"
               "  <key>StandardErrorPath</key>\n  <string>" +
               xml_text(log.string()) + "</string>\n</dict>\n</plist>\n";
    }
    std::string exec;
    for (const std::string& word : command) {
        exec += (exec.empty() ? "" : " ") + unit_word(word);
    }
    return "[Unit]\n"
           "Description=Kanhe console\n"
           "After=network-online.target\n\n"
           "[Service]\n"
           "ExecStart=" +
           exec +
           "\n"
           "Environment=KANHE_NO_BROWSER=1\n"
           "Restart=on-failure\n"
           "RestartSec=5\n\n"
           "[Install]\n"
           "WantedBy=default.target\n";
}

/// Runs a platform tool (launchctl, systemctl); its exit status.
int run_tool(std::vector<std::string> words) {
    std::vector<char*> argv;
    for (std::string& w : words) {
        argv.push_back(w.data());
    }
    argv.push_back(nullptr);
    pid_t child = 0;
    if (::posix_spawnp(&child, argv.front(), nullptr, nullptr, argv.data(), environ) != 0) {
        return -1;
    }
    int status = 0;
    ::waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string gui_domain() {
    return "gui/" + std::to_string(::getuid());
}

} // namespace

int cmd_console_service_install(const Args& args) {
    const std::filesystem::path dir = std::filesystem::absolute(args.console_ledger());
    const ServicePlace place = service_place(args);
    std::vector<std::string> command{self_path(), "run", "--ledger", dir.string(), "--quiet"};
    if (const auto port = args.get("port")) {
        command.insert(command.end(), {"--port", *port});
    }
    if (const auto file = args.get("unlock-file")) {
        command.insert(command.end(), {"--unlock-file", std::filesystem::absolute(*file).string()});
    }
    const std::filesystem::path log = console::state_directory(dir) / "console.log";
    const std::string text = service_text(place, command, log);
    if (args.has("print")) {
        std::print("{}", text);
        return exit_ok;
    }
    std::filesystem::create_directories(place.directory);
    std::filesystem::create_directories(console::state_directory(dir));
    write_file(place.file, as_bytes(text), false);
    bool started = false;
    if (!args.has("no-start")) {
        if (place.launchd) {
            static_cast<void>(run_tool(
                {"launchctl", "bootout", gui_domain() + "/" + std::string(service_label)}));
            started = run_tool({"launchctl", "bootstrap", gui_domain(), place.file.string()}) == 0;
        } else {
            started = run_tool({"systemctl", "--user", "daemon-reload"}) == 0 &&
                      run_tool({"systemctl", "--user", "enable", "--now",
                                std::string(service_unit)}) == 0;
        }
    }
    if (args.json()) {
        print_json({{"file", place.file.string()}, {"ledger", dir.string()}, {"started", started}});
        return exit_ok;
    }
    std::println("installed {} for {}", place.file.string(), dir.string());
    std::println("{}", started ? "it runs now, and at each login (console open opens it)"
                               : "it runs at the next login (or start it now: kanhe-console run)");
    return exit_ok;
}

int cmd_console_service_uninstall(const Args& args) {
    const ServicePlace place = service_place(args);
    if (!args.has("no-start")) {
        if (place.launchd) {
            static_cast<void>(run_tool(
                {"launchctl", "bootout", gui_domain() + "/" + std::string(service_label)}));
        } else {
            static_cast<void>(
                run_tool({"systemctl", "--user", "disable", "--now", std::string(service_unit)}));
        }
    }
    const bool removed = std::filesystem::remove(place.file);
    if (!args.has("no-start") && !place.launchd) {
        static_cast<void>(run_tool({"systemctl", "--user", "daemon-reload"}));
    }
    if (args.json()) {
        print_json({{"file", place.file.string()}, {"removed", removed}});
    } else {
        if (removed) {
            std::println("uninstalled {}: the console no longer starts at login (its ledger and "
                         "backups stay)",
                         place.file.string());
        } else {
            std::println("no service at {}", place.file.string());
        }
    }
    return exit_ok;
}

int cmd_console_service_status(const Args& args) {
    const ServicePlace place = service_place(args);
    const bool installed = std::filesystem::exists(place.file);
    std::string ledger;
    if (installed) {
        const Bytes bytes = read_file(place.file);
        const std::string text(bytes.begin(), bytes.end());
        // The word after --ledger, as either format writes it.
        for (const auto& [before, after] :
             {std::pair<std::string_view, std::string_view>{"<string>--ledger</string>",
                                                            "</string>"},
              std::pair<std::string_view, std::string_view>{"\"--ledger\" \"", "\""}}) {
            std::size_t at = text.find(before);
            if (at == std::string::npos) {
                continue;
            }
            at += before.size();
            if (before.starts_with("<")) {
                at = text.find("<string>", at);
                at = at == std::string::npos ? at : at + 8;
            }
            const std::size_t end = at == std::string::npos ? at : text.find(after, at);
            if (end != std::string::npos) {
                ledger = text.substr(at, end - at);
            }
        }
    }
    const std::optional<std::filesystem::path> dir =
        ledger.empty() ? std::nullopt : std::optional<std::filesystem::path>(ledger);
    const bool running = dir && running_console(console::state_directory(*dir)).has_value();
    if (args.json()) {
        print_json({{"installed", installed},
                    {"file", place.file.string()},
                    {"ledger", dir ? Json(dir->string()) : Json()},
                    {"running", running}});
        return exit_ok;
    }
    if (!installed) {
        std::println("no console service installed (console service install)");
        return exit_ok;
    }
    std::println("installed: {} for {}; {}", place.file.string(), ledger,
                 running ? "running" : "not running now");
    return exit_ok;
}

} // namespace kanhe::cli
