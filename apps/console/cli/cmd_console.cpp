// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Start, inspect, open and stop the console, including the hooks for serve.

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <iostream>
#include <memory>
#include <optional>
#include <print>
#include <ranges>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include <kanhe/client/support.hpp>
#include <kanhe/console/console.hpp>
#include <kanhe/console/deferred.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/setup.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/protocol/exchange.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/node/api.hpp>
#include <kanhe/node/credentials.hpp>
#include <kanhe/node/record_files.hpp>
#include <kanhe/node/server.hpp>
#include <kanhe/search/served.hpp>
#include <kanhe/verifier/credentials.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "serve.hpp"
#include "support.hpp"

// POSIX: the process's environment, for the browser it opens.
extern char** environ;

namespace kanhe::cli {

namespace {

/// What the console runs its compiler as: the bo program beside this one
/// (the packages install them together); else nothing, and its rules routes
/// say so.
std::string console_compiler() {
    const std::filesystem::path bo = std::filesystem::path(self_path()).parent_path() / "bo";
    std::error_code ec;
    return std::filesystem::is_regular_file(bo, ec) ? bo.string() : std::string();
}

/// The first line of a small file of the console's, if it exists.
std::optional<std::string> state_line(const std::filesystem::path& file) {
    if (!std::filesystem::exists(file)) {
        return std::nullopt;
    }
    const Bytes bytes = client::read_file(file);
    std::string line(bytes.begin(), bytes.end());
    line = line.substr(0, line.find('\n'));
    return line;
}

/// Publish only after worker startup. Remove the marker on normal exit
/// and when a later startup step, such as writing the response, fails.
class ConsolePid {
public:
    explicit ConsolePid(const std::filesystem::path& state) : file_(state / "pid") {}
    ConsolePid(const ConsolePid&) = delete;
    ConsolePid& operator=(const ConsolePid&) = delete;

    void publish() {
        client::write_file(file_, as_bytes(std::to_string(::getpid()) + "\n"), true);
        published_ = true;
    }

    ~ConsolePid() {
        if (published_) {
            std::error_code ignored;
            std::filesystem::remove(file_, ignored);
        }
    }

private:
    std::filesystem::path file_;
    bool published_ = false;
};

} // namespace

/// The running console's process, if its pid file names a live one.
std::optional<pid_t> running_console(const std::filesystem::path& state) {
    const auto line = state_line(state / "pid");
    if (!line) {
        return std::nullopt;
    }
    pid_t pid = 0;
    try {
        pid = static_cast<pid_t>(std::stol(*line));
    } catch (const std::exception&) {
        return std::nullopt;
    }
    if (pid <= 0 || (::kill(pid, 0) != 0 && errno == ESRCH)) {
        return std::nullopt;
    }
    return pid;
}

namespace {

/// Opens `target` (a URL or a file) in the person's browser; false if this
/// computer has no opener.
bool open_in_browser(const std::string& target) {
#if defined(__APPLE__)
    const char* opener = "open";
#else
    const char* opener = "xdg-open";
#endif
    std::string argument = target;
    std::vector<char*> argv{const_cast<char*>(opener), argument.data(), nullptr};
    pid_t child = 0;
    if (::posix_spawnp(&child, opener, nullptr, nullptr, argv.data(), environ) != 0) {
        return false;
    }
    int status = 0;
    ::waitpid(child, &status, 0);
    return true;
}

/// The console's credential key, while it has one and is unlocked: what its
/// server signs status lists with (spec/credentials.md).
std::shared_ptr<const crypto::Signer> credential_key(const console::KeyStore& keys) {
    if (!keys.unlocked() || !std::ranges::any_of(keys.keys(), [](const auto& k) {
            return k.name == console::credential_key_name;
        })) {
        return nullptr;
    }
    return std::make_shared<crypto::openssl::KeyPair>(keys.open(console::credential_key_name));
}

/// The DID document and status lists, served under the console's address
/// (known once it listens) once an owner turned credentials on.
void serve_credentials(node::ApiOptions& options, const console::KeyStore& keys,
                       const std::shared_ptr<console::Console>& web) {
    options.credentials = node::CredentialService{
        .key = [&keys] { return credential_key(keys); },
        .base = [weak = std::weak_ptr(web)]() -> std::optional<verifier::BaseUrl> {
            const auto console = weak.lock();
            if (!console) {
                return std::nullopt;
            }
            auto base = verifier::parse_base_url(console->api_url());
            return base ? std::optional(std::move(*base)) : std::nullopt;
        }};
}

/// A person's console: the console at once, the ledger's API once the first
/// run has made the ledger or the console is unlocked (DeferredApi).
int run_person_console(const Args& args, const std::filesystem::path& dir,
                       const std::filesystem::path& state, std::uint16_t port, bool first_run,
                       console::KeyStore& keys, ConsolePid& running) {
    if (const auto file = args.get("unlock-file")) {
        if (!keys.unlock({console::SlotKind::passphrase, {}}, unlock_secret(*file))) {
            throw UsageError{"--unlock-file does not unlock the console's keys"};
        }
    }
    std::optional<console::Origin> public_origin;
    if (const auto public_url = args.get("public-url")) {
        auto parsed = console::parse_origin(*public_url);
        if (!parsed) {
            throw UsageError{std::format("--public-url: {}", parsed.error().detail)};
        }
        public_origin = std::move(*parsed);
    }
    // Serving TLS itself (otherwise a proxy does, or it is on localhost).
    if (args.has("tls-cert") != args.has("tls-key")) {
        throw UsageError{"--tls-cert and --tls-key go together"};
    }
    if (args.has("tls-cert") && (!public_origin || public_origin->scheme != "https")) {
        throw UsageError{"--tls-cert serves an https --public-url"};
    }
    ledger::SystemClock clock;
    ledger::SystemEntropy entropy;
    console::Sessions sessions(state, shared_provider(), clock, entropy);
    auto web = std::make_shared<console::Console>(console::Services{
        state, &shared_provider(), &clock, &entropy, &sessions, &keys, console_compiler()});
    node::ApiOptions base;
    base.directory = dir;
    base.checkpoint_interval = std::chrono::seconds(60);
    if (const auto tsa = args.get("tsa")) {
        base.timestamp_authority = *tsa;
        if (const auto every = args.get("timestamp-interval")) {
            base.timestamp_interval =
                std::chrono::seconds(std::max<std::uint64_t>(1, parse_number(*every, "interval")));
        }
    }
    base.version = KANHE_VERSION;
    base.console = [web](const node::http::Request& r, auto respond) {
        web->handle(r, std::move(respond));
    };
    // The search index beside the ledger, kept up and served by an extension.
    auto served = std::make_shared<search::Served>();
    auto deferred = std::make_shared<console::DeferredApi>(web, [&keys, base, web, served] {
        node::ApiOptions options = base;
        options.extensions.push_back(served->extension(base.directory));
        // The console's witness of its parties' ledgers.
        options.witness = [web](ByteView request) {
            return web->witness_cosign(request);
        };
        // The log key signs checkpoints, receipts, and evidence once unlocked;
        // while it is classical, beside the next one, post-quantum, which it
        // signs with once the ledger rotates to it (Settings, for the long
        // term).
        std::vector<crypto::PublicKey> served_keys;
        for (auto& key : console::served_log_keys(keys)) {
            served_keys.push_back(key->public_key());
            options.log_keys.push_back(std::move(key));
        }
        web->set_node_log_keys(std::move(served_keys));
        serve_credentials(options, keys, web);
        // The console's machine, set up at the first run: the ledger's
        // registrar and keeper while the console is unlocked.
        if (std::ranges::any_of(
                keys.keys(), [](const auto& k) { return k.name == console::machine_key_name; })) {
            auto machine =
                std::make_shared<crypto::openssl::KeyPair>(keys.open(console::machine_key_name));
            options.registrar = machine;
            options.keeper = machine;
        }
        auto api = unwrap(node::LedgerApi::open(options, shared_provider()), "opening the ledger");
        web->set_search(served->index());
        return api;
    });
    web->set_on_ready([weak = std::weak_ptr(deferred)] {
        if (auto d = weak.lock()) {
            d->open_now();
        }
    });
    if (!first_run && keys.unlocked()) {
        deferred->open_now();
    }
    // The parties' registrars, asked for calls waiting on this ledger.
    web->start_polling();
    // A delivery may still owe an answer. Stop the console threads
    // before destroying the server and the API, even on a failed start.
    std::optional<node::Server> listening;
    struct StopThreads {
        console::Console& web;
        ~StopThreads() { web.stop_threads(); }
    } const stop_threads{*web};

    node::ServerOptions server_options;
    server_options.host = "127.0.0.1";
    server_options.port = port;
    // Beyond this computer only over TLS: served here, or by an https proxy
    // in front (--public-url https://...).
    if (const auto listen = args.get("listen")) {
        const auto [host, listen_port] = parse_listen(*listen);
        const bool loopback = host == "127.0.0.1" || host == "::1" || host.starts_with("127.");
        if (!loopback && !args.has("tls-cert") &&
            (!public_origin || public_origin->scheme != "https")) {
            throw UsageError{"the console listens beyond this computer only with TLS: --tls-cert "
                             "and --tls-key, or an https --public-url for the proxy in front"};
        }
        server_options.host = host;
        server_options.port = listen_port;
    }
    if (const auto cert = args.get("tls-cert")) {
        server_options.tls_certificate = *cert;
        server_options.tls_private_key = *args.get("tls-key");
    }
    // The console's uploads: a file kept with a record, 16 MiB at most.
    server_options.limits.max_body = node::max_record_file + 64 * 1024;
    server_options.access_log = args.has("quiet") ? nullptr : &std::cerr;
    keep_keys_out_of_dumps();
    for (unsigned tried = 0;; ++tried) {
        listening.emplace(*deferred, server_options);
        auto status = listening->listen();
        if (status) {
            break;
        }
        if (args.has("port") || tried + 1 >= 20) {
            unwrap(std::move(status), "starting the console");
        }
        listening.reset();
        ++server_options.port;
    }
    node::Server& server = *listening;
    const std::uint16_t got = server.port();
    // Its own names on this computer, or, behind a proxy, its public URL only.
    if (public_origin) {
        web->set_origins({*public_origin});
    } else {
        web->set_origins(console::loopback_origins(got));
    }
    const std::string url = public_origin ? public_origin->text() + "/console/"
                                          : std::format("http://localhost:{}/console/", got);
    server.run([&] {
        std::filesystem::create_directories(state);
        client::write_file(state / "port", as_bytes(std::to_string(got) + "\n"), true);
        client::write_file(state / "url", as_bytes(url + "\n"), true);

        // The first run: a setup link for whoever sets it up, in a private file
        // and a page that opens it, never on the command line or in a log.
        std::optional<std::filesystem::path> opener;
        if (first_run) {
            auto [code, invitation] =
                console::make_invitation(shared_provider(), entropy, "", console::Role::owner,
                                         clock.now(), console::setup_link_lifetime);
            save_startup_invitation(state, invitation);
            const std::string link = url + "#/enroll/" + code;
            client::write_file(state / "setup-link", as_bytes(link + "\n"), true);
            const std::string page =
                "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" "
                "content=\"0; url=" +
                link + "\"><title>Kanhe</title>\n";
            client::write_file(state / "setup.html", as_bytes(page), true);
            opener = state / "setup.html";
        }
        // Running, as `console status` says, once everything above is written.
        running.publish();
        const bool no_browser =
            args.has("no-browser") || std::getenv("KANHE_NO_BROWSER") != nullptr;
        if (args.json()) {
            print_json({{"url", url},
                        {"port", got},
                        {"setup", first_run},
                        {"setup_page", opener ? Json(opener->string()) : Json()},
                        {"keys",
                         keys.initialized() ? (keys.unlocked() ? "unlocked" : "locked") : "none"}});
        } else if (first_run) {
            std::println("console: {} (setting up: {})", url,
                         !no_browser && open_in_browser(opener->string())
                             ? "your browser opened the setup page"
                             : "open " + opener->string() + " in your browser, within an hour");
        } else {
            std::println("console: {}{}", url,
                         keys.unlocked() ? ""
                                         : " (locked: sign in with your passkey to unlock it)");
        }
        if (first_run && args.json() && !no_browser) {
            open_in_browser(opener->string());
        }
        std::fflush(stdout);
    });
    return exit_ok;
}

} // namespace

/// The console beside a ledger's API (serve's hooks): it answers for the
/// public URL, or for this computer's loopback names once the port is known;
/// it keeps the search index beside the ledger.
void serve_console_too(const Args& args, const std::filesystem::path& dir,
                       ServeDefaults& defaults) {
    std::optional<console::Origin> public_origin;
    if (const auto url = args.get("public-url")) {
        auto parsed = console::parse_origin(*url);
        if (!parsed) {
            throw UsageError{std::format("--public-url: {}", parsed.error().detail)};
        }
        public_origin = std::move(*parsed);
    }
    struct Parts {
        ledger::SystemClock clock;
        ledger::SystemEntropy entropy;
        std::unique_ptr<console::Sessions> sessions;
        std::unique_ptr<console::KeyStore> keys;
        std::shared_ptr<console::Console> web;
        std::shared_ptr<search::Served> served = std::make_shared<search::Served>();
    };
    auto parts = std::make_shared<Parts>();
    parts->sessions = std::make_unique<console::Sessions>(
        console::state_directory(dir), shared_provider(), parts->clock, parts->entropy);
    parts->keys = std::make_unique<console::KeyStore>(console::state_directory(dir));
    // A server that starts unattended unlocks its keys from a file.
    if (const auto file = args.get("unlock-file")) {
        const Bytes bytes = read_file(*file);
        std::string secret(bytes.begin(), bytes.end());
        secret = secret.substr(0, secret.find('\n'));
        if (!parts->keys->initialized() ||
            !parts->keys->unlock({console::SlotKind::passphrase, {}}, secret)) {
            throw UsageError{"--unlock-file does not unlock the console's keys"};
        }
    }
    parts->web = std::make_shared<console::Console>(console::Services{
        console::state_directory(dir), &shared_provider(), &parts->clock, &parts->entropy,
        parts->sessions.get(), parts->keys.get(), console_compiler()});
    defaults.before_open = [parts, dir](node::ApiOptions& options) {
        options.console = [web = parts->web](const node::http::Request& r, auto respond) {
            web->handle(r, std::move(respond));
        };
        options.extensions.push_back(parts->served->extension(dir));
        // The console's witness of its parties' ledgers, as the person
        // console has it.
        options.witness = [web = parts->web](ByteView request) {
            return web->witness_cosign(request);
        };
        serve_credentials(options, *parts->keys, parts->web);
    };
    defaults.after_open = [parts](node::LedgerApi& api) {
        console::Console& web = *parts->web;
        web.set_ledger(&api.ledger(), [api = &api] { return api->runtime_status(); });
        web.set_search(parts->served->index());
        web.set_evidence([api = &api](const protocol::Id& record, auto done) {
            api->record_evidence(record, std::move(done));
        });
        web.set_instance_evidence([api = &api](const protocol::Id& instance, auto done) {
            api->instance_evidence(instance, std::move(done));
        });
        web.set_registrar(
            [api = &api](Bytes proposal, auto respond) {
                api->propose_call(std::move(proposal), std::move(respond));
            },
            [api = &api] { return api->registrar_calls(); });
        web.set_cosignatures([api = &api](Bytes body, auto respond) {
            api->add_cosignature(std::move(body), std::move(respond));
        });
        web.set_checkpointer(
            [api = &api](auto respond) { api->checkpoint_now(std::move(respond)); });
        // Statements held for approval (spec v0.20), as the home's own staff.
        web.set_approvals(
            {[api = &api](Bytes body, auto respond) {
                 api->hold_for_approval(std::move(body), std::move(respond));
             },
             [api = &api](const protocol::Id& statement, Bytes approval, auto respond) {
                 api->give_approval(statement, std::move(approval), std::move(respond));
             },
             [api = &api](const protocol::Id& statement, auto respond) {
                 api->withdraw_held(statement, std::move(respond));
             },
             [api = &api](const protocol::Id& statement, const protocol::Id& approver,
                          auto respond) {
                 api->decline_held(statement, approver, std::move(respond));
             }});
        web.set_node_api([api = &api](node::http::Request request, auto respond) {
            api->handle(std::move(request), "relay", std::move(respond));
        });
        web.set_submitter([api = &api](Bytes body, bool submission, auto respond) {
            if (submission) {
                api->submit_submission(std::move(body), std::move(respond));
            } else {
                api->submit_statement(std::move(body), std::move(respond));
            }
        });
        // Party calls, automatic answers, backups, and the relay: as the
        // person console has them, stopped before the API goes.
        web.start_polling();
    };
    defaults.before_close = [parts] {
        parts->web->stop_threads();
    };
    // Beyond this computer only over TLS: served here, or by an https
    // proxy in front (--public-url https://...).
    defaults.check_listen = [public_origin](bool loopback, bool tls) {
        if (!loopback && !tls && (!public_origin || public_origin->scheme != "https")) {
            throw UsageError{"the console listens beyond this computer only with TLS: --tls-cert "
                             "and --tls-key, or an https --public-url for the proxy in front"};
        }
    };
    // Its uploads: a file kept with a record, 16 MiB at most.
    defaults.max_body = node::max_record_file + 64 * 1024;
    defaults.on_address = [parts, public_origin, dir](std::uint16_t port) {
        parts->web->set_origins(public_origin ? std::vector{*public_origin}
                                              : console::loopback_origins(port));
        const std::string url =
            (public_origin ? public_origin->text() : std::format("http://localhost:{}", port)) +
            "/console/";
        // For setup-link and user add.
        std::filesystem::create_directories(console::state_directory(dir));
        client::write_file(console::state_directory(dir) / "url", as_bytes(url + "\n"), true);
        return std::pair<std::string, std::string>("console", url);
    };
}

int cmd_console_run(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path state = console::state_directory(dir);
    // A directory with no ledger yet: the first run makes it.
    const bool first_run = !console::has_ledger(dir);
    if (first_run) {
        std::filesystem::create_directories(dir);
    }
    if (const auto pid = running_console(state)) {
        throw CommandError{
            std::format("the console runs already (process {}): kanhe-console open", *pid)};
    }
    std::uint64_t port = 7470;
    if (const auto asked = args.get("port")) {
        port = parse_number(*asked, "--port");
    } else if (const auto remembered = state_line(state / "port")) {
        port = parse_number(*remembered, "the remembered port");
    }
    if (port == 0 || port > 65535) {
        throw UsageError{"--port is 1 to 65535"};
    }
    console::KeyStore keys(state);
    const bool sealed_log =
        keys.initialized() &&
        std::ranges::any_of(keys.keys(), [](const auto& k) { return k.name == "log"; });
    ConsolePid running(state);
    if (first_run || sealed_log) {
        return run_person_console(args, dir, state, static_cast<std::uint16_t>(port), first_run,
                                  keys, running);
    }
    // A ledger whose keys are files (as the README's quick start makes it):
    // the ledger's API, with the console beside it.
    ServeDefaults defaults;
    defaults.listen = std::format("127.0.0.1:{}", port);
    // The next free port if this one is taken, unless one was asked for.
    defaults.port_fallback = args.has("port") ? 1 : 20;
    serve_console_too(args, dir, defaults);
    defaults.on_listening = [&state, &running](std::uint16_t got) {
        std::filesystem::create_directories(state);
        client::write_file(state / "port", as_bytes(std::to_string(got) + "\n"), true);
        running.publish();
    };
    return serve(args, defaults);
}

int cmd_console_status(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path state = console::state_directory(dir);
    const auto pid = running_console(state);
    const auto url = state_line(state / "url");
    const console::People people = read_people(state);
    std::size_t sessions = 0;
    try {
        sessions = console::published_sessions(state).size();
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        print_json({{"running", pid.has_value()},
                    {"directory", dir.string()},
                    {"pid", pid ? Json(*pid) : Json()},
                    {"url", pid && url ? Json(*url) : Json()},
                    {"users", people.users.size()},
                    {"owner", people.has_owner()},
                    {"sessions", pid ? sessions : 0}});
        return exit_ok;
    }
    if (pid) {
        std::println("the console runs (process {}) at {}", *pid, url.value_or("(unknown)"));
        std::println("{} session{}", sessions, sessions == 1 ? "" : "s");
    } else {
        std::println("the console is not running (kanhe-console run)");
    }
    std::println("{} user{}{}", people.users.size(), people.users.size() == 1 ? "" : "s",
                 people.has_owner() ? "" : " and no owner yet (console setup-link)");
    return exit_ok;
}

int cmd_console_stop(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path state = console::state_directory(dir);
    const auto pid = running_console(state);
    if (!pid) {
        throw CommandError{"the console is not running"};
    }
    if (::kill(*pid, SIGTERM) != 0) {
        throw CommandError{std::format("could not stop process {}", *pid)};
    }
    // A graceful stop finishes what it was writing; wait for it.
    for (int i = 0; i < 300 && running_console(state); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (running_console(state)) {
        throw CommandError{std::format("process {} is still stopping", *pid)};
    }
    if (args.json()) {
        print_json({{"stopped", *pid}});
    } else {
        std::println("stopped the console (process {})", *pid);
    }
    return exit_ok;
}

namespace {

/// Starts `kanhe-console run` for `dir` in the background, its own session, its
/// output in the console's log, and waits until it answers (15 s at most).
void start_console_process(const std::filesystem::path& dir, const std::filesystem::path& state) {
    std::filesystem::create_directories(state);
    const std::string program = self_path();
    const std::string log = (state / "console.log").string();
    std::vector<std::string> words{program, "run", "--ledger", dir.string(), "--quiet"};
    std::vector<char*> argv;
    for (std::string& w : words) {
        argv.push_back(w.data());
    }
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, 1, log.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    posix_spawn_file_actions_adddup2(&actions, 1, 2);
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    posix_spawnattr_t attributes;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
    // The person's browser opens from here, not from the background process.
    std::vector<std::string> environment_text{"KANHE_NO_BROWSER=1"};
    std::vector<char*> envp;
    for (char** e = environ; *e != nullptr; ++e) {
        if (!std::string_view(*e).starts_with("KANHE_NO_BROWSER=")) {
            envp.push_back(*e);
        }
    }
    envp.push_back(environment_text.front().data());
    envp.push_back(nullptr);
    pid_t child = 0;
    const int spawned =
        ::posix_spawn(&child, program.c_str(), &actions, &attributes, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attributes);
    if (spawned != 0) {
        throw CommandError{"cannot start the console: " + program};
    }
    for (int i = 0; i < 150; ++i) {
        if (running_console(state) &&
            (state_line(state / "url") || std::filesystem::exists(state / "setup.html"))) {
            return;
        }
        int status = 0;
        if (::waitpid(child, &status, WNOHANG) == child) {
            throw CommandError{"the console stopped at once: see " + log};
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

} // namespace

int cmd_console_open(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    const std::filesystem::path state = console::state_directory(dir);
    // A proposal or consent file, as a double-click opens one: checked here,
    // then left in the console's folder for the page to read.
    std::optional<Bytes> file;
    if (!args.positional().empty()) {
        const std::string& name = args.positional().front();
        if (!std::filesystem::is_regular_file(name)) {
            throw CommandError{"no such file: " + name};
        }
        if (std::filesystem::file_size(name) > protocol::max_exchange_file) {
            throw CommandError{"not a proposal or consent file (too large): " + name};
        }
        file = client::read_file(name);
        if (const auto read = protocol::decode_exchange_file(*file); !read) {
            throw CommandError{"not a proposal or consent file: " + name + ": " +
                               std::string(read.error().detail)};
        }
    }
    if (!running_console(state)) {
        // Started in the background, as a launcher does, then opened.
        start_console_process(dir, state);
    }
    // A first run opens its setup page; otherwise the console.
    if (!console::has_ledger(dir) && std::filesystem::exists(state / "setup.html") &&
        !args.json() && !args.has("print")) {
        if (file) {
            std::println("set the console up first, then open the file again");
        }
        if (!open_in_browser((state / "setup.html").string())) {
            std::println("open {} in your browser", (state / "setup.html").string());
        }
        return exit_ok;
    }
    auto url = state_line(state / "url");
    if (!running_console(state) || !url) {
        throw CommandError{"the console did not start: see " + (state / "console.log").string()};
    }
    if (file) {
        ledger::SystemEntropy entropy;
        const std::string id = to_hex(entropy.bytes<12>());
        const std::filesystem::path opened = console::opened_directory(state);
        std::filesystem::create_directories(opened);
        std::filesystem::permissions(opened, std::filesystem::perms::owner_all,
                                     std::filesystem::perm_options::replace);
        client::write_file(opened / id, *file, true);
        *url += "#/exchange/opened/" + id;
    }
    if (args.json() || args.has("print")) {
        if (args.json()) {
            print_json({{"url", *url}});
        } else {
            std::println("{}", *url);
        }
        return exit_ok;
    }
    if (!open_in_browser(*url)) {
        std::println("open {} in your browser", *url);
        return exit_ok;
    }
    std::println("opened {}", *url);
    return exit_ok;
}

} // namespace kanhe::cli
