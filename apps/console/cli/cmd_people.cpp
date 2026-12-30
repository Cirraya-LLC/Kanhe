// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Setup links, sessions, people, passkeys, delegations and activity.

#include <algorithm>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <format>
#include <optional>
#include <print>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <kanhe/client/peers.hpp>
#include <kanhe/client/support.hpp>
#include <kanhe/console/activity.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/people.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/ledger/environment.hpp>
#include <kanhe/ledger/storage.hpp>

#include "console_commands.hpp"
#include "console_state.hpp"
#include "output.hpp"
#include "serve.hpp"
#include "support.hpp"

namespace kanhe::cli {

console::People read_people(const std::filesystem::path& state) {
    try {
        return console::load_people(state);
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
}

namespace {

/// The console's people, changed under its lock; `change` may throw.
template <class Change>
void change_people(const std::filesystem::path& state, Change change) {
    std::filesystem::create_directories(state);
    const auto lock = unwrap(ledger::DirectoryLock::acquire(state), "locking the console's users");
    auto people = read_people(state);
    change(people);
    console::save_people(state, people);
}

/// The link that opens an invitation: the running console's address (or
/// --url), then the code in the fragment, which browsers never send.
std::string invitation_link(const Args& args, const std::filesystem::path& state,
                            const std::string& code) {
    std::string base;
    if (const auto url = args.get("url")) {
        base = *url;
    } else if (std::filesystem::exists(state / "url")) {
        const Bytes bytes = client::read_file(state / "url");
        base.assign(bytes.begin(), bytes.end());
        while (!base.empty() && (base.back() == '\n' || base.back() == '\r')) {
            base.pop_back();
        }
    } else {
        throw CommandError{"no console address: start it (serve --console), or pass --url"};
    }
    if (!base.ends_with('/')) {
        base += '/';
    }
    if (!base.ends_with("/console/")) {
        base += "console/";
    }
    return base + "#/enroll/" + code;
}

void print_invitation(const Args& args, const std::string& link,
                      const console::Invitation& invitation, std::string_view who) {
    if (args.json()) {
        print_json({{"link", link},
                    {"invitation", invitation.id},
                    {"user", invitation.user},
                    {"role", console::name_of(invitation.role)},
                    {"expires", format_time(invitation.expires)}});
        return;
    }
    std::println("{}: open this link once, by {} (keep it private):", who,
                 format_time(invitation.expires));
    std::println("{}", link);
}

} // namespace

void save_startup_invitation(const std::filesystem::path& state,
                             const console::Invitation& invitation) {
    change_people(state, [&](console::People& people) {
        std::erase_if(people.invitations,
                      [](const console::Invitation& i) { return i.user.empty(); });
        people.invitations.push_back(invitation);
    });
}

int cmd_console_setup_link(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::filesystem::path state = console::state_directory(dir);
    ledger::SystemClock clock;
    ledger::SystemEntropy entropy;
    auto [code, invitation] =
        console::make_invitation(shared_provider(), entropy, "", console::Role::owner, clock.now(),
                                 console::setup_link_lifetime);
    const std::string link = invitation_link(args, state, code);
    change_people(state, [&](console::People& people) {
        if (people.has_owner()) {
            throw CommandError{"the console has an owner; invite people with console user add"};
        }
        // One setup link at a time: a new one replaces any before.
        std::erase_if(people.invitations,
                      [](const console::Invitation& i) { return i.user.empty(); });
        people.invitations.push_back(invitation);
    });
    print_invitation(args, link, invitation, "set up the console as its owner");
    return exit_ok;
}

int cmd_console_session_list(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    std::vector<console::PublishedSession> sessions;
    try {
        sessions = console::published_sessions(console::state_directory(dir));
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        Json list = Json::array();
        for (const auto& s : sessions) {
            list.push_back({{"id", s.id},
                            {"user", s.user},
                            {"created", format_time(s.created)},
                            {"ends_by", format_time(s.created + console::session_lifetime)}});
        }
        print_json(list);
        return exit_ok;
    }
    if (sessions.empty()) {
        std::println("no console sessions (signing in to the console begins one)");
    }
    for (const auto& s : sessions) {
        std::println("{}  {:<24} since {}", s.id, s.user, format_time(s.created));
    }
    return exit_ok;
}

int cmd_console_session_revoke(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string id = args.positional().front();
    const std::filesystem::path state = console::state_directory(dir);
    try {
        const auto sessions = console::published_sessions(state);
        if (std::ranges::find(sessions, id, &console::PublishedSession::id) == sessions.end()) {
            throw CommandError{"no console session " + id + " (console session list)"};
        }
        console::request_revocation(state, id);
    } catch (const CommandError&) {
        throw;
    } catch (const std::exception& e) {
        throw CommandError{e.what()};
    }
    if (args.json()) {
        print_json({{"revoked", id}});
    } else {
        std::println("revoked console session {} (the console ends it at its next request)", id);
    }
    return exit_ok;
}

namespace {

console::Role role_option(const Args& args, console::Role fallback) {
    const auto text = args.get("role");
    if (!text) {
        return fallback;
    }
    const auto role = console::parse_role(*text);
    if (!role) {
        throw UsageError{"--role is owner, admin, member, or viewer"};
    }
    return *role;
}

Json user_json(const console::User& user) {
    Json passkeys = Json::array();
    for (const auto& p : user.passkeys) {
        passkeys.push_back({{"label", p.label ? Json(*p.label) : Json()},
                            {"rp_id", p.rp_id},
                            {"credential_id", to_base64url(p.credential_id)}});
    }
    return {{"name", user.name},
            {"role", console::name_of(user.role)},
            {"created", format_time(user.created)},
            {"passkeys", passkeys},
            {"actor", user.actor.empty() ? Json() : Json(user.actor)},
            {"key", user.key.empty() ? Json() : Json(user.key)}};
}

std::size_t owners(const console::People& people) {
    return static_cast<std::size_t>(
        std::ranges::count(people.users, console::Role::owner, &console::User::role));
}

} // namespace

int cmd_console_user_add(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string name = args.positional().front();
    if (!console::valid_user_name(name)) {
        throw UsageError{"a name is 1 to 64 letters, digits, spaces, '.', '_', or '-'"};
    }
    const std::filesystem::path state = console::state_directory(dir);
    const console::People current = read_people(state);
    const console::User* existing = current.find(name);
    const console::Role role = role_option(args, existing ? existing->role : console::Role::member);
    if (existing && args.has("role") && role != existing->role) {
        throw CommandError{name +
                           " uses the console already: change the role with console user role"};
    }
    ledger::SystemClock clock;
    ledger::SystemEntropy entropy;
    auto [code, invitation] =
        console::make_invitation(shared_provider(), entropy, name, role, clock.now());
    const std::string link = invitation_link(args, state, code);
    change_people(state,
                  [&](console::People& people) { people.invitations.push_back(invitation); });
    print_invitation(args, link, invitation,
                     existing ? "add a passkey for " + name : "invite " + name);
    return exit_ok;
}

int cmd_console_user_list(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const console::People people = read_people(console::state_directory(dir));
    ledger::SystemClock clock;
    const auto now = clock.now();
    if (args.json()) {
        Json users = Json::array();
        for (const auto& u : people.users) {
            users.push_back(user_json(u));
        }
        Json invitations = Json::array();
        for (const auto& i : people.invitations) {
            if (i.expires > now) {
                invitations.push_back({{"id", i.id},
                                       {"user", i.user},
                                       {"role", console::name_of(i.role)},
                                       {"expires", format_time(i.expires)}});
            }
        }
        print_json({{"users", users}, {"invitations", invitations}});
        return exit_ok;
    }
    if (people.users.empty()) {
        std::println("no console users (console setup-link makes the owner's link)");
    }
    for (const auto& u : people.users) {
        std::println("{:<24} {:<7} {} passkey{}", u.name, console::name_of(u.role),
                     u.passkeys.size(), u.passkeys.size() == 1 ? "" : "s");
    }
    for (const auto& i : people.invitations) {
        if (i.expires > now) {
            std::println("{:<24} {:<7} invited, until {}", i.user.empty() ? "(setup)" : i.user,
                         console::name_of(i.role), format_time(i.expires));
        }
    }
    return exit_ok;
}

int cmd_console_user_show(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const console::People people = read_people(console::state_directory(dir));
    const std::string name = args.positional().front();
    const console::User* user = people.find(name);
    if (user == nullptr) {
        throw CommandError{"no console user named " + name};
    }
    if (args.json()) {
        print_json(user_json(*user));
        return exit_ok;
    }
    std::println("{}: {}, since {}", user->name, console::name_of(user->role),
                 format_time(user->created));
    for (const auto& p : user->passkeys) {
        std::println("  passkey {} for {} ({})", p.label.value_or("(no label)"), p.rp_id,
                     to_base64url(p.credential_id).substr(0, 12));
    }
    return exit_ok;
}

int cmd_console_user_role(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string name = args.positional()[0];
    const auto role = console::parse_role(args.positional()[1]);
    if (!role) {
        throw UsageError{"a role is owner, admin, member, or viewer"};
    }
    std::optional<console::User> changed;
    change_people(console::state_directory(dir), [&](console::People& people) {
        console::User* user = people.find(name);
        if (user == nullptr) {
            throw CommandError{"no console user named " + name};
        }
        if (user->role == console::Role::owner && *role != console::Role::owner &&
            owners(people) == 1) {
            throw CommandError{name + " is the console's only owner"};
        }
        user->role = *role;
        changed = *user;
    });
    if (!console::may_hold_keys(*role)) {
        console::KeyStore keys(console::state_directory(dir));
        static_cast<void>(console::remove_key_slots(keys, *changed));
    }
    if (args.json()) {
        print_json({{"user", name}, {"role", console::name_of(*role)}});
    } else {
        std::println("{} is now {} (from the next request)", name, console::name_of(*role));
    }
    return exit_ok;
}

int cmd_console_user_revoke(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::string name = args.positional().front();
    std::size_t invitations = 0;
    std::optional<console::User> removed;
    const std::filesystem::path state = console::state_directory(dir);
    change_people(state, [&](console::People& people) {
        const console::User* user = people.find(name);
        if (user != nullptr && user->role == console::Role::owner && owners(people) == 1) {
            throw CommandError{name + " is the console's only owner"};
        }
        if (user != nullptr) {
            removed = *user;
        }
        std::erase_if(people.users, [&](const console::User& u) { return u.name == name; });
        invitations = std::erase_if(people.invitations,
                                    [&](const console::Invitation& i) { return i.user == name; });
        if (!removed && invitations == 0) {
            throw CommandError{"no console user or invitation named " + name};
        }
    });
    const bool was_user = removed.has_value();
    if (removed) {
        // The console ends their sessions at its next request, before anyone
        // could take the name again; their passkeys unlock nothing.
        try {
            for (const auto& s : console::published_sessions(state)) {
                if (s.user == name) {
                    console::request_revocation(state, s.id);
                }
            }
        } catch (const std::exception& e) {
            throw CommandError{name +
                               " is removed, but their sessions could not be ended: " + e.what()};
        }
        console::KeyStore keys(state);
        static_cast<void>(console::remove_key_slots(keys, *removed));
    }
    if (args.json()) {
        print_json({{"revoked", name}, {"user", was_user}, {"invitations", invitations}});
    } else {
        std::println("revoked {}{} (their sessions end at their next request)", name,
                     invitations > 0 ? " and their invitations" : "");
    }
    return exit_ok;
}

int cmd_console_user_link(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::filesystem::path state = console::state_directory(dir);
    const std::string name = args.positional().front();
    const std::string key_name = args.need("key");
    console::KeyStore store(state);
    std::optional<crypto::PublicKey> key;
    for (const auto& k : store.keys()) {
        if (k.name == key_name) {
            key = k.public_key;
        }
    }
    if (!key) {
        throw CommandError{"the console holds no key named " + key_name + " (console key list)"};
    }
    Session session(dir);
    const protocol::Id actor = session.actor_id(args.need("actor"));
    const protocol::ActorState* a = session.state().actor(actor);
    if (a == nullptr || a->revoked) {
        throw CommandError{"no live actor " + hex_id(actor)};
    }
    if (a->kind != protocol::ActorKind::person) {
        throw CommandError{"a console user acts as a person: machines act without one"};
    }
    if (a->key != *key) {
        throw CommandError{"the key " + key_name + " is not this person's current key"};
    }
    std::size_t registered = 0;
    std::size_t passkeys = 0;
    change_people(state, [&](console::People& people) {
        console::User* user = people.find(name);
        if (user == nullptr) {
            throw CommandError{"no console user named " + name};
        }
        user->actor = to_hex(actor.bytes());
        user->key = key_name;
        passkeys = user->passkeys.size();
        for (const auto& p : user->passkeys) {
            registered +=
                std::ranges::any_of(
                    a->presence, [&](const auto& c) { return c.credential_id == p.credential_id; })
                    ? 1U
                    : 0U;
        }
    });
    if (args.json()) {
        print_json({{"user", name},
                    {"actor", id_json(actor)},
                    {"key", key_name},
                    {"passkeys_on_ledger", registered},
                    {"passkeys", passkeys}});
        return exit_ok;
    }
    std::println("{} now acts as {} with the key {}", name, a->display_name, key_name);
    if (registered < passkeys) {
        std::println("{} of {}'s passkeys are registered on the ledger; for approvals to prove "
                     "presence, register them: console user passkeys \"{}\" --out DIR, then "
                     "actor set-presence {} --add --credential FILE",
                     registered, name, name, hex_id(actor));
    }
    return exit_ok;
}

int cmd_console_user_approve(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::filesystem::path state = console::state_directory(dir);
    const std::string name = args.positional().front();
    const console::People people = read_people(state);
    const console::User* user = people.find(name);
    if (user == nullptr) {
        throw CommandError{"no console user named " + name};
    }
    if (user->role == console::Role::viewer) {
        throw CommandError{"a viewer reads and verifies: they act as no one"};
    }
    if (!user->actor.empty()) {
        throw CommandError{name + " acts as someone on the ledger already (console user show)"};
    }
    if (user->passkeys.empty() || user->passkeys.size() > 16) {
        throw CommandError{name + " has no passkey to register yet (or more than 16)"};
    }
    // What they may do: their role's default, or the words given.
    console::Permissions may = console::default_permissions(console::name_of(user->role));
    if (const auto words = args.get("may")) {
        may = {};
        for (const std::string& w : split(*words, ',')) {
            if (w == "register") {
                may.register_documents = true;
            } else if (w == "endorse") {
                may.endorse = true;
            } else if (w == "revoke") {
                may.revoke = true;
            } else if (w == "act") {
                may.act = true;
            } else if (w == "rules") {
                may.rules = true;
            } else if (w == "people") {
                may.people = true;
            } else if (!w.empty()) {
                throw UsageError{"--may takes register, endorse, revoke, act, rules, people"};
            }
        }
    }
    if (const auto kinds = args.get("kinds")) {
        may.kinds = split(*kinds, ',');
        std::erase(*may.kinds, std::string());
    }
    if (const auto contracts = args.get("contracts")) {
        may.contracts = std::vector<protocol::Id>{};
        for (const std::string& c : split(*contracts, ',')) {
            if (!c.empty()) {
                may.contracts->push_back(client::full_id(c, "a contract"));
            }
        }
    }
    if (const auto until = args.get("until")) {
        may.until = parse_time(*until);
    }
    if (may.people && user->role != console::Role::owner && user->role != console::Role::admin) {
        throw UsageError{"only owners and admins manage people (--may people)"};
    }
    protocol::Scope scope;
    try {
        scope = console::scope_of(may);
    } catch (const std::invalid_argument& e) {
        throw UsageError{e.what()};
    }
    console::KeyStore keys(state);
    if (!keys.initialized()) {
        throw CommandError{"the console's keys are not set up (console key init)"};
    }
    auto key = unwrap(crypto::openssl::KeyPair::generate(crypto::SigAlg::ed25519), "a key");
    // Their actor, their passkeys as its presence, and what they may do.
    Session session(dir);
    session.require_primary();
    const protocol::Id actor = session.submit(
        args, protocol::ActorRegisterBody{protocol::ActorKind::person, user->name, key.public_key(),
                                          std::nullopt, std::nullopt});
    const std::string key_name = "person-" + hex_id(actor).substr(0, 16);
    keys.seal(key_name, key);
    static_cast<void>(session.submit(args, protocol::ActorSetPresenceBody{actor, user->passkeys}));
    const protocol::Id delegation =
        session.submit(args, protocol::DelegationGrantBody{actor, scope});
    change_people(state, [&](console::People& p) {
        if (console::User* u = p.find(name); u != nullptr) {
            u->actor = hex_id(actor);
            u->key = key_name;
        }
    });
    console::record_activity(state, {ledger::SystemClock{}.now(),
                                     "cli",
                                     "people.approve",
                                     {{"user", name}, {"actor", hex_id(actor)}}});
    if (args.json()) {
        print_json({{"user", name},
                    {"actor", id_json(actor)},
                    {"delegation", id_json(delegation)},
                    {"key", key_name},
                    {"may", console::permissions_json(may)}});
        return exit_ok;
    }
    std::println(
        "{} now acts as actor {} with the key {}, in person (passkey), under delegation {}", name,
        hex_id(actor), key_name, short_id(delegation));
    return exit_ok;
}

int cmd_console_activity(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const std::size_t limit =
        static_cast<std::size_t>(parse_number(args.get("limit").value_or("50"), "--limit"));
    const auto entries = console::read_activity(console::state_directory(dir), limit);
    if (args.json()) {
        Json out = Json::array();
        for (const auto& a : entries) {
            Json item = console::activity_json(a);
            item["at"] = format_time(a.at);
            out.push_back(std::move(item));
        }
        print_json(out);
        return exit_ok;
    }
    if (entries.empty()) {
        std::println("no activity recorded in the console yet");
    }
    for (const auto& a : entries) {
        std::println("{}  {:<16} {:<18} {}", format_time(a.at), a.user, a.action, a.detail.dump());
    }
    return exit_ok;
}

int cmd_console_user_passkeys(const Args& args) {
    const std::filesystem::path dir = args.console_ledger();
    require_ledger_directory(dir);
    const console::People people = read_people(console::state_directory(dir));
    const std::string name = args.positional().front();
    const console::User* user = people.find(name);
    if (user == nullptr) {
        throw CommandError{"no console user named " + name};
    }
    const std::filesystem::path out = args.need("out");
    std::filesystem::create_directories(out);
    std::string stem = name;
    std::ranges::replace(stem, ' ', '-');
    Json files = Json::array();
    for (std::size_t i = 0; i < user->passkeys.size(); ++i) {
        const std::filesystem::path file = out / std::format("{}-{}.passkey", stem, i + 1);
        write_file(
            file,
            unwrap(protocol::encode_presence_credential(user->passkeys[i]), "encoding the passkey"),
            false);
        files.push_back(file.string());
    }
    if (args.json()) {
        print_json({{"user", name}, {"files", files}});
        return exit_ok;
    }
    for (const auto& f : files) {
        std::println("wrote {}", f.get<std::string>());
    }
    return exit_ok;
}

} // namespace kanhe::cli
