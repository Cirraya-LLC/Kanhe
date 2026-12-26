// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <map>
#include <string>
#include <string_view>
#include <utility>

#include <kanhe/client/support.hpp>
#include <kanhe/console/activity.hpp>
#include <kanhe/console/projects.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/ledger/storage.hpp>

#include "project_validation.hpp"

namespace kanhe::console {

namespace {

using namespace planning;
namespace fs = std::filesystem;
constexpr std::string_view filename = "projects.json";

void allowed(bool permission, const char* message) {
    if (!permission) {
        throw ProjectError(403, "forbidden", message);
    }
}

void require_space(bool available) {
    if (!available) {
        throw ProjectError(409, "limit", "the console's project storage limit has been reached");
    }
}

std::string key(const User& user) {
    return std::to_string(user.created) + ":" + user.name;
}

struct Team {
    std::string me;
    std::string_view role = "cli";
    bool manage;
    bool write;
    std::map<std::string, Role> roles;

    Team(const People& people, const std::optional<ProjectSession>& session)
        : me(cli), manage(true), write(true) {
        if (session) {
            const auto* user = people.find(session->user);
            if (!user || user->created > session->created) {
                throw ProjectError(401, "unauthorized", "sign in again");
            }
            me = key(*user);
            role = name_of(user->role);
            manage = user->role == Role::owner || user->role == Role::admin;
            write = user->role != Role::viewer;
        }
        for (const auto& user : people.users) {
            if (user.role != Role::viewer) {
                roles.emplace(key(user), user.role);
            }
        }
    }

    void check_target(const std::string& target) const {
        if (!roles.contains(target)) {
            conflict("choose a current owner, admin or member");
        }
    }

    bool can_offer(const std::string& sender, const Json& task) const {
        const auto user = roles.find(sender);
        return sender == cli ||
               (user != roles.end() && (user->second == Role::owner ||
                                        user->second == Role::admin || task.at("owner") == sender));
    }
};

ledger::DirectoryLock acquire(const fs::path& directory) {
    auto lock = ledger::DirectoryLock::acquire(directory, 2000);
    if (!lock) {
        throw ProjectError(503, "unavailable", "the console is busy, try again");
    }
    return std::move(*lock);
}

[[noreturn]] void damaged() {
    throw ProjectError(500, "internal", "the console's projects.json could not be read");
}

Json load(const fs::path& directory) {
    const auto file = directory / filename;
    const auto status = fs::symlink_status(file);
    if (status.type() == fs::file_type::not_found) {
        return {{"version", 1}, {"projects", Json::array()}, {"notifications", Json::array()}};
    }
    if (!fs::is_regular_file(status) || fs::file_size(file) > max_bytes) {
        damaged();
    }
    try {
        const auto bytes = client::read_file(file);
        if (bytes.size() != fs::file_size(file)) {
            damaged();
        }
        return parse_state(bytes);
    } catch (const client::ActionError&) {
        damaged();
    } catch (const ProjectError&) {
        damaged();
    }
}

void save(const fs::path& directory, Json& state, const Json& command,
          std::size_t new_notifications) {
    // Check the merged result, not just the patch. A change to one task
    // can invalidate the prerequisites of a different one.
    validate_state(state);
    // Leave room for withdrawals and handovers even in a full workspace.
    // Trim only the rolling histories, never tasks, discussions or open offers.
    const auto& action = command.at("action");
    const bool recovery = action == "archive_project" || action == "restore_project" ||
                          action == "cancel_offer" || action == "decline" || action == "accept" ||
                          action == "remove_comment" || action == "read" ||
                          (action == "edit_task" && command.size() == 5 &&
                           command.contains("status") && command.at("status") == "cancelled");
    const auto file = directory / filename;
    const auto previous = fs::exists(file) ? fs::file_size(file) : 0;
    const auto budget =
        recovery ? max_bytes
                 : std::clamp<std::uintmax_t>(previous, max_bytes - 128 * 1024, max_bytes);
    auto encoded = state.dump() + "\n";
    while (encoded.size() > budget) {
        auto shorten = [](Json& list, std::size_t keep) {
            if (list.size() <= keep) {
                return false;
            }
            const auto cut = std::max(keep, list.size() / 2);
            list.erase(list.begin() + static_cast<Json::difference_type>(cut), list.end());
            return true;
        };
        // All recipients of this edit are at the front. If they cannot
        // fit together, reject the edit instead of dropping some recipients.
        bool changed = shorten(state["notifications"], std::max<std::size_t>(1, new_notifications));
        for (auto& project : state["projects"]) {
            changed = shorten(project["events"], 1) || changed;
        }
        require_space(changed);
        encoded = state.dump() + "\n";
    }
    client::write_file(file, as_bytes(encoded), true);
}

Json& find(Json& items, const std::string& id, const char* message) {
    for (auto& item : items) {
        if (item.at("id") == id) {
            return item;
        }
    }
    missing(message);
}

const std::string& str(const Json& item, std::string_view name) {
    return item.at(name).get_ref<const std::string&>();
}

Json acknowledge(Json& notifications, const std::string& me, const Json& command) {
    // The inbox is newest first. Keep messages delivered since the page
    // was loaded unread, even if the user chose to clear everything shown.
    const bool all = command.at("notification") == "all";
    const auto& first = command.at(command.contains("through") ? "through" : "notification");
    bool found = first == "all";
    for (auto& notice : notifications) {
        if (notice.at("to") != me) {
            continue;
        }
        found = found || notice.at("id") == first;
        if (found) {
            notice["read"] = true;
            if (!all) {
                break;
            }
        }
    }
    if (!found) {
        missing("no such notification");
    }
    return {{"project", ""}, {"task", ""}, {"comment", ""}, {"revision", 0}};
}

// One instance lives for one validated command, while the console lock is held.
// It edits a private snapshot. Failed edits never replace the file.
class Edit {
public:
    Edit(const Team& team, const Json& command, protocol::Timestamp at, ledger::Entropy& entropy)
        : team_(team), cmd_(command), action_(str(command, "action")), now_(at), entropy_(entropy) {
    }

    std::size_t new_notifications() const { return recipients_.size(); }

    Json apply(Json& state) {
        if (action_ == "read") {
            return acknowledge(state["notifications"], team_.me, cmd_);
        }
        auto& project = select_project(state["projects"]);
        auto& tasks = project["tasks"];
        if (action_ == "create_project" || action_ == "edit_project") {
            allowed(team_.manage, "only a manager may edit a project");
            patch(project);
        } else if (action_ == "archive_project" || action_ == "restore_project") {
            allowed(team_.manage, "only a manager may archive or restore a project");
            project["archived"] = action_ == "archive_project";
        } else if (action_ == "comment" || action_ == "edit_comment" ||
                   action_ == "remove_comment") {
            discuss(project);
        } else {
            change_task(tasks);
        }
        project["updated"] = now_;
        const auto revision = project.at("revision").get<std::uint64_t>();
        require_space(revision < max_integer);
        project["revision"] = revision + 1;
        publish(project, state["notifications"]);
        return {{"project", project.at("id")},
                {"task", task_},
                {"comment", comment_},
                {"revision", revision + 1}};
    }

private:
    const Team& team_;
    const Json& cmd_;
    const std::string& action_;
    protocol::Timestamp now_;
    ledger::Entropy& entropy_;
    std::string task_;
    std::string comment_;
    std::map<std::string, std::string> recipients_;

    std::string next_id() const { return to_hex(entropy_.bytes<32>()); }

    Json& select_project(Json& projects) const {
        if (action_ == "create_project") {
            allowed(team_.manage, "only a manager may create a project");
            require_space(projects.size() < max_projects);
            projects.push_back(Json{{"id", next_id()},
                                    {"author", team_.me},
                                    {"created", now_},
                                    {"description", ""},
                                    {"start", ""},
                                    {"due", ""},
                                    {"revision", 0},
                                    {"archived", false},
                                    {"tasks", Json::array()},
                                    {"comments", Json::array()},
                                    {"events", Json::array()}});
            return projects.back();
        }
        auto& project = find(projects, str(cmd_, "project"), "no such project");
        if (project.at("revision") != cmd_.at("revision")) {
            throw ProjectError(409, "stale", "the project changed, refresh before editing");
        }
        if (project.at("archived").get<bool>() != (action_ == "restore_project")) {
            conflict("only archived projects may be restored and all other edits require an active "
                     "project");
        }
        return project;
    }

    // Only called for the four project/task forms, after validate_change has
    // checked the exact list of fields each form can write.
    void patch(Json& item) const {
        for (const auto& [name, value] : cmd_.items()) {
            if (name != "action" && name != "project" && name != "revision" && name != "task") {
                item[name] = value;
            }
        }
    }

    void notify(const std::string& who, std::string_view why = {}) {
        if (who == team_.me || (who != cli && !team_.roles.contains(who))) {
            return;
        }
        auto& reason = recipients_[who];
        if (reason.empty() || why == "mention" || (why == "reply" && reason != "mention")) {
            reason = why.empty() ? std::string_view(action_) : why;
        }
    }

    void participants(const Json& task) {
        notify(str(task, "author"));
        notify(str(task, "owner"));
        const auto& offer = task.at("handoff");
        if (!offer.is_null()) {
            notify(str(offer, "from"));
            notify(str(offer, "to"));
        }
    }

    void change_task(Json& tasks) {
        if (action_ == "create_task") {
            require_space(tasks.size() < max_tasks);
            task_ = next_id();
            Json task{{"id", task_},
                      {"description", ""},
                      {"start", ""},
                      {"due", ""},
                      {"owner", ""},
                      {"status", "todo"},
                      {"priority", "normal"},
                      {"milestone", false},
                      {"depends", Json::array()},
                      {"case_id", ""},
                      {"record_id", ""},
                      {"estimate", 0},
                      {"spent", 0},
                      {"author", team_.me},
                      {"created", now_},
                      {"updated", now_},
                      {"handoff", nullptr}};
            patch(task);
            if (task.at("owner") != "") {
                team_.check_target(str(task, "owner"));
            }
            participants(task);
            tasks.push_back(std::move(task));
            return;
        }

        task_ = str(cmd_, "task");
        auto& task = find(tasks, task_, "no such task in this project");
        participants(task);
        const bool editor =
            team_.manage || task.at("owner") == team_.me || task.at("author") == team_.me;
        if (action_ == "edit_task") {
            edit_task(task, editor);
        } else if (action_ == "log_time") {
            allowed(editor, "only a task's author, owner or manager may log time");
            const auto minutes = cmd_.at("minutes").get<std::uint64_t>();
            const auto spent = task.at("spent").get<std::uint64_t>();
            if (minutes > max_minutes - spent) {
                conflict("that would exceed the maximum time for this task");
            }
            task["spent"] = spent + minutes;
        } else {
            transfer(task);
        }
        task["updated"] = now_;
        participants(task);
    }

    void edit_task(Json& task, bool editor) const {
        const auto& owner = str(task, "owner");
        const bool assigning = cmd_.contains("owner") && cmd_.at("owner") != owner;
        const bool open = task.at("status") != "done" && task.at("status") != "cancelled";
        const bool claiming = open && assigning && owner.empty() && cmd_.at("owner") == team_.me;
        allowed(editor || claiming, "only a task's owner, author or manager may edit it");
        if (!editor) {
            // Claiming an unassigned task must not also edit another field.
            for (const auto& [name, value] : cmd_.items()) {
                if (name != "owner" && task.contains(name)) {
                    allowed(task.at(name) == value, "claim this task before editing it");
                }
            }
        }
        if (assigning) {
            allowed(team_.manage || claiming, "changing an assignment requires a handover");
            if (cmd_.at("owner") != "") {
                team_.check_target(str(cmd_, "owner"));
            }
        }
        const bool closing = cmd_.contains("status") &&
                             (cmd_.at("status") == "done" || cmd_.at("status") == "cancelled");
        if (!task.at("handoff").is_null() && (assigning || closing)) {
            conflict("resolve the handover before reassigning or closing the task");
        }
        patch(task);
    }

    void transfer(Json& task) const {
        auto& handoff = task.at("handoff");
        if (action_ == "offer") {
            allowed(team_.manage || task.at("owner") == team_.me,
                    "only the owner or a manager may offer a handover");
            const auto& to = str(cmd_, "to");
            team_.check_target(to);
            if (!handoff.is_null() || task.at("owner") == "" || task.at("owner") == to ||
                to == team_.me || task.at("status") == "done" || task.at("status") == "cancelled") {
                conflict("an open, assigned task may have one handover to a different person");
            }
            handoff = {
                {"from", team_.me}, {"to", to}, {"note", cmd_.value("note", "")}, {"at", now_}};
            return;
        }
        if (handoff.is_null()) {
            conflict("no pending handover");
        }
        const auto& from = str(handoff, "from");
        if (action_ == "cancel_offer") {
            allowed(team_.manage || from == team_.me,
                    "only the sender or a manager may cancel a handover");
        } else {
            allowed(handoff.at("to") == team_.me, "only the recipient may answer a handover");
            if (action_ == "accept") {
                if (!team_.can_offer(from, task)) {
                    conflict("the sender can no longer offer this task, ask a manager to cancel");
                }
                task["owner"] = team_.me;
            }
        }
        handoff = nullptr;
    }

    void discuss(Json& project) {
        auto& comments = project["comments"];
        if (action_ == "comment") {
            require_space(comments.size() < max_comments);
            task_ = cmd_.value("task", "");
            comment_ = next_id();
            const auto reply = cmd_.value("reply", "");
            if (!reply.empty()) {
                const auto& parent = find(comments, reply, "no such comment in this project");
                if (parent.at("task") != task_ || parent.at("removed").get<bool>()) {
                    conflict("reply to an active comment in this discussion");
                }
                notify(str(parent, "author"), "reply");
            }
            comments.push_back(Json{{"id", comment_},
                                    {"task", task_},
                                    {"author", team_.me},
                                    {"created", now_},
                                    {"edited", 0},
                                    {"removed", false},
                                    {"reply", reply},
                                    {"mentions", Json::array()}});
            write_comment(comments.back());
        } else {
            comment_ = str(cmd_, "comment");
            auto& comment = find(comments, comment_, "no such comment in this project");
            task_ = str(comment, "task");
            if (cmd_.contains("task") && cmd_.at("task") != task_) {
                missing("no such comment in this discussion");
            }
            const bool remove = action_ == "remove_comment";
            allowed(comment.at("author") == team_.me || (remove && team_.manage),
                    "only its author may edit a comment, managers may also remove one");
            if (comment.at("removed").get<bool>()) {
                conflict("the comment was already removed");
            }
            if (remove) {
                notify(str(comment, "author"));
                comment["text"] = "";
                comment["mentions"] = Json::array();
                comment["removed"] = true;
            } else {
                write_comment(comment);
            }
            comment["edited"] = now_;
        }

        if (task_.empty()) {
            notify(str(project, "author"));
        } else {
            auto& task = find(project["tasks"], task_, "no such task in this project");
            participants(task);
            task["updated"] = now_;
        }
        // A retraction must still be possible in a very large discussion.
        // Notify the author and people responsible for this work directly.
        if (action_ == "remove_comment") {
            return;
        }
        for (const auto& other : comments) {
            if (other.at("task") == task_ && !other.at("removed").get<bool>()) {
                notify(str(other, "author"));
            }
        }
    }

    void write_comment(Json& comment) {
        comment["text"] = cmd_.at("text");
        if (cmd_.contains("mentions")) {
            const auto& previous = comment.at("mentions");
            for (const auto& person : cmd_.at("mentions")) {
                if (std::find(previous.begin(), previous.end(), person) == previous.end()) {
                    const auto& who = person.get_ref<const std::string&>();
                    team_.check_target(who);
                    notify(who, "mention");
                }
            }
            comment["mentions"] = cmd_.at("mentions");
        }
    }

    void publish(Json& project, Json& notifications) {
        Json event{{"id", next_id()},
                   {"task", task_},
                   {"action", action_},
                   {"actor", team_.me},
                   {"at", now_}};
        if (!comment_.empty()) {
            event["comment"] = comment_;
        }
        if (action_ == "log_time") {
            event["minutes"] = cmd_.at("minutes");
        }
        if (action_ == "offer") {
            event["to"] = cmd_.at("to");
        }
        auto& events = project["events"];
        if (events.size() == max_events) {
            events.erase(events.size() - 1);
        }
        events.insert(events.begin(), std::move(event));

        // One notification per account and change, with explicit mentions
        // preferred over replies, then ordinary participation in the task.
        if (recipients_.empty()) {
            return;
        }
        require_space(recipients_.size() <= max_notifications);
        Json latest = Json::array();
        std::map<std::string, std::size_t> counts;
        for (const auto& [to, why] : recipients_) {
            latest.push_back(Json{{"id", next_id()},
                                  {"task", task_},
                                  {"action", why},
                                  {"actor", team_.me},
                                  {"at", now_},
                                  {"project", project.at("id")},
                                  {"to", to},
                                  {"read", false}});
            ++counts[to];
        }
        for (auto& old : notifications) {
            if (latest.size() == max_notifications) {
                break;
            }
            if (++counts[str(old, "to")] <= per_person) {
                latest.push_back(std::move(old));
            }
        }
        notifications = std::move(latest);
    }
};

} // namespace

nlohmann::json project_view(const fs::path& directory,
                            const std::optional<ProjectSession>& session) {
    const auto lock = acquire(directory);
    const Team team(load_people(directory), session);
    auto state = load(directory);
    Json people = Json::array();
    for (auto it = team.roles.begin(); it != team.roles.end(); ++it) {
        const auto& who = it->first;
        people.push_back(Json{{"id", who}, {"name", who.substr(who.find(':') + 1)}});
    }
    Json notices = Json::array();
    for (auto& notice : state.at("notifications")) {
        if (team.write && notice.at("to") == team.me) {
            notice.erase("to");
            notices.push_back(std::move(notice));
        }
    }
    Json view{{"me", team.me}, {"role", team.role}, {"manage", team.manage}, {"write", team.write}};
    view["people"] = std::move(people);
    view["projects"] = std::move(state.at("projects"));
    view["notifications"] = std::move(notices);
    return view;
}

nlohmann::json change_project(const fs::path& directory,
                              const std::optional<ProjectSession>& session, const Json& command,
                              ledger::Clock& clock, ledger::Entropy& entropy) {
    validate_change(command);
    const auto lock = acquire(directory);
    const Team team(load_people(directory), session);
    allowed(team.write, "viewers may read projects but cannot change them");
    auto state = load(directory);
    const auto now = clock.now();
    Edit edit(team, command, now, entropy);
    const auto result = edit.apply(state);
    const auto& action = str(command, "action");
    save(directory, state, command, edit.new_notifications());
    if (action != "read") {
        record_activity(directory, {now, session ? session->user : std::string(cli),
                                    "projects." + action, result});
    }
    return result;
}

} // namespace kanhe::console
