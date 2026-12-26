#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
#
# Exercise the installed command surface and carry shared work through an
# actual sealed console backup. Usage: projects.sh KANHE
set -Eeuo pipefail
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
umask 077
export KANHE_LEDGER="$WORK/ledger"
unset KANHE_SERVER KANHE_TOKEN KANHE_PASSPHRASE
cd "$WORK"

python3 -I - "$1" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys

kanhe = Path(sys.argv[1])
console = kanhe.with_name("kanhe-console")


def run(*args, status=0, program=console, raw=False):
    p = subprocess.run([program, *args, *([] if raw else ["--json"])], stdin=subprocess.DEVNULL,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == status, (args, p.returncode, p.stderr)
    if status:
        assert not p.stdout, (args, p.stdout)
        return p.stderr
    return p.stdout if raw else json.loads(p.stdout)


# Use the normal scripted first run and two additional synthetic profiles.
cred = bytes.fromhex("a301696c6f63616c686f73740250") + os.urandom(16)
cred += bytes.fromhex("0382325820") + os.urandom(32)
Path("owner.passkey").write_bytes(cred)
Path("unlock.txt").write_text("project exercise passphrase\n")
setup = run("setup", "--name", "Team Lead", "--credential", "owner.passkey",
            "--unlock-file", "unlock.txt")
Path("code.txt").write_text(setup["recovery_code"] + "\n")
users = Path("ledger/console/users.json")
data = json.loads(users.read_text())
data["users"].extend([
    {"name": "Alex", "role": "member", "created": 21, "passkeys": []},
    {"name": "Val", "role": "viewer", "created": 22, "passkeys": []},
])
users.write_text(json.dumps(data))
initial = run("status", program=kanhe)

assert "--revision N" in run("task", "offer", "--help", raw=True)
assert "--server" not in run("task", "edit", "--help", raw=True)
schedule_help = run("project", "schedule", "--help", raw=True)
assert "--start YYYY-MM-DD" in schedule_help and "--capacity MINUTES" in schedule_help
assert "--server" not in schedule_help
backup_help = run("backup", "create", "--help", program=kanhe, raw=True)
assert "plain text even with --no-vault" in backup_help and "kanhe-console backup now" in backup_help
options = run("help", "backup", "create", program=kanhe)[0]["options"]
assert "plain text" in next(o["help"] for o in options if o["name"] == "--console")
for shell in ("bash", "zsh"):
    script = run("completion", shell, raw=True)
    assert "task cancel-offer" in script and "--mention" in script and "--revision" in script
    assert "project schedule" in script and "--capacity" in script

assert run("project", "list") == []
people = {p["name"]: p["id"] for p in run("project", "people")}
assert set(people) == {"Team Lead", "Alex"} and people["Alex"] == "21:Alex"
run("project", "create", "--title", "Wrong date", "--due", "2027-02-29", status=1)
result = run("project", "create", "--title", "Open day", "--start", "2028-02-29")
project = result["project"]
revision = result["revision"]
assert revision == 1 and len(project) == 64


def change(group, verb, *args, status=0):
    global revision
    response = run(group, verb, project, *args, "--revision", str(revision), status=status)
    if not status:
        assert response["revision"] == revision + 1 and response["project"] == project
        revision += 1
    return response


run("project", "archive", project, status=1)
run("project", "show", project[:12], status=2)
change("project", "edit", status=1)
change("project", "edit", "--due", "2028-03-01", "--description", "Team plan")
stale = run("project", "edit", project, "--revision", "1", "--title", "Overwritten", status=2)
assert "stale" in stale and run("project", "show", project)["title"] == "Open day"
change("task", "create", "--title", "Test", "--owner", "Val", status=1)
change("task", "create", "--title", "Test", "--owner", "@cli", status=1)
change("task", "create", "--title", "Test", "--case", "xx", status=1)
first = change("task", "create", "--title", "Prepare", "--owner", "Team Lead",
               "--priority", "high", "--estimate", "75", "--due", "2028-02-29")["task"]
second = change("task", "create", "--title", "Open", "--depends", first, "--milestone", "yes",
                "--case", "a"*64, "--record", "b"*64)["task"]
assert [t["id"] for t in run("task", "list", project, "--owner", "Team Lead")] == [first]
assert [t["id"] for t in run("task", "list", project, "--owner=")] == [second]
run("task", "list", project, "--status", "unknown", status=1)
change("task", "edit", first, "--depends=", "--depends", second, status=1)
change("task", "edit", first, "--depends", second, status=2)
change("task", "edit", second, "--status", "doing", status=2)
change("task", "edit", first, "--status", "doing")
change("task", "log", first, "--minutes", "15")
change("task", "log", first, "--minutes", "-3", status=1)

# The same submitted revision in two independent CLI processes can only
# increase the time once. Do not silently refresh and retry a stale addition.
writers = [subprocess.Popen([console, "task", "log", project, first, "--minutes", "5",
                             "--revision", str(revision), "--json"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
           for _ in range(2)]
results = [writer.communicate(timeout=60) for writer in writers]
assert sorted(writer.returncode for writer in writers) == [0, 2], results
assert sum("stale" in error for _, error in results) == 1
revision += 1
change("task", "offer", first, "--to", people["Alex"], "--note", "Meet at noon")
task = run("task", "show", project, first)
assert task["owner"] == people["Team Lead"] and task["handoff"]["to"] == people["Alex"]
assert task["spent"] == 20 and task["estimate"] == 75
assert "Meet at noon" in run("task", "show", project, first, raw=True)
change("task", "edit", first, "--owner", "Alex", status=2)
change("task", "cancel-offer", first)
change("task", "edit", first, "--owner", "Alex", "--status", "done")
change("task", "edit", second, "--status", "doing")
assert run("task", "list", project, "--status", "done")[0]["id"] == first
assert run("task", "show", project, second)["milestone"]
change("task", "edit", second, "--depends=", "--case=", "--record=", "--due=")
change("task", "cancel", second)
assert run("task", "show", project, second)["status"] == "cancelled"
change("task", "edit", second, "--status", "todo")

change("comment", "add", "--text", "Missing task", "--task=", status=1)
general = change("comment", "add", "--text", "Project update")["comment"]
change("comment", "add", "--task", second, "--text", "Misplaced", "--reply", general, status=2)
question = change("comment", "add", "--task", second, "--text", "Where to meet?",
                  "--mention", "Alex", "--mention", people["Team Lead"])["comment"]
answer = change("comment", "add", "--task", second, "--text", "At the gate", "--reply", question)
assert len(run("comment", "list", project, "--task", second)) == 2
assert run("comment", "show", project, answer["comment"])["reply"] == question
change("comment", "edit", question, "--text", "Time and place?")
comment = run("comment", "show", project, question)
assert set(comment["mentions"]) == set(people.values()) and comment["author"] == "@cli"
change("comment", "edit", question, "--text", "Resolved", "--mention=")
assert not run("comment", "show", project, question)["mentions"]
change("comment", "remove", general)
removed = run("comment", "show", project, general)
assert removed["removed"] and not removed["text"]
assert "Project update" not in run("comment", "list", project, raw=True)
assert "Project update" not in run("activity", raw=True)
activity = run("project", "activity", project, raw=True)
assert "15 min" in activity and "to " + people["Alex"] in activity
assert "comment " + general in activity and "Project update" not in activity
assert run("project", "notifications") == []  # Other people's inboxes stay private.
saved = Path("ledger/console/projects.json")
notices = json.loads(saved.read_text())["notifications"]
assert any(n["to"] == people["Alex"] and n["action"] == "mention" for n in notices)
run("project", "read", notices[0]["id"], status=2)
run("project", "read", "all")
assert json.loads(saved.read_text())["notifications"] == notices
change("project", "archive")
assert run("project", "list")[0]["archived"]
change("comment", "add", "--text", "Too late", status=2)
change("project", "restore")
assert all(e["actor"] == "@cli" for e in run("project", "activity", project))
assert "revision " + str(revision) in run("project", "show", project, raw=True)
assert run("status", program=kanhe)["root"] == initial["root"]

before = run("project", "show", project)
sealed = run("backup", "now", "--unlock-file", "unlock.txt", "--folder", "backups")
run("restore", sealed["file"], "--ledger", "restored", "--recovery-code-file", "code.txt")
assert run("project", "show", project, "--ledger", "restored") == before

# A new person with a reused display name does not inherit the old tasks.
next(u for u in data["users"] if u["name"] == "Alex")["created"] = 23
users.write_text(json.dumps(data))
assert run("task", "list", project, "--owner", "Alex") == []
former = run("task", "list", project, "--owner", people["Alex"])
assert [task["id"] for task in former] == [first]
run("task", "list", project, "--owner", "21:Al", status=1)
change("task", "edit", first, "--owner", people["Alex"], status=1)
change("task", "edit", first, "--owner", "Alex")
assert run("task", "show", project, first)["owner"] == "23:Alex"

# The window starts on leap day. One task has 55 minutes left and only a
# deadline. The other project shares 7 minutes across two remaining days.
change("task", "edit", second, "--owner", "Alex", "--estimate", "70", "--due", "2028-02-29")
change("task", "log", second, "--minutes", "15")
other = run("project", "create", "--title", "Meetings")["project"]
prep = run("task", "create", other, "--revision", "1", "--title", "Plan",
           "--owner", "Alex", "--start", "2028-02-28", "--due", "2028-03-01", "--estimate", "7")
run("task", "create", other, "--revision", "2", "--title", "Set up",
    "--due", "2028-03-01", "--estimate", "120")
schedule = ("project", "schedule", "--start", "2028-02-29")
week = run(*schedule)
assert week["me"] == "@cli" and week["role"] == "cli"
assert week["capacity"] == 480 and week["days"] == [
    "2028-02-29", "2028-03-01", "2028-03-02", "2028-03-03", "2028-03-04", "2028-03-05", "2028-03-06"]
rows = {person["id"]: person for person in week["people"]}
assert rows["23:Alex"]["minutes"] == [59, 3, 0, 0, 0, 0, 0]
assert rows[""]["minutes"] == [0, 120, 0, 0, 0, 0, 0]
assert {(t["project"], t["id"]) for t in rows["23:Alex"]["tasks"]} == {
    (project, second), (other, prep["task"])}
report = run(*schedule, "--capacity", "55", raw=True)
assert "2028-02-29 over capacity by 4 min" in report
assert "unassigned" in report and report.count("over capacity") == 1
assert run(*schedule, "--capacity", "1440")["capacity"] == 1440
run("project", "schedule", status=1)
run("project", "schedule", "--start", "2027-02-29", status=1)
run("project", "schedule", "--start", "9999-12-31", status=1)
for invalid in ("0", "-1", "1.5", "1441", "4294967297"):
    run(*schedule, "--capacity", invalid, status=1)
run("project", "archive", other, "--revision", "3")
assert [t["id"] for row in run(*schedule)["people"] for t in row["tasks"]] == [second]
next(u for u in data["users"] if u["name"] == "Alex")["created"] = 24
users.write_text(json.dumps(data))
rows = {person["id"]: person for person in run(*schedule)["people"]}
assert rows["23:Alex"]["former"] and rows["23:Alex"]["minutes"][0] == 55
assert not rows["24:Alex"]["tasks"]
assert "over capacity" not in run(*schedule, "--capacity", "30", raw=True)
print("Shared projects, schedules, task handovers, discussions and sealed restore passed.")
PY
