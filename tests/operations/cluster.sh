#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
#
# Destructive integration test for three or five disposable Debian 13 guests.
# LAB contains ssh_config (one root alias per guest) and both official .debs.
# Each guest reaches the host at 10.0.2.2. Forward host loopback ports
# 1808N -> guest N port 8080 and 1700N -> guest N port 1700N.
set -euo pipefail
umask 077
: "${LAB:?set LAB to the private VM test directory}"
voters=${1:?run through lab.sh}
[[ $voters == 3 || $voters == 5 ]]
LAB=$(cd "$LAB" && pwd -P)
old="$LAB/kanhe_0.0.6_amd64.deb"
new="$LAB/kanhe_0.0.7_amd64.deb"
inventory="$LAB/cluster.yml"
if [[ -z ${ANSIBLE_SSH_ARGS:-} ]]; then
    export ANSIBLE_SSH_ARGS="-F '$LAB/ssh_config' -o ControlMaster=auto -o ControlPersist=60s"
fi
export ANSIBLE_NOCOLOR=1 ANSIBLE_STDOUT_CALLBACK=default

fail() { printf 'Cluster drill failed: %s\n' "$*" >&2; exit 1; }
guest() { ssh -T -F "$LAB/ssh_config" "vm$1" "${@:2}"; }
copy() { scp -q -F "$LAB/ssh_config" "$@"; }

# Re-sample the whole group after each addition, including leader elections.
wait_for_group() {
    local count=$1 member elected attempt
    for attempt in {1..45}; do
        if elected=$(
            for ((member=1; member<=count; member++)); do
                guest "$member" 'kanhe cluster status --server http://127.0.0.1:8080 \
                    --token-file /etc/kanhe/ops.token --json' 2>/dev/null || break
            done | jq -es --argjson count "$count" '
                select(length == $count and
                    all(.[]; (.members | length) == $count and .applied == .committed and
                        .leader != null and .leads == (.leader == .id)) and
                    ([.[] | [.leader, .term, .committed]] | unique | length) == 1)
                | .[0].leader'
        ); then
            printf '%s\n' "$elected"
            return
        fi
        sleep 1
    done
    return 1
}

# Check both package state and systemd invocation IDs. An unchanged version
# alone would miss an unnecessary restart.
fingerprint() {
    local n
    for ((n=${2:-1}; n<=voters; n++)); do
        guest "$n" "bash -seu -- $1" <<'GUEST' || fail "unexpected package or service state on vm$n"
test "$(dpkg-query -W kanhe | cut -f2)" = "$1"
systemctl is-active --quiet kanhe
systemctl show -p InvocationID --value kanhe
sha256sum /etc/kanhe/serve.env
GUEST
    done
}

run_play() {
    ansible-playbook -i "$inventory" deploy/ansible/deploy.yml "${@:2}" >"$LAB/$1.log" 2>&1
}

# The lab removes its logs on exit. Keep only task headings, counters,
# playbook locations and the guard's own sanitized errors, never module data.
play_failure() {
    tail -n 35 "$LAB/$1.log" | awk '
        match($0, /^(PLAY|TASK) \[[A-Za-z0-9 ,.-]+\]|^PLAY RECAP|^vm[1-5] +: [a-z0-9 =]+/) ||
        match($0, /^(fatal|failed|ok|changed|skipping): \[vm[1-5]\]/) ||
        match($0, /[a-z_-]+\.yml:[0-9]+:[0-9]+/) {
            print substr($0, RSTART, RLENGTH)
        }
        match($0, /(vm[1-5] returned )?Kanhe rollout blocked: [a-zA-Z0-9 ,.-]+/) {
            print substr($0, RSTART, RLENGTH)
        }' >&2
    fail "$2"
}

test -r "$old" && test -r "$new" && test -r "$LAB/ssh_config" || fail "missing lab inputs"
for ((n=1; n<=voters; n++)); do
    guest "$n" 'if test -e /var/lib/kanhe || test -e /etc/kanhe || dpkg-query -W kanhe >/dev/null 2>&1; then exit 1; fi' ||
        fail "vm$n is not a fresh guest"
done

echo "Installing the previous release and founding the ledger"
for ((n=1; n<=voters; n++)); do
    copy "$old" "vm$n:/run/kanhe.deb"
    guest "$n" 'bash -seu' <<'GUEST'
dpkg --install /run/kanhe.deb >/dev/null
install -d -o kanhe -g kanhe -m 0700 /var/lib/kanhe
cat > /etc/kanhe/serve.env <<'ENV'
KANHE_LEDGER=/var/lib/kanhe/ledger
KANHE_SERVE_ARGS=--cluster --listen 0.0.0.0:8080 --log-key /var/lib/kanhe/log.key --checkpoint-interval 0
ENV
GUEST
done

ledger=$(guest 1 'bash -seu' <<'GUEST' | jq -er '.ledger_id | select(test("^[a-f0-9]{64}$"))'
umask 077
cd /var/lib/kanhe
KANHE_PASSPHRASE=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export KANHE_PASSPHRASE
kanhe key generate --no-passphrase --out /run/root.key >/dev/null
kanhe key generate --no-passphrase --out log.key >/dev/null
kanhe init --ledger ledger --org Example --root-key /run/root.key --log-key log.key --json
kanhe record issue --ledger ledger --as /run/root.key --type example.form/1 --field sequence=1 >/dev/null
kanhe checkpoint create --ledger ledger --log-key log.key >/dev/null
kanhe cluster init --ledger ledger --id 1 --raft 10.0.2.2:17001 --api http://10.0.2.2:18081 >/dev/null
GUEST
)

for ((n=1; n<=voters; n++)); do
    endpoint="--id $n --raft 10.0.2.2:1700$n --api http://10.0.2.2:1808$n"
    if (( n > 1 )); then
        # Join against the founder's loopback API. Transfer only the provisioned
        # member and service key via SSH, never through an inventory or local file.
        guest 1 "cd /var/lib/kanhe && kanhe cluster join --ledger /run/join$n/ledger \
            --from http://127.0.0.1:8080 --ledger-id $ledger --token-file /etc/kanhe/ops.token \
            --secret-file ledger/cluster/secret $endpoint >/dev/null"
        copy -3pr "vm1:/run/join$n/ledger" vm1:/var/lib/kanhe/log.key "vm$n:/var/lib/kanhe/"
    fi
    # All writes are complete. Every member signs its own backup while offline.
    guest "$n" 'bash -seu' <<'GUEST'
umask 077
cd /var/lib/kanhe
kanhe token create ops --ledger ledger --scope read --out /etc/kanhe/ops.token >/dev/null
kanhe token create setup --ledger ledger --scope read,admin --out /run/setup.token >/dev/null
kanhe backup create --ledger ledger --log-key log.key --out /root/before.khb >/dev/null
chown -R kanhe:kanhe ledger log.key
systemctl start kanhe
if ! timeout 45 bash -c 'until kanhe cluster status --server http://127.0.0.1:8080 \
    --token-file /etc/kanhe/ops.token --json >/dev/null 2>&1; do sleep 1; done'; then
    systemctl show -p ActiveState -p Result -p ExecMainStatus kanhe >&2
    exit 1
fi
GUEST
    if (( n > 1 )); then
        guest "$leader" "kanhe cluster add --server http://127.0.0.1:8080 \
            --token-file /run/setup.token $endpoint >/dev/null"
    fi
    leader=$(wait_for_group "$n") || fail "no agreement across $n members"
    echo "Ready with $n members, leader vm$leader"
done

jq -n --arg package "$new" --arg ledger "$ledger" --argjson count "$voters" '
    {kanhe: {
        vars: {ansible_user: "root", ansible_python_interpreter: "/usr/bin/python3",
               kanhe_mode: "upgrade", kanhe_package: $package, kanhe_ledger_id: $ledger,
               kanhe_backup: "/root/before.khb"},
        hosts: (reduce range(1; $count + 1) as $n ({}; .["vm\($n)"] = {kanhe_member_id: $n}))
    }}' >"$inventory"

before=$(fingerprint 0.0.6)
if run_play partial --limit vm1; then
    play_failure partial "accepted a partial inventory"
fi
grep -q 'Use the entire kanhe group' "$LAB/partial.log" ||
    play_failure partial "unexpected reason for refusing a subset"
if (( voters == 5 )); then
    # Even without --limit, a superficially valid three-host inventory
    # must fail comparison against the five voters reported by the ledger.
    jq 'del(.kanhe.hosts.vm4, .kanhe.hosts.vm5)' "$inventory" >"$LAB/majority.yml"
    if inventory="$LAB/majority.yml" run_play majority; then
        play_failure majority "accepted just a majority of the inventory"
    fi
    grep -q 'inventory must include each member exactly once' "$LAB/majority.log" ||
        play_failure majority "expected the missing voters to block the rollout"
    echo "PASS three healthy voters could not stand in for the complete group of five"
fi
run_play planned --check || play_failure planned "dry run failed"
unchanged=$(fingerprint 0.0.6) && test "$before" = "$unchanged" ||
    play_failure planned "a partial inventory or dry run changed a member"
echo "PASS refused a partial inventory and verified a full dry run"

guest 2 'mv /root/before.khb /root/intact.khb && install -m 0600 /dev/null /root/before.khb'
if run_play rejected; then
    play_failure rejected "accepted a truncated backup"
fi
guest 2 'mv -f /root/intact.khb /root/before.khb'
grep -q 'vm2 returned Kanhe rollout blocked: backup verification failed' "$LAB/rejected.log" ||
    play_failure rejected "expected vm2 to reject the truncated backup"
unchanged=$(fingerprint 0.0.6) && test "$before" = "$unchanged" ||
    play_failure rejected "a node changed despite a bad backup"
echo "PASS a truncated backup blocked the rollout without a package change or restart"

# The running process stays healthy until the first restart. A test-only
# systemd condition then prevents activation on just the upgraded voter.
peers=$(fingerprint 0.0.6 2)
guest 1 'bash -seu' <<'GUEST'
mkdir -p /run/systemd/system/kanhe.service.d
printf '[Unit]\nConditionPathExists=/run/allow-test-restart\n' > /run/systemd/system/kanhe.service.d/hold.conf
systemctl daemon-reload
systemctl is-active --quiet kanhe
GUEST
if run_play interrupted; then
    play_failure interrupted "advanced past an unavailable member"
fi
guest 1 'test "$(dpkg-query -W kanhe | cut -f2)" = 0.0.7 && ! systemctl is-active --quiet kanhe' ||
    play_failure interrupted "first member did not reach the interrupted state"
unchanged=$(fingerprint 0.0.6 2) && test "$peers" = "$unchanged" ||
    play_failure interrupted "another voter changed after an interrupted restart"
guest 1 'rm /run/systemd/system/kanhe.service.d/hold.conf && systemctl daemon-reload && systemctl start kanhe'
wait_for_group "$voters" >/dev/null || play_failure interrupted "group did not recover"
recovered=$(guest 1 'systemctl show -p InvocationID --value kanhe')
echo "PASS failed restart left all $((voters - 1)) remaining voters running the previous release"

run_play upgraded || play_failure upgraded "rolling upgrade failed"
test "$recovered" = "$(guest 1 'systemctl show -p InvocationID --value kanhe')" ||
    play_failure upgraded "resuming restarted the recovered member"
after=$(fingerprint 0.0.7) || play_failure upgraded "expected the new release on every node"
wait_for_group "$voters" >/dev/null || play_failure upgraded "members failed to converge"
echo "PASS all members upgraded and agreed on their leader, term and applied index"

run_play repeated || play_failure repeated "second rollout failed"
test "$(grep -Ec '^vm[1-5] +: .*changed=0 ' "$LAB/repeated.log")" = "$voters" ||
    play_failure repeated "second rollout reported changes"
unchanged=$(fingerprint 0.0.7) && test "$after" = "$unchanged" ||
    play_failure repeated "second rollout changed a service"
echo "PASS repeated rollout reported changed=0 on all $voters members and restarted none"
