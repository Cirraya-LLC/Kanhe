#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
# lab.sh supplies a fresh, isolated Debian guest and pinned artifacts.
set -euo pipefail
: "${LAB:?run through lab.sh}"
drill=${1:?run through lab.sh}
[[ $drill == single || $drill == upgrade ]]
guest() { ssh -F "$LAB/ssh_config" vm1 "$@"; }
diagnose() {
    # Restrict diagnostics to our own services and file metadata. No HTTP
    # bodies, process environment, token content or raw node journal.
    guest 'bash -s' <<'SH' || true
journalctl --no-pager -o cat -n 18 -u kanhe-monitor-node -u kanhe-monitor-backup |
    grep -E '^(kanhe-monitor-|Failed |Starting |Finished |cannot |invalid |expected |node |incomplete |unexpected |install |the node |Traceback|  File |[A-Za-z]+Error:)' |
    grep -vE 'kht_|PRIVATE KEY'
if id kanhe-monitor >/dev/null 2>&1; then
    systemd-run --wait -q --pipe -p User=kanhe-monitor -p LoadCredential=token:/etc/kanhe/ops.token \
        /bin/sh -c 'stat -c "%U:%G %a %F" "$CREDENTIALS_DIRECTORY/token"'
    stat -c "%U:%G %a %F" /var/lib/kanhe-monitor/metrics
fi
SH
}
trap 'rc=$?; if (( rc )); then diagnose; fi' EXIT
play() {
    local name=$1
    shift
    ansible-playbook -i "$LAB/single.yml" "deploy/ansible/$name.yml" "$@" | tee "$LAB/last-run"
}
repeat_play() {
    play "$@"
    play "$@"
    grep -Eq 'vm1 +: .*changed=0 +unreachable=0 +failed=0' "$LAB/last-run"
}
refuse_play() {
    if play "$@" > "$LAB/refused" 2>&1; then
        echo "Unexpectedly accepted $1" >&2
        exit 1
    fi
    grep -Eq 'unreachable=0 +failed=1' "$LAB/refused" || { cat "$LAB/refused"; exit 1; }
}

cat > "$LAB/single.yml" <<EOF
kanhe:
  hosts:
    vm1:
  vars:
    kanhe_mode: install
    kanhe_package: $LAB/kanhe_0.0.7_amd64.deb
    kanhe_backup: /var/backups/current.khb
EOF
if [[ $drill == single ]]; then
    printf 'invalid package\n' > "$LAB/wrong.deb"
    refuse_play deploy -e "kanhe_package=$LAB/wrong.deb"
    play deploy --check
    guest '! command -v kanhe'
    repeat_play deploy
    echo 'PASS bad digest, dry run, fresh install and repeat without activating a service'
else
    scp -q -F "$LAB/ssh_config" "$LAB/kanhe_0.0.6_amd64.deb" vm1:/run/kanhe.deb
    guest 'dpkg --install /run/kanhe.deb >/dev/null'
fi
guest '! systemctl is-active --quiet kanhe.service && ! systemctl is-enabled --quiet kanhe.service'

# Test material is created on the guest. Only the public ledger ID comes back.
ledger=$(guest 'bash -se' <<'SH'
umask 077
install -d -o kanhe -g kanhe -m 0700 /var/lib/kanhe
mkdir -p /var/backups
cd /etc/kanhe
export KANHE_LEDGER=/var/lib/kanhe/ledger
KANHE_PASSPHRASE=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export KANHE_PASSPHRASE
kanhe key generate --no-passphrase --out /root/root.key >/dev/null
kanhe key generate --no-passphrase --out log.key >/dev/null
kanhe init --org Example --root-key /root/root.key --log-key log.key >/dev/null
kanhe token create monitor --scope read --out ops.token >/dev/null
kanhe checkpoint create --log-key log.key >/dev/null
kanhe backup create --log-key log.key --out /var/backups/current.khb >/dev/null
chmod 0400 ops.token log.key /var/backups/current.khb
chown -R kanhe:kanhe "$KANHE_LEDGER" log.key
kanhe status --json
SH
)
id=$(jq -er '.ledger_id | select(test("^[0-9a-f]{64}$"))' <<< "$ledger")
printf '    kanhe_ledger_id: "%s"\n' "$id" >> "$LAB/single.yml"

if [[ $drill == upgrade ]]; then
    # Keep one genuine signed backup that no longer covers the latest entry.
    guest 'bash -se' <<'SH'
umask 077
cd /etc/kanhe
export KANHE_LEDGER=/var/lib/kanhe/ledger
kanhe record issue --as /root/root.key --type example.form/1 --field sequence=1 >/dev/null
kanhe checkpoint create --log-key log.key >/dev/null
kanhe backup create --log-key log.key --out /var/backups/latest.khb >/dev/null
chmod 0400 /var/backups/latest.khb
chown -R kanhe:kanhe "$KANHE_LEDGER"
cat > serve.env <<'ENV'
# Operator configuration to preserve across an upgrade
KANHE_LEDGER=/var/lib/kanhe/ledger
KANHE_SERVE_ARGS=--listen 127.0.0.1:8080 --log-key /etc/kanhe/log.key --checkpoint-interval 0
ENV
systemctl start kanhe
apt-get -o Acquire::Retries=3 update -qq
SH
    play monitor -e kanhe_monitor_backup=/var/backups/current.khb
    guest 'cd /var/lib/kanhe-monitor/metrics &&
           grep -qx "kanhe_collect_success 1" kanhe.prom &&
           ! grep -q "kanhe_validation_pending_entries" kanhe.prom &&
           grep -qx "kanhe_backup_verify_success 1" kanhe-backup.prom'
    before=$(guest 'systemctl show -p InvocationID --value kanhe')
    config=$(guest 'sha256sum /etc/kanhe/serve.env')
    refuse_play deploy -e kanhe_mode=upgrade
    grep -q 'backup does not cover the live head' "$LAB/refused"
    guest 'mv /var/backups/latest.khb /var/backups/current.khb'
    play deploy -e kanhe_mode=upgrade --check
    guest 'test "$(dpkg-query -W kanhe | cut -f2)" = 0.0.6'
    [[ $before == "$(guest 'systemctl show -p InvocationID --value kanhe')" ]]
    echo 'PASS a signed backup behind the ledger blocked an upgrade despite a healthy backup check'

    play deploy -e kanhe_mode=upgrade
    after=$(guest 'systemctl show -p InvocationID --value kanhe')
    [[ -n $after && $after != "$before" ]]
    play deploy -e kanhe_mode=upgrade
    grep -Eq 'vm1 +: .*changed=0 +unreachable=0 +failed=0' "$LAB/last-run"
    [[ $after == "$(guest 'systemctl show -p InvocationID --value kanhe')" ]]
    [[ $config == "$(guest 'sha256sum /etc/kanhe/serve.env')" ]]
    guest 'bash -se' <<'SH'
test "$(dpkg-query -W kanhe | cut -f2)" = 0.0.7
systemctl is-active --quiet kanhe-monitor-node.timer
systemctl is-active --quiet kanhe-monitor-backup.timer
systemctl start kanhe-monitor-node.service kanhe-monitor-backup.service
cd /var/lib/kanhe-monitor/metrics
grep -qx "kanhe_collect_success 1" kanhe.prom
grep -qx "kanhe_validation_pending_entries 0" kanhe.prom
grep -qx "kanhe_backup_verify_success 1" kanhe-backup.prom
SH
    echo 'PASS standalone upgrade preserved the custom configuration, both jobs and the new invocation on rerun'
    exit 0
fi

start=(-e kanhe_mode=start -e '{"kanhe_configure":true}')
play deploy "${start[@]}" --check
guest '! systemctl is-active --quiet kanhe'
factory=$(guest 'sha256sum /etc/kanhe/serve.env; systemctl show -p ExecMainStartTimestampMonotonic kanhe')
refuse_play deploy "${start[@]}" -e "kanhe_ledger_id=$(printf 'a%.0s' {1..64})"
grep -q 'unexpected stopped ledger' "$LAB/refused"
[[ "$factory" == "$(guest 'sha256sum /etc/kanhe/serve.env; systemctl show -p ExecMainStartTimestampMonotonic kanhe')" ]]
guest '! systemctl is-active --quiet kanhe'
echo 'PASS wrong ledger refused before configuration or first start'

guest 'install -m 0400 /dev/null /etc/kanhe/invalid.token'
refuse_play deploy "${start[@]}" -e kanhe_token_file=/etc/kanhe/invalid.token
grep -q 'Readiness failed' "$LAB/refused"
guest '! systemctl is-active --quiet kanhe'
repeat_play deploy "${start[@]}"
pid=$(guest 'systemctl show kanhe --property MainPID --value')
refuse_play deploy "${start[@]}" -e "kanhe_ledger_id=$(printf 'b%.0s' {1..64})"
[[ "$(guest 'systemctl show kanhe --property MainPID --value')" == "$pid" ]]
play deploy -e kanhe_mode=upgrade
[[ "$(guest 'systemctl show kanhe --property MainPID --value')" == "$pid" ]]
echo 'PASS first-start recovery, existing process preserved on wrong identity, no-op upgrade'

guest 'apt-get -o Acquire::Retries=3 update -qq'
backup=(-e kanhe_monitor_backup=/var/backups/current.khb)
play monitor "${backup[@]}" --check
guest 'test ! -e /etc/systemd/system/kanhe-monitor-node.service'
refuse_play monitor -e kanhe_monitor_backup=/root/hidden.khb
guest 'chmod 0644 /etc/kanhe/ops.token'
refuse_play monitor
guest 'chmod 0400 /etc/kanhe/ops.token'
guest 'install -m 0400 /dev/null /var/backups/damaged.khb'
refuse_play monitor -e kanhe_monitor_backup=/var/backups/damaged.khb
guest 'systemctl is-active --quiet kanhe-monitor-node.timer &&
       grep -qx "kanhe_backup_verify_success 0" /var/lib/kanhe-monitor/metrics/kanhe-backup.prom'
echo 'PASS a damaged optional backup did not suppress live node monitoring'
repeat_play monitor "${backup[@]}"
guest 'kanhe-collect node --help | grep -q -- --token-file'
guest 'kanhe-collect backup --help | grep -q -- --file'
guest 'bash -se' <<'SH'
cd /var/lib/kanhe-monitor/metrics
systemctl is-active --quiet kanhe-monitor-node.timer
systemctl is-active --quiet kanhe-monitor-backup.timer
test "$(stat -c '%U:%a' kanhe.prom)" = kanhe-monitor:644
test "$(stat -c '%U:%a' kanhe-backup.prom)" = root:644
grep -qx 'kanhe_collect_success 1' kanhe.prom
grep -qx 'kanhe_validation_pending_entries 0' kanhe.prom
grep -qx 'kanhe_backup_verify_success 1' kanhe-backup.prom
grep -Eq '^kanhe_backup_verified_timestamp_seconds [1-9][0-9]+$' kanhe-backup.prom
if grep -Eq 'kht_|Example|/etc/|127\.0\.0\.1' ./*.prom; then exit 1; fi
if runuser -u kanhe-monitor -- test -r /etc/kanhe/ops.token; then exit 1; fi
if runuser -u kanhe-monitor -- test -r /var/backups/current.khb; then exit 1; fi
before=$(stat -c %Y kanhe.prom)
for i in {1..45}; do
    if (( $(stat -c %Y kanhe.prom) > before )); then break; fi
    sleep 1
done
test "$(stat -c %Y kanhe.prom)" -gt "$before"
systemctl stop kanhe-monitor-node.timer
mv /etc/kanhe/ops.token /etc/kanhe/good.token
printf 'invalid\n' > /etc/kanhe/ops.token
chmod 0400 /etc/kanhe/ops.token
if systemctl start kanhe-monitor-node.service 2>/dev/null; then exit 1; fi
grep -qx 'kanhe_collect_success 0' kanhe.prom
if grep -q 'kanhe_ledger_usable' kanhe.prom; then exit 1; fi
mv /etc/kanhe/good.token /etc/kanhe/ops.token
systemctl start kanhe-monitor-node.service
grep -qx 'kanhe_collect_success 1' kanhe.prom
mv /var/backups/current.khb /var/backups/good.khb
install -m 0400 /dev/null /var/backups/current.khb
if systemctl start kanhe-monitor-backup.service 2>/dev/null; then exit 1; fi
grep -qx 'kanhe_backup_verify_success 0' kanhe-backup.prom
if grep -q 'kanhe_backup_verified_timestamp_seconds' kanhe-backup.prom; then exit 1; fi
mv /var/backups/good.khb /var/backups/current.khb
systemctl start kanhe-monitor-backup.service
grep -qx 'kanhe_backup_verify_success 1' kanhe-backup.prom
SH
echo 'PASS both timers, access boundaries, atomic failure reports and recovery'
scp -q -F "$LAB/ssh_config" deploy/monitoring/examples/node-exporter-web.yml vm1:/run/kanhe-test-web.yml
guest 'bash -se' < tests/operations/exporter.sh
play monitor
guest 'test ! -e /var/lib/kanhe-monitor/metrics/kanhe-backup.prom'
repeat_play monitor -e kanhe_monitor_state=absent
guest 'test ! -e /var/lib/kanhe-monitor/metrics/kanhe.prom &&
       test ! -e /etc/systemd/system/kanhe-monitor-node.timer &&
       test -s /etc/kanhe/ops.token && test -s /var/backups/current.khb &&
       systemctl is-active --quiet kanhe'
[[ "$(guest 'systemctl show kanhe --property MainPID --value')" == "$pid" ]]
echo 'PASS backup opt-out and repeated monitor removal preserved the running ledger'
