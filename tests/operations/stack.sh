#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
# Exercise only the packaged stack, with disposable data and no Kanhe server.
set -euo pipefail
umask 077

source_dir=$(cd "$(dirname "$0")/../../deploy/monitoring" && pwd)
scratch=$(mktemp -d)
stack=$scratch/stack
project="kanhe-monitor-$$-$RANDOM"
export COMPOSE_DISABLE_ENV_FILE=1
unset COMPOSE_ENV_FILES COMPOSE_PROFILES
export KANHE_GRAFANA_PASSWORD_FILE=$scratch/password KANHE_METRICS_DIR=$scratch/textfiles
export KANHE_PROMETHEUS_PORT=0 KANHE_GRAFANA_PORT=0

compose() {
    docker compose --project-name "$project" --file "$stack/compose.yaml" "$@"
}
cleanup() {
    local status=$?
    if [[ -f $stack/compose.yaml ]]; then
        compose down --volumes --timeout 10 || {
            echo "Check Compose project $project" >&2
            status=1
        }
    fi
    rm -rf -- "$scratch"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

mkdir "$stack" "$KANHE_METRICS_DIR"
cp -R "$source_dir"/{compose.yaml,prometheus,grafana,tests} "$stack/"
chmod -R a+rX "$stack" "$KANHE_METRICS_DIR"
# The private parent directory stays 0700. Only Grafana mounts the password.
python3 - "$scratch" <<'PY'
from pathlib import Path
import secrets
import sys

directory = Path(sys.argv[1])
password = secrets.token_hex(32)
(directory / "password").write_text(password + "\n")
(directory / "netrc").write_text(f"machine 127.0.0.1 login admin password {password}\n")
PY
chmod 0444 "$KANHE_GRAFANA_PASSWORD_FILE"

compose config --format json > "$scratch/config"
jq -e '
    (.services | keys == ["exporter", "grafana", "prometheus"]) and
    (.services.exporter.ports // [] | length == 0) and
    ([.services[].ports[]?.host_ip] == ["127.0.0.1", "127.0.0.1"]) and
    all(.services[]; (.image | test("@sha256:[0-9a-f]{64}$")) and .read_only == true)
' "$scratch/config" >/dev/null

image=$(jq -r '.services.prometheus.image' "$scratch/config")
promtool() {
    docker run --rm --network none --cap-drop ALL --entrypoint /bin/promtool \
        -v "$stack:/stack:ro" -w /stack "$image" "$@"
}
promtool check config prometheus/prometheus.yml
promtool check rules prometheus/rules.yml
promtool test rules tests/rules.test.yml

# Speed up the integration exercise only after checking the shipped timings.
sed -i -e 's/^  scrape_interval: 30s$/  scrape_interval: 2s/' \
       -e 's/^  evaluation_interval: 30s$/  evaluation_interval: 2s/' \
       -e 's/^  scrape_timeout: 10s$/  scrape_timeout: 1s/' "$stack/prometheus/prometheus.yml"
chmod 0644 "$stack/prometheus/prometheus.yml"

publish() {
    cat > "$KANHE_METRICS_DIR/.next"
    chmod 0644 "$KANHE_METRICS_DIR/.next"
    mv "$KANHE_METRICS_DIR/.next" "$KANHE_METRICS_DIR/$1.prom"
}
sample() {
    local now
    now=$(date +%s)
    if [[ $1 == failed ]]; then
        publish kanhe <<EOF
kanhe_collect_success 0
kanhe_collect_timestamp_seconds $now
EOF
        return
    fi
    if [[ $1 == stale ]]; then now=$((now - 180)); fi
    publish kanhe <<EOF
kanhe_collect_success 1
kanhe_collect_timestamp_seconds $now
kanhe_ledger_usable 1
kanhe_is_replica 0
kanhe_log_entries 103
kanhe_checkpoint_tree_size 100
kanhe_checkpoint_timestamp_seconds $now
kanhe_unchecked_entries 3
kanhe_validation_pending_entries 2
# TYPE kanhe_http_responses_total counter
kanhe_http_responses_total{code="503"} 10
# TYPE kanhe_network_cosignatures_total counter
kanhe_network_cosignatures_total{outcome="failed"} 4
EOF
}
backup() {
    local now
    now=$(date +%s)
    publish kanhe-backup <<EOF
kanhe_backup_check_timestamp_seconds $now
kanhe_backup_verify_success 1
kanhe_backup_verified_timestamp_seconds $((now - $1))
EOF
}
request() {
    curl -q --noproxy '*' --max-time 5 --silent --show-error --fail "$@"
}
authenticated() {
    request --netrc-file "$scratch/netrc" "$grafana$1"
}
wait_for() {
    local deadline=$((SECONDS + 75))
    until "$@" >/dev/null 2>&1; do
        if (( SECONDS >= deadline )); then
            echo "Timed out waiting for $*" >&2
            compose ps >&2
            return 1
        fi
        sleep 1
    done
}
port() {
    local address
    address=$(compose port "$1" "$2")
    [[ $address =~ ^127\.0\.0\.1:[1-9][0-9]*$ ]] || return 1
    echo "http://$address"
}
compose up -d
prometheus=$(port prometheus 9090)
grafana=$(port grafana 3000)
wait_for request "$prometheus/-/ready"
wait_for request "$grafana/api/health"
sample healthy

echo 'Checking Grafana access and provisioning'
[[ $(curl -q --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' "$grafana/api/user") == 401 ]]
authenticated /api/user | jq -e '.login == "admin" and .isGrafanaAdmin' >/dev/null
datasource=/api/datasources/uid/kanhe-prometheus
authenticated "$datasource" | jq -e '
    .type == "prometheus" and .url == "http://prometheus:9090" and .access == "proxy"
' >/dev/null
source_ready() {
    authenticated "$datasource/health" | jq -e '(.status | ascii_upcase) == "OK"'
}
wait_for source_ready
dashboard_ready() {
    authenticated /apis/dashboard.grafana.app/v1/namespaces/default/dashboards/kanhe-nodes |
        jq -e 'select(.metadata.name == "kanhe-nodes") | .spec | select(.panels | length > 0)' \
        > "$scratch/dashboard"
}
wait_for dashboard_ready

echo 'Checking the exporter and the scrape inventory'
# The exporter has no published port. Ask it from the private network.
compose exec -T prometheus wget -qO- http://exporter:9100/metrics > "$scratch/exported"
grep -qx 'kanhe_log_entries 103' "$scratch/exported"
grep -qx 'node_textfile_scrape_error 0' "$scratch/exported"
awk '
    /^#/ || !NF { next }
    { sub(/[{ ].*/, "") }
    /^node_(textfile_(scrape_error|mtime_seconds)|scrape_collector_(success|duration_seconds)|exporter_build_info)$/ { next }
    /^kanhe_(collect_success|collect_timestamp_seconds|ledger_usable|is_replica|log_entries|unchecked_entries)$/ { next }
    /^kanhe_(checkpoint_tree_size|checkpoint_timestamp_seconds|validation_pending_entries)$/ { next }
    /^kanhe_(http_responses_total|network_cosignatures_total)$/ { next }
    { print "Unexpected exporter series" > "/dev/stderr"; exit 1 }
' "$scratch/exported"
target_ready() {
    request "$prometheus/api/v1/targets?state=active" | jq -e '
        .data.activeTargets | length == 1 and .[0].health == "up" and
        .[0].labels == {job:"kanhe",cluster:"local",instance:"node-1",topology:"single"}
    '
}
wait_for target_ready

query() {
    request -G --data-urlencode "query=$1" "$prometheus/api/v1/query"
}
value_is() {
    query "$1" | jq -e --arg value "$2" '
        .status == "success" and (.data.result | length == 1 and .[0].value[1] == $value)
    ' >/dev/null
}
# Render the two single-select variables with values from the provisioned target.
jq -e '
    [.templating.list[].name] == ["cluster","instance"] and
    all(.panels[].targets[]; .datasource.uid == "kanhe-prometheus" and (.expr | contains("$cluster")))
' "$scratch/dashboard" >/dev/null
jq '[.panels[] | .type as $panel | .targets[] |
    {panel:$panel, legend:.legendFormat, query:(.expr | gsub("\\$cluster";"local") | gsub("\\$instance";"node-1"))}]' \
    "$scratch/dashboard" > "$scratch/queries"
mapfile -t stats < <(jq -r '.[] | select(.panel == "stat") | .query' "$scratch/queries")
check_tiles() {
    [[ ${#stats[@]} -eq $# ]] || return 1
    local query
    for query in "${stats[@]}"; do
        value_is "$query" "$1" || return 1
        shift
    done
}
wait_for check_tiles 1 1 1 -1
value_is 'kanhe_is_replica{job="kanhe",cluster="local",instance="node-1"}' 0
value_is 'kanhe:http_5xx_total{job="kanhe",cluster="local",instance="node-1"}' 10
waiting=$(jq -er '.[] | select(.legend == "No checkpoint") | .query' "$scratch/queries")
pending=$(jq -er '.[] | select(.legend == "Validation pending") | .query' "$scratch/queries")
value_is "$waiting" 3
value_is "$pending" 2
# node_exporter includes textfile paths in its own metadata. The scrape filter
# must drop these and every unrelated series before storage.
value_is 'count({job="kanhe",__name__=~"node_textfile_mtime_seconds|node_scrape_.+|node_exporter_.+"}) or vector(0)' 0
while IFS= read -r expr; do
    query "$expr" | jq -e '
        .status == "success" and .data.resultType == "vector" and
        all(.data.result[]; (.value[1] | tonumber | isfinite))
    ' >/dev/null
done < <(jq -r '.[].query' "$scratch/queries")

echo 'Checking stale, failed and recovered samples and backup age'
sample failed
wait_for check_tiles 1 0 -1 -1
value_is "absent($waiting)" 1
sample healthy
backup 100000
wait_for check_tiles 1 1 1 0
sample stale
backup 60
wait_for check_tiles 1 0 -1 1
value_is "absent($pending)" 1
sample healthy
wait_for check_tiles 1 1 1 1
echo 'Monitoring stack passed'
