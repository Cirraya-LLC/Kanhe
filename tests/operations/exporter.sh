#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
# Run inside lab.sh's disposable single guest, after both timers have samples.
set -euo pipefail
test -f /run/kanhe-test-web.yml
work=$(mktemp -d /opt/kanhe-exporter-XXXXXX)
cleanup() {
    if (( $? )); then
        journalctl --no-pager -o cat -u kanhe-test-exporter -n 6 || true
    fi
    systemctl stop kanhe-test-exporter.service 2>/dev/null || true
    rm -rf -- "$work"
}
trap cleanup EXIT
# Extract a distribution binary without starting the package's default listener.
apt-get install --no-install-recommends --download-only -y -qq prometheus-node-exporter
dpkg-deb -x /var/cache/apt/archives/prometheus-node-exporter_*.deb "$work"
cd "$work"
sed "s|/etc/node_exporter/tls/|$work/|g" /run/kanhe-test-web.yml > web.yml

# Separate ephemeral certificate authorities for each direction of the check.
umask 077
issue() {
    local role=$1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj "/CN=$role authority" -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$role-ca.key" -out "${role}s.pem"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$role" \
        -keyout "$role.key" -out "$role.csr"
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        "extendedKeyUsage=${role}Auth" "$2" > "$role.ext"
    openssl x509 -req -days 1 -in "$role.csr" -CA "${role}s.pem" -CAkey "$role-ca.key" \
        -extfile "$role.ext" -out "$role.pem"
}
issue server 'subjectAltName=IP:127.0.0.1'
issue client 'subjectAltName=DNS:observer'
chgrp nogroup "$work" server.key server.pem clients.pem web.yml
chmod 0750 "$work"
chmod 0440 server.key server.pem clients.pem web.yml
systemd-run -q --unit=kanhe-test-exporter --uid=nobody --gid=nogroup \
    "$work/usr/bin/prometheus-node-exporter" --web.listen-address=127.0.0.1:19100 \
    --web.config.file="$work/web.yml" --collector.disable-defaults \
    --collector.textfile --collector.textfile.directory=/var/lib/kanhe-monitor/metrics \
    --collector.cpu --collector.meminfo --collector.filesystem

python3 - <<'PY'
import http.client
import ssl
import time


def scrape(client):
    context = ssl.create_default_context(cafile="servers.pem")
    if client:
        context.load_cert_chain("client.pem", "client.key")
    connection = http.client.HTTPSConnection("127.0.0.1", 19100, timeout=5, context=context)
    try:
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        assert response.status == 200
        return response.read().decode().splitlines()
    finally:
        connection.close()


for attempt in range(20):
    try:
        metrics = scrape(True)
        break
    except ConnectionRefusedError:
        if attempt == 19:
            raise
        time.sleep(0.5)

try:
    scrape(False)
except (ssl.SSLError, ConnectionResetError, http.client.RemoteDisconnected):
    pass
else:
    raise SystemExit("Exporter accepted a client without a certificate")

for sample in ("node_textfile_scrape_error 0", "kanhe_collect_success 1",
               "kanhe_ledger_usable 1", "kanhe_backup_verify_success 1"):
    assert sample in metrics, sample
for prefix in ("node_cpu_seconds_total{", "node_memory_MemAvailable_bytes ",
               "node_filesystem_avail_bytes{", "kanhe_http_responses_total{"):
    assert any(line.startswith(prefix) for line in metrics), prefix
assert not any("kht_" in line or "Example" in line for line in metrics)
print("PASS mutual TLS, real node and backup textfiles, host metrics, anonymous client denied")
PY
