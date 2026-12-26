# Monitoring Kanhe

Use this optional kit to distinguish an unreachable host, a failed local
check and a ledger problem. A Kanhe node runs independently of every service
here. The local exercise needs one running node. You can also try the
[isolated integration test](../../tests/operations/stack.sh) with synthetic
numbers and no ledger or token.

```text
On each node                                            Monitoring host

  Kanhe API  ── read ───► local collector ─┐
                                          ├─► textfiles ─► node_exporter ◄── Prometheus ◄── Grafana
  Signed backup ───► offline verifier ─────┘                       │                │
                      (optional)                            host metrics      rules and alerts
                                                              (optional)
```

The [collector](collector/README.md) checks `/healthz`, `/v1/status` and
`/metrics`. It verifies the configured ledger and member identity and rebuilds
a small list of numeric series. Each writer atomically replaces its own
`.prom` file. A failed attempt replaces previous success with a failure
marker. If a process stops before publication, the age check catches the
old file. The read token, API responses, backup and ledger stay on the node.
Treat activity counts, host statistics and target names as private operational
data. The textfiles are readable locally.

## Run one node

1. Prepare a Debian 13 node with systemd and a dedicated **read-only** Kanhe
   token following the [Ansible guide](../ansible/README.md). Keep the token
   in a root-owned file with mode `0400` or `0600`. Give the private inventory
   the independently checked `kanhe_ledger_id`, local origin and token **path**.
   Set `kanhe_member_id` only for Raft. Use the node's loopback interface or
   HTTPS with a trusted CA. A shared load balancer can hide a failed member.

2. Apply the [monitoring playbook](../ansible/monitor.yml) on the controller
   from `deploy/ansible`. The node timer runs every 30 seconds. This playbook
   manages local collection only. You can use an existing monitoring service.

   ```sh
   ansible-playbook -i /secure/single.yml monitor.yml --check
   ansible-playbook -i /secure/single.yml monitor.yml
   ```

   On the node, confirm the timer and a fresh attempt. A healthy sample
   reports a collection result of 1 and advancing Unix timestamps.

   ```sh
   systemctl list-timers 'kanhe-monitor-*'
   grep '^kanhe_collect_' /var/lib/kanhe-monitor/metrics/kanhe.prom
   ```

3. For a local exercise, use a trusted Linux host with
   [Docker Engine 28 or newer](https://docs.docker.com/engine/network/port-publishing/)
   and Compose v2. Run the following from `deploy/monitoring` **on that node**.
   The example assumes ordinary rootful Docker without user namespace remapping.
   Generate the password once, save it in your password manager and grant
   the image's Grafana user access to the file. Keep it outside the checkout.

   ```sh
   export KANHE_GRAFANA_PASSWORD_FILE="$HOME/.config/kanhe-monitor/admin"
   install -d -m 0700 "$HOME/.config/kanhe-monitor"
   (umask 077 && set -C && openssl rand -hex 32 > "$KANHE_GRAFANA_PASSWORD_FILE")
   sudo chmod 0400 "$KANHE_GRAFANA_PASSWORD_FILE"
   sudo chown 472 "$KANHE_GRAFANA_PASSWORD_FILE"
   ```

   With rootless Podman, use `chmod 0400` and
   `podman unshare chown 472 "$KANHE_GRAFANA_PASSWORD_FILE"` in place of
   the two `sudo` commands, then use `podman-compose` with the same variables.
   Check UID mapping, named-volume ownership and any local SELinux policy
   before starting. The mounted file must be readable by Grafana. Never
   bind an entire directory of secrets.

   ```sh
   docker compose config --quiet
   docker compose up -d
   docker compose ps
   ```

4. Open [Grafana](http://127.0.0.1:3000/), sign in as `admin` and choose
   **Kanhe → Node monitor** or [open the dashboard](http://127.0.0.1:3000/d/kanhe-nodes).
   Select cluster `local` and node `node-1`. Allow two scrape intervals.
   Check [Targets](http://127.0.0.1:9090/targets) and
   [Alerts](http://127.0.0.1:9090/alerts) in Prometheus. The exporter has
   no published port. Both UIs bind to IPv4 loopback. For a remote server,
   forward loopback ports over an authenticated SSH connection.

   ```sh
   ssh -N -L 127.0.0.1:3000:127.0.0.1:3000 -L 127.0.0.1:9090:127.0.0.1:9090 monitor-host
   ```

   Prometheus accepts local requests without a password. Use a trusted,
   single-operator machine. Keep both ports off public and shared networks.
   The exercise reads only the textfile directory. It deliberately has
   no host filesystem, PID namespace, container socket or Kanhe credentials.
   **Host usage** will have no data until you connect a host exporter.

The [Compose file](compose.yaml) pins the [Prometheus and node_exporter](https://prometheus.io/download/)
and [Grafana](https://grafana.com/grafana/download) images by version and
manifest digest. Preload the images for offline operation. Override
`KANHE_METRICS_DIR` only with a dedicated directory of metrics. Set
`KANHE_GRAFANA_PORT` and `KANHE_PROMETHEUS_PORT` to change the loopback ports.
The [Grafana password file](https://grafana.com/docs/grafana/latest/setup-grafana/configure-docker/)
sets the initial admin password on a new volume. Rotate the account through
Grafana on an existing installation. Keep the file available for restarts.

## Read the dashboard

If `/healthz` reports the node unusable, its authenticated endpoints can
already be unavailable. The collector recognizes that specific 503 response
without retaining its detail. The critical `KanheNodeUnusable` alert means to
inspect the local journal and cluster state. Ledger identity and cause remain
unknown. A generic proxy error or a connection failure only signals a failed
collection.

| Indicator | Interpretation and first action |
| --- | --- |
| Exporter | **OFFLINE** means a scrape failed. Check the target address, TLS, exporter logs and scrape limits. |
| Local sample | **REVIEW** includes failed checks, missing values, textfile errors, a sample at least two minutes old or a clock over 30 seconds ahead. Check the timer, node health, ledger ID, member ID and local credentials. |
| Ledger files | **USABLE** reports the node's file check. Check validation progress separately. **UNKNOWN** means the collector lacks a trustworthy current result. If health or status already failed, the local sample can be the only failure reported. |
| Backup check | **UNTRACKED** means there is no expectation or report. **REVIEW** means missing, failed or stale verification. **VERIFIED** requires both a recent successful check and a recently created, signed backup. |
| Entries waiting | Uncheckpointed entries and entries awaiting full validation are separate counts. A quiet ledger can have an old checkpoint without any backlog. The older 0.0.6 node has no validation-progress gauge. |
| Replication lag | Read replicas follow a primary's checkpoint. Raft compares each applied position with the highest fresh commit observed in that cluster. A gap can mean the source is missing. |
| HTTP and witnesses | Rates include operational requests. Aggregate HTTP counters start at zero on a healthy sample with no matching codes. Inspect actual checkpoint signatures for witness coverage. |
| Raft observations | Compare member count, visible reports and members claiming leadership. A reporting majority cannot establish quorum or peer connectivity. Check the members directly before intervention. |

The alert table and Raft observations cover the selected cluster. Other panels
cover the selected node. Missing curves do not imply a count of zero. Check
the Prometheus Alerts page as well, especially when targets disappear.
Prometheus evaluates [the rules](prometheus/rules.yml) every 30 seconds.
This kit ships **no paging destination**. Connect your own Alertmanager and
test delivery before relying on notifications. Monitor the monitoring host
and compare the expected inventory independently. A removed target can
disappear entirely from the time series.

| Default condition | Time before an alert fires |
| --- | --- |
| Explicitly unusable node or ledger | Next evaluation |
| Collection failure or expired data | 1 minute after detection |
| Empty job, exporter unreachable, role mismatch, replica source ambiguous, Raft majority unseen or leadership unclear | 2 minutes |
| Positive checkpoint backlog with no change in the last 10 minutes of available samples | 5 minutes of that condition |
| Missing required or unsuccessful backup check, inconsistent Raft inventory or Raft member lag | 5 minutes |
| Read replica behind, host memory or root filesystem below 10% available | 10 minutes |
| Pending validation or host CPU below 10% idle over five minutes | 15 minutes |
| Estimated increase of five HTTP 5xx responses in five minutes or three failed witness requests in fifteen minutes | Next evaluation |

### Optional backup verification

Add `kanhe_monitor_backup` to the host's private inventory with the absolute
path to its current **signed core backup**, then reapply the playbook.
Use a root-owned regular file with mode `0400` or `0600`, such as
`/var/backups/kanhe/current.khb`. Avoid paths in the service's private
temporary, live ledger, configuration and home directories. The offline job checks the
backup at installation and daily around 02:00 UTC. Schedule backup creation
separately. To check the latest file after a backup job, run the following
on the node.

```sh
sudo systemctl start kanhe-monitor-backup.service
grep '^kanhe_backup_' /var/lib/kanhe-monitor/metrics/kanhe-backup.prom
```

The play schedules a successful node check before trying the optional
backup. If the first backup cannot be verified, the play reports failure
and live node collection continues. Fix the backup and reapply the play
to verify it and enable the daily job.

Set the target label `"backup": "required"` wherever you expect this job.
This catches a missing file even before the first successful check.
Without that label the check is optional and tracked only while its metrics
exist. Both timestamps must be less than 26 hours old. The backup timestamp
comes from its signed creation time. Copying or rechecking an old file
does not refresh it.

**A verified backup can still be behind the live ledger.** For example,
if you accept another entry after the daily check, the backup can remain
green on the dashboard. The [upgrade check](../ansible/README.md#upgrade-a-live-ledger)
will stop until the backup covers the current checkpoint and the entire
ledger. Pause writers, take a fresh backup and repeat the dry run. Rehearse
restoration separately to confirm you can recover the data and keys.

## Monitor several hosts

Keep a single scrape job named `kanhe`. Use one textfile directory and
one target per node. A native [node_exporter](https://github.com/prometheus/node_exporter#textfile-collector)
can serve both host and Kanhe metrics. On a private network restrict inbound
connections to your monitoring host and require client certificates.

1. Give each server a certificate for its DNS name. Configure a dedicated
   monitoring client CA and use [the exporter TLS example](examples/node-exporter-web.yml).
   Keep the server key readable only by its service. The
   [exporter TLS settings](https://prometheus.io/docs/prometheus/latest/configuration/https/)
   require a verified client certificate. Add these flags to the host
   exporter service, replacing the documentation address with its private IP.

   ```text
   --web.listen-address=192.0.2.10:9100
   --web.config.file=/etc/node_exporter/web.yml
   --collector.disable-defaults
   --collector.textfile
   --collector.textfile.directory=/var/lib/kanhe-monitor/metrics
   --collector.cpu
   --collector.meminfo
   --collector.filesystem
   ```

   On an existing service, preserve collectors and access controls needed
   by other jobs. Only the textfile flag and directory are new requirements.
   Ensure the CPU, meminfo and filesystem collectors are enabled for host
   charts. Only the root filesystem is retained. Add explicit monitoring
   for separate ledger and backup volumes.

2. Copy [the Prometheus directory](prometheus) to a private deployment path.
   Replace `targets/local.json` with your own version of [fleet.json](examples/fleet.json).
   Enable `scheme: https` and the three `tls_config` files in
   [prometheus.yml](prometheus/prometheus.yml). Install the CA bundle, client
   certificate and restricted private key on the Prometheus host. If using
   containers, mount those three files read-only into Prometheus alone.
   Use one target per label block. Never disable server-name verification.
   The local exercise uses plain HTTP inside its Compose network. Remove
   that target when switching the job to HTTPS.

   | Label | Meaning |
   | --- | --- |
   | `cluster` | A unique, stable alias for one ledger and its replication group |
   | `instance` | Node alias unique within the cluster |
   | `topology` | `single`, `primary`, `replica` or `raft` |
   | `backup` | Optional `required` on hosts that must verify a backup |

   Use short, non-sensitive aliases. After failover, update the role labels
   to match the nodes. A role mismatch hides replica lag and alerts so a
   swapped pair cannot look caught up. List every Raft member once. Pair
   read replicas with exactly one primary in the same cluster. Keep the
   [scrape filters](prometheus/prometheus.yml) when merging into an existing
   installation. They remove textfile paths and unrelated measurements and
   keep CPU idle time, memory availability and root filesystem space.

3. Run the configuration checks below before restarting Prometheus.
   For existing Grafana installations, provision the
   [data source](grafana/provisioning/datasources/kanhe.yml) with the
   internal Prometheus address and provision the
   [dashboard](grafana/dashboards/kanhe.json) using the
   [file provider](grafana/provisioning/dashboards/kanhe.yml).
   Keep the data source UID `kanhe-prometheus`. Adjust the provider path
   and the default data source choice for your installation.

## Verify and stop

Use the matching `promtool` version from the Compose image. Run these
commands from `deploy/monitoring` and repeat the configuration check on
your deployed copy. The [rule tests](tests/rules.test.yml) cover stopped
timers, empty inventories, independent clusters, stale backups and more.

```sh
promtool check config prometheus/prometheus.yml
promtool check rules prometheus/rules.yml
promtool test rules tests/rules.test.yml
```

For a disposable end-to-end rehearsal with Docker Compose v2, Bash,
Python 3, curl and jq on Linux, run `bash tests/operations/stack.sh` from
the repository root. The test starts a separate project on random loopback
ports, queries the provisioned dashboard and checks failure and recovery.
It removes its own volumes on exit.

For the exercise, `docker compose down` stops the stack and retains its
named volumes. Prometheus keeps up to seven days or 1 GB of blocks. Allow
extra disk space for the head, write-ahead log and compaction. To retire
the local collection jobs, run the following from `deploy/ansible` on
the controller. Remove retired targets and backup expectations separately.

```sh
ansible-playbook -i /secure/single.yml monitor.yml -e kanhe_monitor_state=absent
```

This stops the two jobs and removes their units, collector programs, Bash
completion and last samples. It preserves the service account and group,
directories, distribution packages, exporter, source token and backups.
Retire the token separately if no operator check still uses it. The play
does not stop `kanhe.service` or delete monitoring history.
