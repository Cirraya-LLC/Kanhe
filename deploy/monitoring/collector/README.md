# Collecting metrics on a Kanhe host

[Install with Ansible](../README.md#run-one-node) or run the two commands
below. This is a Linux utility. The node job needs Python 3 and the
distribution's `python3-prometheus-client` package. The backup job needs the
installed `kanhe` server CLI. Neither job opens a listening socket.

## One manual check

Use a fresh **private** directory for a manual check. Choose an independently
known ledger ID. The account running a command must have read access to
the corresponding private file. Use a separate token with only the
`read` scope. That scope can read ledger data. Pass its absolute filename,
never its value. Private inputs must be regular files owned by root or the
caller with mode 0400 or 0600. Do not use symlinks.

```sh
out=$(mktemp -d)
kanhe-collect node --ledger-id "$LEDGER_ID" --token-file /etc/kanhe/ops.token \
    --url http://127.0.0.1:8080 --output-dir "$out" --json
cat "$out/kanhe.prom"
kanhe-collect backup --ledger-id "$LEDGER_ID" --file /var/backups/current.khb \
    --output-dir "$out" --json
cat "$out/kanhe-backup.prom"
```

Before installation, use `python3 -IB deploy/monitoring/collector/collect.py`
from the checkout in place of `kanhe-collect`. The installed command has Bash
completion and `node --help` and `backup --help`. The default output directory
is `/var/lib/kanhe-monitor/metrics`. Avoid running the manual command there
as root because the regular node job cannot replace a root-owned file.

- The API origin must resolve to the local host. Plain HTTP requires a
  numeric loopback address. HTTPS checks the certificate and hostname. Use
  `--ca-file /path/to/ca.pem` for a private CA. The client verifies the
  connected peer address before sending the read token. It ignores proxy
  settings and refuses redirects. Use `--member-id N` for a Raft member.
- The backup job runs `/usr/bin/kanhe backup verify` with a two-minute
  deadline. Set `--kanhe /absolute/path/to/kanhe` to use another trusted
  installation. The job rejects unsigned, incomplete, future-dated or
  unrelated backups. The timestamp comes from the signed backup, so copying
  an old file cannot make it look fresh. This check does not start a restored
  service, test keys held elsewhere or handle sealed console backups.
- Success exits 0. A failed check exits 1 and replaces that job's samples
  with a failure gauge and the attempt time. A usage error exits 2. A
  killed process or a disk error can leave an old file in place. Alert on
  freshness as well as success. `--json` prints only the job name, success
  flag and a short diagnostic for a completed attempt.

## Scheduled checks

The [playbook](../../ansible/monitor.yml) runs the node check on a 30-second
calendar. It uses systemd credentials to give a non-login account temporary
read access to the token. Debian can display the systemd copy as root-owned
0440 because its access control list grants that account read access. Only
the unit's read-only copy can have that mode. Keep the source at 0400 or
0600. The optional daily backup service starts between
02:00 and 02:10 UTC. It reads a root-owned copy offline, with no network,
no capabilities and no access to the live ledger or service configuration.
Put the completed backup under a protected directory such as
`/var/backups/kanhe/`, outside `/home`, `/root`, `/tmp`, `/etc/kanhe` and
`/var/lib/kanhe`. Publish a new backup by renaming the completed file
into place. Neither job creates backups.

The metrics directory is root-owned with a private writers group and the
sticky bit (1775). Samples are readable locally. Give the exporter a
read-only mount of just this directory. Only predeclared metric names and
labels are emitted. Host names, organization names, peer addresses, ledger IDs,
token values, exception bodies and free text are omitted.

```sh
systemctl start kanhe-monitor-node.service
systemctl list-timers 'kanhe-monitor-*'
journalctl --since today -u kanhe-monitor-node.service -u kanhe-monitor-backup.service
```

The node job reports native counters and gauges, plus observation time,
success, validation and optional Raft progress. Until snapshot verification
finishes, the entire log is reported as pending. A verified or fully replayed
log has zero pending entries. The previous server version 0.0.6 has no
validation report, so that series is absent. Ledger size and native metrics
come from separate requests and can differ during writes. A Raft sample
describes one member's view at one instant. Use the [dashboard and alert
guide](../README.md) to interpret it alongside other members.
