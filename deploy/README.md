# Operating Kanhe

Kanhe is [self-hosted alpha software](../README.md). Review the
[known limits](../README.md#known-limits) and rehearse with fictional data in
a separate directory, away from live credentials, connectors and payment systems.

| What you run | Where to start | What to protect |
| --- | --- | --- |
| A desktop or shared team console | [Desktop launcher](../apps/console/README.md#on-the-desktop) or [practice project](../apps/console/README.md#plan-an-open-day) | Sealed console backup and a separately held recovery code |
| One ledger server | [Prepare the ledger and service](../README.md#running-a-ledger-as-a-service) and [install and start](ansible/README.md#install-and-start-one-server) | Signed ledger backup, service configuration and key access |
| A ledger with three or five Raft voters | [Form the group](../README.md#clusters-and-failover) or try the [single-host lab](cluster/compose.yaml) | The same server materials plus membership, peer addresses and Raft recovery material |

**Projects stay on the console.** Ledger replication leaves the account
roster and `console/projects.json` behind. Everyone signed in can read all
[projects and discussions](../apps/console/README.md#projects). A completed
task has no effect on a [purchase case](../apps/console/README.md#cases) or
payment. Use a compatible source build for the exercise. The 0.0.7 alpha
installer predates Projects. A plain `kanhe backup create --console` archive
exposes discussions and party tokens even with `--no-vault`.

## Take over a running node

Confirm the expected ledger ID and last signed checkpoint with the owner.
Record the running version, service account, data directory, member IDs and
direct endpoints in the private inventory. Keep token values out of it.
From a protected working directory, query a running node using a read token
file and an authenticated endpoint.

```sh
kanhe status --server "$NODE_URL" --ledger-id "$LEDGER_ID" \
    --token-file "$READER_TOKEN_FILE" --cache ./checked-mirror --json
```

Read `server_report` for the node. The top-level `entries`, `root` and `validation`
describe the client mirror. Compare roots at the **same height**. Wait for
`checking` to finish. Missing or `unchecked` validation leaves the check open.
See [validation states](../examples/trust-workflow/README.md#read-the-heights).

## Rehearse recovery

Keep an independent protected copy. Use a fresh destination on an isolated
host with automation disabled. Keep it outside the live Raft group.

| Copy | Check before relying on it | Restore into the empty destination |
| --- | --- | --- |
| Sealed console | With the console stopped and automatic restarts paused, run `kanhe-console backup now --ledger "$LEDGER"`, then [check the saved file](../examples/trust-workflow/README.md#rehearse-recovery) with its recovery code. | `kanhe-console restore "$SEALED" --ledger "$NEW_DIRECTORY" --json` |
| Signed ledger | [Create a signed copy](ansible/README.md#upgrade-a-live-ledger) from a consistent source and run `kanhe backup verify "$BACKUP" --json`. | `kanhe backup restore "$BACKUP" --ledger "$NEW_DIRECTORY" --json` |

Run `kanhe audit --ledger "$NEW_DIRECTORY" --json` before starting the copy.
Compare identity, height, root and checkpoint with independent records.
For a console, [test sign-in and file access](../examples/trust-workflow/README.md#practice-a-full-restore-separately)
and check a known project assignment. Record the archive time, checked height,
elapsed recovery time and any later work still missing. A ledger checkpoint
alone cannot confirm that local project edits were saved.

## Install or upgrade the ledger service

The [Ansible playbook](ansible/README.md) targets Debian 13 amd64 with systemd.
It excludes consoles. Review the [package pin](ansible/release.yml) and
[host prerequisites](ansible/README.md#prepare-the-controller-and-servers).
`install` leaves service state and boot policy alone. Prepare the ledger,
signer, configuration and read token before using `start` on one server.

For an [upgrade](ansible/README.md#upgrade-a-live-ledger), agree on a window,
pause writers and scheduled submissions, and freeze membership. Confirm the
checkpoint covers all entries and put a matching signed backup on every node.
Run `--check` on the entire inventory, review it, then apply. Check that each
node runs the target version, reports the expected identity and checkpoint,
and has finished validation. In a cluster, confirm all voters agree on the
leader, term and committed position and have applied every commit. Then
resume writes manually.

## Respond to an alert

The [monitoring playbook](ansible/monitor.yml) manages local collection only.
[Set up Prometheus and Grafana](monitoring/README.md#run-one-node) and compare
the target list with the inventory. Configure and test alert delivery separately.
Use the [dashboard guide](monitoring/README.md#read-the-dashboard) to distinguish
a missing observation from a node failure.

| Signal | First action |
| --- | --- |
| Exporter **OFFLINE** or local sample **REVIEW** | Check the scrape target and exporter, then the local timer, clock, node identity and token. |
| Backup **UNTRACKED** | Configure [backup verification](monitoring/README.md#optional-backup-verification) if expected. **VERIFIED** still leaves the on-disk restore and sign-in exercise above. |
| [Interrupted upgrade](ansible/README.md#dry-runs-and-interrupted-upgrades) | Keep writers paused. Inspect `systemctl is-active kanhe.service`, `journalctl -u kanhe.service` and `kanhe version --json`. Correct the cause and repeat the full check before continuing. |
| Failed validation, conflicting roots at one height or uncertain leadership | Pause writes and involve the ledger owner. Preserve logs and an isolated copy before opening files. Check each member directly. Account for newer writes before considering any restore. |

Use the [isolated operations exercises](../tests/operations/README.md) to
reproduce failures. Report suspected security defects [privately](../SECURITY.md).
