# Deploying Kanhe with Ansible

Use [deploy.yml](deploy.yml) for the **ledger server** on Debian 13 amd64 with
systemd. It handles a standalone primary or an existing three- or five-voter
Raft group. The [monitoring playbook](monitor.yml) is optional and separate.
For a local container cluster see [the Compose example](../cluster/compose.yaml).
To try the full sequence with temporary machines and sample keys, use the
[isolated exercises](../../tests/operations/README.md).

| Mode | Starting point | Effect |
| --- | --- | --- |
| `install` | No server package, or already at 0.0.7 | Install the pinned package. Leave the service and its boot policy alone. |
| `start` | One prepared 0.0.7 server | Start the existing ledger and check readiness. An already active service is checked in place. |
| `upgrade` | Active 0.0.6 or 0.0.7 servers | Check the entire group, update and restart one older member, then require the group to catch up. Repeat in inventory order. |

The playbook never creates a ledger, issues a token, distributes a key, changes
Raft membership, enables a service at boot or restores a backup. It rejects
console installations, other versions, held or partially installed server
packages, and a subset of the inventory. Use a separate inventory for each
ledger. Run one operator session at a time, without concurrent package or
configuration changes.

## Prepare the controller and servers

- Use a trusted checkout and a [maintained ansible-core release](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html#ansible-core-support-matrix).
  Python 3.13 on Debian 13 requires at least 2.18. The
  [operations workflow](../../.github/workflows/operations.yml) pins the version
  used in the installation and upgrade drills. Run these examples
  from `deploy/ansible`. Keep the real inventory outside the checkout. Configure
  SSH host-key verification and a trusted account with root privileges through
  Ansible privilege escalation. The controller runs code as root on each node.
- Transfer the official [0.0.7-alpha release](https://github.com/Cirraya-LLC/Kanhe/releases/tag/v0.0.7-alpha)
  file `kanhe_0.0.7_amd64.deb` to a trusted directory on the **controller**.
  Verify the release source independently. [release.yml](release.yml) pins the
  SHA-256 checked on the controller and again on each server before installation.
  Keep these constants under review with the code. No package repository or
  network download is used.
- On each **server**, provide Python 3, `dpkg`, `ca-certificates`,
  `libssl3t64` 3.5 or newer, and sufficient space in `/var/cache` for the package.
  Use the standard `kanhe.service` and a root-owned regular
  `/etc/kanhe/serve.env`. The package creates the service account on installation.
  Keep the root signing key offline.
- For active checks, provision a dedicated Kanhe token with only the `read`
  scope on each node. Use an absolute path to a root-owned regular file
  (0400 or 0600, no symlink). Keep the value out of inventory, command lines
  and logs. The probe reads it on the node. It can read ledger metadata and
  sealed records, so treat it as a credential.
- Use the node's own API origin, never a load balancer. The connected peer
  must be loopback or have the same IP as the local end of the connection.
  For HTTPS, use a name that resolves to the node itself and matches its
  certificate. The system trust store or a host-local `kanhe_ca_file` can
  supply trust, including for private CAs and explicitly trusted self-signed
  certificates. Plain HTTP is limited to numeric loopback addresses. Keep
  credentials, queries and paths out of `kanhe_url`.

## Install and start one server

Copy [single.example.yml](single.example.yml) to a private path, replace the
example address and package path, then run the installation twice, first as
a dry run.

```sh
ansible-playbook -i /secure/single.yml deploy.yml -e kanhe_mode=install --check
ansible-playbook -i /secure/single.yml deploy.yml -e kanhe_mode=install
```

Prepare the existing ledger, log signer and token through your normal secure
provisioning process **on the node**. The service runs as `kanhe`. Compare the
ledger ID with your independently trusted record and enter its 64 lowercase
hex characters as a quoted `kanhe_ledger_id`. For a stopped local ledger, the
`ledger_id` field is available from the following command, run as its owner.

```sh
kanhe status --ledger /var/lib/kanhe/ledger --json
```

Choose one of these startup paths.

- **Existing configuration.** Keep `kanhe_configure` unset. Prepare the service
  environment with the correct ledger and log signer, including TLS for a
  non-loopback listener. Set the corresponding API origin in inventory.
  The untouched package example lacks a signer and is refused.
- **First loopback start.** Use `-e '{"kanhe_configure":true}'` on both
  commands below. This replaces only the untouched factory configuration
  while the service is inactive. Before changing the file or starting the
  service, the play runs `kanhe status` as the service user and checks the
  prepared ledger ID on the host. [The new file](files/serve.env) serves
  `/var/lib/kanhe/ledger` on `127.0.0.1:8080` with a 60-second checkpoint
  interval. The ledger must belong to `kanhe`. The unattended log key
  `/etc/kanhe/log.key` must belong to `kanhe` (0400/0600) or `root:kanhe`
  (0440/0640). Ensure the service can traverse its parent directories.
  Any other configuration is left untouched and the opt-in fails.

```sh
ansible-playbook -i /secure/single.yml deploy.yml -e kanhe_mode=start --check
ansible-playbook -i /secure/single.yml deploy.yml -e kanhe_mode=start
```

A new service must pass health, identity, version, signing and replay checks.
For a custom service configuration, verify its ledger locally before starting.
The play does not infer a custom data path and checks identity once it is online.
A genesis-only standalone ledger can start before its first checkpoint. For
an existing history, ensure a checkpoint covers the latest entry. If startup
readiness fails, the play stops only a service it just started. Enabling it
on boot is a separate operator decision.

## Upgrade a live ledger

For a standalone server reuse the single inventory with `-e kanhe_mode=upgrade`.
For Raft, copy [cluster.example.yml](cluster.example.yml), list **every** voter
once with its existing numerical `kanhe_member_id`, and pin the same ledger
ID on each. Choose the order explicitly. Putting the current leader last can
postpone an election. A leader restart can temporarily interrupt writes.

```mermaid
flowchart TD
    A[Pause writers and confirm the checkpoint] --> B{Every member and backup agrees?}
    B -->|No| H[Stop and inspect the affected host]
    B -->|Yes| C{Any older package left?}
    C -->|No| G[Confirm readiness and resume writers]
    C -->|Yes| D[Verify and install one package]
    D --> E[Restart that service]
    E --> F{All voters agree and have caught up?}
    F -->|Yes| B
    F -->|No| H
    H --> I[Repair and check the complete inventory again]
```

An installation or restart error also stops the play. Leave writers paused
until the whole group is healthy. The play never resumes traffic itself.

1. Drain writers, pause scheduled submissions and freeze membership. Confirm
   the latest signed checkpoint covers the ledger on all nodes. Synchronize
   clocks and keep the window quiet through the final check.
2. Prepare and independently retain a signed backup. Use a consistent source,
   such as an up-to-date replica, and preserve the service and Raft recovery
   material separately. Rehearse recovery before the maintenance window.
   For example, on a trusted backup host with the appropriate signer, choose
   a new output path in a private directory.

   ```sh
   umask 077
   kanhe backup create --ledger /secure/replica --log-key /secure/log.key --out /secure/window.khb
   kanhe backup verify /secure/window.khb --json
   ```

3. Provision a current, verified backup on **each node** as a root-owned
   regular file (0400 or 0600). Set `kanhe_backup` to its local absolute
   path. Treat backups as secrets. They can contain private vault material.
   The play does not transfer them. By default `kanhe_max_backup_age` is
   86,400 seconds, measured from the backup's own creation time.
4. Run the complete check, review the planned changes, then apply.

   ```sh
   ansible-playbook -i /secure/cluster.yml deploy.yml --check
   ansible-playbook -i /secure/cluster.yml deploy.yml
   ```

Every upgrade step verifies all backups with the installed CLI and compares
their ledger IDs, sizes and checkpoint roots with live authenticated status.
The controller compares sanitized results from all voters. Each member must
report the expected version and identity, agree on membership, leader, term,
committed position and checkpoint, and have applied every commit. Version
0.0.6 predates replay status. On 0.0.7, replay or background validation must
have completed through the reported size.

The play changes one package at a time with `dpkg`, retaining the existing
service configuration. After a restart it retries the entire group observation
up to ten times at three-second intervals. The new version must be running,
the group must agree again and its ledger and Raft progress must not regress.
These are point-in-time checks. They cannot guarantee future availability
or establish that an external backup and its keys are recoverable.

## Dry runs and interrupted upgrades

`--check` verifies the controller package when needed, host prerequisites,
active endpoints and upgrade backups. It runs transient probes from private
directories in `/run` and removes them on completion. It skips the package
transfer, installation and service changes. It cannot verify a stopped
endpoint, a future restart, write capacity or the outcome of an election.

A failed check halts the rollout. Leave writers paused. Inspect
`systemctl is-active kanhe.service`, `journalctl -u kanhe.service` and
`kanhe version --json` locally on the affected node. Resolve any mismatch
between the running server and the installed package, allow replay or
catch-up to finish, and refresh expired backups. Rerun the **full**
`--check` and apply commands. Healthy members at 0.0.7 are checked again and
left running. Never use `--limit`, `--start-at-task` or an automatic data
rollback to continue a partial rollout.
