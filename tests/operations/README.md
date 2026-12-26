# Rehearsing server operations

The [Operations workflow](../../.github/workflows/operations.yml) runs four
independent checks. It has no deployment inventory, production credentials
or permission to publish a release. All examples below start at the root
of a trusted checkout.

| Exercise | What it establishes |
| --- | --- |
| Probes and playbooks | Local request restrictions, token handling, metric filtering, backup verification, fleet checks, malformed input, CLI and playbook syntax |
| Monitoring stack | Prometheus rules, the loopback-only Compose setup, authentication, Grafana provisioning and panel queries, failed, stale and recovered observations |
| Single Debian server | Package verification, first start, wrong identity, unchanged reapplication, systemd credentials, timers, a damaged backup, mutual TLS on an exporter and monitoring removal |
| Three Debian servers | A real Raft election, subset rejection, a full dry run, rejection of a damaged backup, failure after the first upgrade, recovery, resumption and a repeat with zero changes |

## Probes

Use a virtual environment with the workflow's versions of `ansible-core` and
`prometheus-client`. The fuzzer mutates valid response bodies deterministically.
Pass it one or more paths to exercise a particular input. Only use synthetic
data for a new regression.

```sh
python3 -B -m unittest discover -v -s tests/operations
python3 -B tests/operations/fuzz_probe.py
bash tests/cli/monitoring.sh
```

## Monitoring

On an isolated Linux host with Docker Compose v2, Bash, jq, curl and Python 3,
run `bash tests/operations/stack.sh`. It tests the published configuration
before shortening the scrape interval on a temporary copy. It creates a
temporary password, a separate Compose project and random loopback ports.
The exported measurements in this exercise are synthetic.

## Virtual machines

Use a disposable x86-64 Linux runner with QEMU, `cloud-localds`, genisoimage,
OpenSSH, curl, jq and Ansible. Allow 1.5 GiB of RAM per guest plus host
overhead. Enable KVM for the runner user when available. Avoid simultaneous
runs on a shared host. The tests reserve SSH ports 12201–12203 and cluster
ports 17001–17003 and 18081–18083 on IPv4 loopback.

```sh
bash tests/operations/lab.sh single
bash tests/operations/lab.sh cluster
```

The launcher pins a Debian 13 image and both release packages by digest.
Each guest gets a new disk overlay, host key and temporary credentials.
The single guest extracts the distribution's exporter without enabling a
default service. It uses the [mutual TLS example](../../deploy/monitoring/examples/node-exporter-web.yml)
with temporary certificates and verifies the actual textfiles from systemd.
The cluster exercise upgrades real packages, checks service invocation IDs
and compares the three reports of the leader, term and applied index.

Use the launcher only. The subordinate scripts intentionally interrupt
services and damage **test copies** of backups in these guests. Never point
them at a persistent host. Guest disks and test credentials are removed on
exit. Production procedures are in the [deployment](../../deploy/ansible/README.md)
and [monitoring](../../deploy/monitoring/README.md) guides.
