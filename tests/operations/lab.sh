#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
# Run only on a disposable Linux host. All test services bind to loopback.
set -euo pipefail
umask 077
case "${1:-}" in
    single|upgrade) machines=1 ;;
    cluster) machines=3 ;;
    cluster-five) machines=5 ;;
    *) echo 'Expected single, upgrade, cluster or cluster-five' >&2; exit 2 ;;
esac
LAB=$(mktemp -d)
export LAB
guests=()

cleanup() {
    for pid in "${guests[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    done
    rm -rf -- "$LAB"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

download() {
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 240 "$1" -o "$LAB/$2"
    (cd "$LAB" && printf '%s  %s\n' "$3" "$2" | "$4" --check)
}

build=20261217-2695
base=https://cloud.debian.org/images/cloud/trixie/$build
download "$base/debian-13-genericcloud-amd64-$build.qcow2" base.qcow2 \
    95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42 sha512sum
release=https://github.com/Cirraya-LLC/Kanhe/releases/download
deb=kanhe_0.0.7_amd64.deb
download "$release/v0.0.7-alpha/$deb" "$deb" \
    a75c6a3947fc8f1bd7c03e6ca8b4d221362ee2793eb900c8e70af4b2c4ffad75 sha256sum
if [[ $1 != single ]]; then
    deb=kanhe_0.0.6_amd64.deb
    download "$release/v0.0.6-alpha/$deb" "$deb" \
        3c076d70ee0ab591cb1773ba2eec9ef66e23b2b636232387b533e3ce9a925b4c sha256sum
fi

# No forwarded agent, inherited host inventory or SSH trust on first use.
ssh-keygen -q -t ed25519 -N '' -C controller -f "$LAB/id"
cat > "$LAB/ssh_config" <<EOF
Host vm?
    User root
    HostName 127.0.0.1
    IdentityFile $LAB/id
    IdentitiesOnly yes
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile $LAB/known_hosts
    GlobalKnownHostsFile /dev/null
    ConnectTimeout 5
EOF
export ANSIBLE_SSH_ARGS="-F $LAB/ssh_config -o ControlMaster=auto -o ControlPersist=60s"
printf '[defaults]\ninterpreter_python = /usr/bin/python3\n' > "$LAB/ansible.cfg"
export ANSIBLE_HOST_KEY_CHECKING=True ANSIBLE_CONFIG="$LAB/ansible.cfg"
export ANSIBLE_SSH_CONTROL_PATH_DIR="$LAB/ssh" ANSIBLE_NOCOLOR=1 ANSIBLE_PIPELINING=true

for ((i = 1; i <= machines; i++)); do
    name=vm$i
    key="$LAB/$name.key"
    ssh-keygen -q -t ed25519 -N '' -C "$name" -f "$key"
    printf '%s %s\n' "$name" "$(cat "$key.pub")" >> "$LAB/known_hosts"
    printf 'Host %s\n    Port 1220%d\n    HostKeyAlias %s\n' "$name" "$i" "$name" >> "$LAB/ssh_config"
    cat > "$LAB/user-data" <<EOF
#cloud-config
disable_root: false
ssh_pwauth: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat "$LAB/id.pub")
ssh_keys:
  ed25519_public: $(cat "$key.pub")
  ed25519_private: |
$(sed 's/^/    /' "$key")
EOF
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" > "$LAB/meta-data"
    cloud-localds "$LAB/$name.seed" "$LAB/user-data" "$LAB/meta-data"
    qemu-img create -q -f qcow2 -b "$LAB/base.qcow2" -F qcow2 "$LAB/$name.img" 6G
    # Each isolated guest reaches the others through the user network's host alias.
    net="user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:1220$i-:22"
    if (( machines > 1 )); then
        net+=",hostfwd=tcp:127.0.0.1:1700$i-:1700$i,hostfwd=tcp:127.0.0.1:1808$i-:8080"
    fi
    # Use a conservative CPU model on nested hypervisors and on TCG.
    qemu-system-x86_64 -machine q35,accel=kvm:tcg -cpu Westmere -smp 2 -m 1536 \
        -display none -serial "file:$LAB/$name.log" -boot c -no-reboot \
        -drive "if=virtio,format=qcow2,file=$LAB/$name.img" \
        -drive "if=virtio,format=raw,file=$LAB/$name.seed,readonly=on" \
        -device virtio-rng-pci -nic "$net" </dev/null &
    guests+=("$!")
done

for ((i = 1; i <= machines; i++)); do
    echo "Waiting for vm$i to boot"
    deadline=$((SECONDS + 240))
    until ssh -F "$LAB/ssh_config" "vm$i" 'test -f /var/lib/cloud/instance/boot-finished' 2>/dev/null; do
        if ! kill -0 "${guests[i-1]}" 2>/dev/null || (( SECONDS >= deadline )); then
            ssh -F "$LAB/ssh_config" "vm$i" 'cloud-init status' || true
            echo "vm$i failed to reach cloud-init completion" >&2
            # Only boot diagnostics, never user data, key material or a disk image.
            grep -iE 'Linux version|error|fail|panic|exception|cloud-init v|starting |reboot|shutdown|power down|initramfs|kernel command line' \
                "$LAB/vm$i.log" | grep -viE 'ssh|key|auth|token|password' | tail -32 >&2 || true
            exit 1
        fi
        sleep 3
    done
    ssh -F "$LAB/ssh_config" "vm$i" 'systemctl --version | head -1; python3 --version'
done

if (( machines == 1 )); then
    bash tests/operations/single.sh "$1"
else
    bash tests/operations/cluster.sh "$machines"
fi
