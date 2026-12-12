#!/usr/bin/env bash
# Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
#
# Launch a multi-vCPU vmtainer VM backed by raw loop devices (or dm-snapshot
# over loop devices, matching chbench) for head-to-head benchmarking against
# Cloud Hypervisor.
#
# Usage:
#   sudo VCPUS=4 MEM_MB=4096 ROOTFS=/path/to/rootfs.ext4 [DATA_IMG=/path/to/data.ext4] \
#        [DISK_MODE=loop|snapshot|raw|reflink|qcow2|qcow2-cow] [LOOP_DIRECT=on|off] [DISK_DIRECT=on|off] \
#        [DISK_QUEUES=4] [DISK_QUEUE_SIZE=256] [TAP=tap0] [MAC=52:54:00:12:34:56] \
#        [KERNEL=/path/to/bzImage_or_vmlinux] [EXTRA_CMDLINE="..."] \
#        ./scripts/launch_loop_vm.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

VMTAINER="${VMTAINER:-$ROOT/build/vmm/vmtainer}"
KERNEL="${KERNEL:-$ROOT/images/bzImage}"
INITRD="${INITRD:-none}"
VCPUS="${VCPUS:-4}"
MEM_MB="${MEM_MB:-4096}"
ROOTFS="${ROOTFS:-}"
DATA_IMG="${DATA_IMG:-}"
DISK_MODE="${DISK_MODE:-loop}"          # loop | snapshot | raw | reflink | qcow2 | qcow2-cow
LOOP_DIRECT="${LOOP_DIRECT:-on}"        # on | off (losetup --direct-io)
LOOP_SECTOR_SIZE="${LOOP_SECTOR_SIZE:-512}"
DM_CHUNK_SECTORS="${DM_CHUNK_SECTORS:-8}"
DISK_DIRECT="${DISK_DIRECT:-off}"       # on | off (vmtainer O_DIRECT)
DISK_QUEUES="${DISK_QUEUES:-$VCPUS}"
DISK_QUEUE_SIZE="${DISK_QUEUE_SIZE:-256}"
THP="${THP:-off}"                       # on | off (2M host THP)
CORE_SCHED="${CORE_SCHED:-off}"         # on | off (PR_SCHED_CORE core_scheduling=vm)
JAIL="${JAIL:-off}"                     # on | off (uid drop + NO_NEW_PRIVS + Landlock + seccomp + core_sched)
TAP="${TAP:-}"
MAC="${MAC:-52:54:00:12:34:56}"
EXTRA_CMDLINE="${EXTRA_CMDLINE:-}"
WORK_DIR="${WORK_DIR:-}"
if [[ -z "$WORK_DIR" ]]; then
    if [[ "$DISK_MODE" == "reflink" && -n "$ROOTFS" ]]; then
        WORK_DIR="$(dirname "$ROOTFS")/.vmtainer-reflink-$$"
    else
        WORK_DIR="/tmp/vmtainer-loop-$$"
    fi
fi

if [[ -z "$ROOTFS" ]]; then
    echo "Usage: ROOTFS=/path/to/rootfs.ext4 [DATA_IMG=/path/to/data.ext4] $0" >&2
    exit 1
fi
if [[ ! -x "$VMTAINER" ]]; then
    echo "ERROR: vmtainer binary not found at $VMTAINER (run scripts/build_vmm.sh)" >&2
    exit 1
fi
if [[ ! -f "$KERNEL" ]]; then
    echo "ERROR: kernel image (bzImage or ELF64 vmlinux) not found at $KERNEL" >&2
    exit 1
fi

LO_BASE=""
LO_OVL=""
LO_DATA=""
DM_NAME=""

cleanup() {
    set +e
    if [[ -n "$DM_NAME" ]]; then
        dmsetup remove "$DM_NAME" 2>/dev/null || true
    fi
    for lo in "$LO_OVL" "$LO_BASE" "$LO_DATA"; do
        [[ -n "$lo" ]] && losetup -d "$lo" 2>/dev/null || true
    done
    rm -rf "$WORK_DIR" 2>/dev/null || true
}
trap cleanup EXIT

mkdir -p "$WORK_DIR"

LO_ARGS=(--find --show --sector-size "$LOOP_SECTOR_SIZE")
if [[ "$LOOP_DIRECT" == "on" ]]; then
    LO_ARGS+=(--direct-io=on)
fi

DISK_OPT=""
[[ "$DISK_DIRECT" == "on" ]] && DISK_OPT=",direct"

ROOT_DEV=""
case "$DISK_MODE" in
    raw|qcow2)
        ROOT_DEV="$ROOTFS"
        ;;
    qcow2-cow)
        ROOT_DEV="$WORK_DIR/root-ovl.qcow2"
        qemu-img create -f qcow2 -b "$(realpath "$ROOTFS")" -F qcow2 "$ROOT_DEV" >/dev/null
        ;;
    reflink)
        ROOT_DEV="$WORK_DIR/root-reflink.ext4"
        cp --reflink=always "$ROOTFS" "$ROOT_DEV"
        ;;
    loop)
        LO_BASE="$(losetup "${LO_ARGS[@]}" "$ROOTFS")"
        ROOT_DEV="$LO_BASE"
        ;;
    snapshot)
        LO_BASE="$(losetup "${LO_ARGS[@]}" --read-only "$ROOTFS")"
        OVL_FILE="$WORK_DIR/overlay.img"
        truncate -s 4G "$OVL_FILE"
        LO_OVL="$(losetup "${LO_ARGS[@]}" "$OVL_FILE")"
        SECTORS="$(blockdev --getsz "$LO_BASE")"
        DM_NAME="vmtainer-root-$$"
        dmsetup create "$DM_NAME" --table "0 $SECTORS snapshot $LO_BASE $LO_OVL P $DM_CHUNK_SECTORS"
        ROOT_DEV="/dev/mapper/$DM_NAME"
        ;;
    *)
        echo "ERROR: invalid DISK_MODE=$DISK_MODE (expected loop|snapshot|raw|reflink|qcow2|qcow2-cow)" >&2
        exit 1
        ;;
esac

CMD=(
    "$VMTAINER" boot "$KERNEL" "$INITRD"
    --cpus "$VCPUS"
    --ram "$MEM_MB"
    --disk "${ROOT_DEV}${DISK_OPT}"
    --disk-queues "$DISK_QUEUES"
    --disk-queue-size "$DISK_QUEUE_SIZE"
)

if [[ -n "$DATA_IMG" ]]; then
    if [[ "$DISK_MODE" == "raw" || "$DISK_MODE" == "qcow2" ]]; then
        DATA_DEV="$DATA_IMG"
    elif [[ "$DISK_MODE" == "qcow2-cow" ]]; then
        DATA_DEV="$WORK_DIR/data-ovl.qcow2"
        qemu-img create -f qcow2 -b "$(realpath "$DATA_IMG")" -F qcow2 "$DATA_DEV" >/dev/null
    elif [[ "$DISK_MODE" == "reflink" ]]; then
        DATA_DEV="$WORK_DIR/data-reflink.ext4"
        cp --reflink=always "$DATA_IMG" "$DATA_DEV"
    else
        LO_DATA="$(losetup "${LO_ARGS[@]}" "$DATA_IMG")"
        DATA_DEV="$LO_DATA"
    fi
    CMD+=(--disk "${DATA_DEV}${DISK_OPT}")
fi

if [[ "$THP" == "on" ]]; then
    CMD+=(--thp)
fi
if [[ "$JAIL" == "on" ]]; then
    CMD+=(--jail)
elif [[ "$CORE_SCHED" == "on" ]]; then
    CMD+=(--core-scheduling)
fi

if [[ -n "$TAP" ]]; then
    CMD+=(--tap "$TAP" --mac "$MAC")
fi

if [[ -n "$EXTRA_CMDLINE" ]]; then
    CMD+=(--cmdline "$EXTRA_CMDLINE")
fi

echo "[launch_loop_vm] mode=$DISK_MODE vcpus=$VCPUS ram=${MEM_MB}MiB root=$ROOT_DEV data=${DATA_DEV:-none} loop_direct=$LOOP_DIRECT disk_direct=$DISK_DIRECT queues=$DISK_QUEUES"
"${CMD[@]}"
