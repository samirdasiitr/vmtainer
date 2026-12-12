#!/bin/bash

# Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
#
# PROPRIETARY AND CONFIDENTIAL.
# Unauthorized copying, reproduction, distribution, or modification of this
# file, via any medium, is strictly prohibited.
# All rights reserved.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD=$ROOT/build/kernel
SRC=$BUILD/linux
OUT=$ROOT/images
JOBS=$(nproc)

mkdir -p "$BUILD" "$OUT"

KERNEL_VERSION="${KERNEL_VERSION:-6.10}"
KERNEL_TARBALL="linux-${KERNEL_VERSION}.tar.xz"
KERNEL_URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/$KERNEL_TARBALL"

if [[ ! -d "$SRC" ]]; then
    if [[ ! -f "$BUILD/$KERNEL_TARBALL" ]]; then
        echo "[build_kernel] downloading kernel source ($KERNEL_URL)..."
        wget -q --show-progress -O "$BUILD/$KERNEL_TARBALL" "$KERNEL_URL"
    fi
    echo "[build_kernel] extracting..."
    tar -xf "$BUILD/$KERNEL_TARBALL" -C "$BUILD"
    mv "$BUILD/linux-${KERNEL_VERSION}" "$SRC"
fi

cd "$SRC"

HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]]; then
    KARCH="arm64"
else
    KARCH="x86_64"
fi

echo "[build_kernel] generating tiny config for $KARCH..."
make O="$BUILD/out" ARCH="$KARCH" tinyconfig -j$JOBS

# Enable the minimal features we need
cd "$BUILD/out"
if [[ "$KARCH" == "arm64" ]]; then
cat > "$BUILD/minimal.config" <<CONF
# Basic architecture (ARM64)
CONFIG_64BIT=y
CONFIG_ARM64=y
CONFIG_ARM64_4K_PAGES=y
CONFIG_HZ=250
CONFIG_SMP=y
CONFIG_NR_CPUS=64
CONFIG_PREEMPT_NONE=y
CONFIG_ARM_GIC=y
CONFIG_ARM_GIC_V3=y
CONFIG_ARM_ARCH_TIMER=y
CONFIG_ARM_PSCI_FW=y

# Console / serial
CONFIG_TTY=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_SERIAL_OF_PLATFORM=y
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONF
else
cat > "$BUILD/minimal.config" <<CONF
# Basic architecture (x86_64)
CONFIG_64BIT=y
CONFIG_X86_64=y
CONFIG_OUTPUT_FORMAT="elf64-x86-64"
CONFIG_ARCH_DEFCONFIG="arch/x86/configs/x86_64_defconfig"
CONFIG_GENERIC_CALIBRATE_DELAY=y
CONFIG_HZ=250
CONFIG_SMP=y
CONFIG_NR_CPUS=64
CONFIG_X86_MPPARSE=y
CONFIG_X86_X2APIC=y
CONFIG_HYPERVISOR_GUEST=y
CONFIG_PARAVIRT=y
CONFIG_PARAVIRT_SPINLOCKS=y
CONFIG_KVM_GUEST=y
CONFIG_PREEMPT_NONE=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_NO_HZ_IDLE=y

# Console / serial
CONFIG_TTY=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_SERIAL_8250_NR_UARTS=4
CONFIG_SERIAL_8250_RUNTIME_UARTS=4
CONF
fi

cat >> "$BUILD/minimal.config" <<CONF

# printk and earlycon
CONFIG_PRINTK=y
CONFIG_CONSOLE_TRANSLATIONS=y
CONFIG_VT=y
CONFIG_VT_CONSOLE=y
CONFIG_UNIX98_PTYS=y
CONFIG_DEVPTS_FS=y

# Core userspace / benchmark / systemd primitives
CONFIG_MULTIUSER=y
CONFIG_FUTEX=y
CONFIG_EPOLL=y
CONFIG_SIGNALFD=y
CONFIG_TIMERFD=y
CONFIG_EVENTFD=y
CONFIG_AIO=y
CONFIG_IO_URING=y
CONFIG_SHMEM=y
CONFIG_INOTIFY_USER=y
CONFIG_FANOTIFY=y
CONFIG_FILE_LOCKING=y
CONFIG_FHANDLE=y
CONFIG_POSIX_TIMERS=y
CONFIG_SYSVIPC=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_CPUACCT=y
CONFIG_CGROUP_SCHED=y
CONFIG_CGROUP_PIDS=y
CONFIG_MEMCG=y
CONFIG_NAMESPACES=y
CONFIG_UTS_NS=y
CONFIG_IPC_NS=y
CONFIG_PID_NS=y
CONFIG_NET_NS=y
CONFIG_PERF_EVENTS=y

# Block, initrd, virtio-blk, loop, ext4
CONFIG_BLOCK=y
CONFIG_BLK_DEV=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_BLK_DEV_LOOP=y
CONFIG_VIRTIO_BLK=y
CONFIG_EXT4_FS=y
CONFIG_EXT4_FS_POSIX_ACL=y
CONFIG_EXT4_FS_SECURITY=y
CONFIG_AUTOFS_FS=y

# devtmpfs
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y

# filesystems for initrd and runtime
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_TMPFS=y
CONFIG_TMPFS_POSIX_ACL=y
CONFIG_RAMFS=y

# ELF and scripts
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y

# No PCI (Virtio-MMIO transport)
# CONFIG_PCI is not set
# CONFIG_PCI_DOMAINS is not set

# virtio-mmio
CONFIG_VIRTIO=y
CONFIG_VIRTIO_MMIO=y
CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y

# Hugepage support (guest THP=always + host 2M EPT THP)
CONFIG_HUGETLBFS=y
CONFIG_HUGETLB_PAGE=y
CONFIG_TRANSPARENT_HUGEPAGE=y
CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS=y

# Networking for virtio-net & benchmarks
CONFIG_NET=y
CONFIG_NET_CORE=y
CONFIG_INET=y
CONFIG_PACKET=y
CONFIG_UNIX=y
CONFIG_NETDEVICES=y
CONFIG_VIRTIO_NET=y
CONFIG_NETFILTER=y
CONFIG_IP_PNP=y

# FUSE / virtiofs
CONFIG_FUSE_FS=y
CONFIG_VIRTIO_FS=y
CONFIG_9P_FS=y
CONFIG_9P_FS_POSIX_ACL=y

# Keep it monolithic
CONFIG_MODULES=n

# Power / reset (MP tables, no PCI/ACPI needed for Virtio-MMIO)
CONFIG_ACPI=n
CONFIG_REBOOT=y
CONFIG_POWER_RESET=y
CONF

# Apply the fragment to the tiny config
# First create a base .config from the fragment, then run oldconfig
cp "$BUILD/minimal.config" .config
make ARCH="$KARCH" olddefconfig

echo "[build_kernel] building kernel ($KARCH) with $JOBS jobs..."
make ARCH="$KARCH" -j$JOBS

if [[ "$KARCH" == "arm64" ]]; then
    cp arch/arm64/boot/Image "$OUT/Image"
    cp arch/arm64/boot/Image "$OUT/bzImage"
    cp arch/arm64/boot/Image "$OUT/vmlinuz"
else
    cp arch/x86/boot/bzImage "$OUT/bzImage"
    cp arch/x86/boot/bzImage "$OUT/vmlinuz"
fi
cp vmlinux "$OUT/vmlinux" 2>/dev/null || true

echo "[build_kernel] done: $OUT/vmlinuz ($OUT/bzImage) and $OUT/vmlinux"
