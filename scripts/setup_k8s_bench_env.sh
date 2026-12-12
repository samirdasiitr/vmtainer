#!/usr/bin/env bash
# Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
#
# All-in-one bootstrap script for a fresh Ubuntu/Debian KVM host:
#   1) Installs host build & runtime dependencies (apt)
#   2) Clones vmtainer source code (or uses the current checkout)
#   3) Compiles vmtainer (with io_uring, ELF64 vmlinux + bzImage/vmlinuz, --thp, --jail)
#   4) Downloads Linux kernel source and builds images/vmlinuz (bzImage) + images/vmlinux
#      with CONFIG_PCI disabled, CONFIG_ACPI disabled, Virtio-MMIO + THP=always enabled
#   5) Downloads Go + Kubernetes source and builds images/k8s-root.ext4 + images/k8s-work.ext4
#
# Usage:
#   sudo ./setup_k8s_bench_env.sh [options]
#
# Example (brand-new host):
#   curl -fsSL https://raw.githubusercontent.com/samirdasiitr/vmtainer/main/scripts/setup_k8s_bench_env.sh -o setup_k8s_bench_env.sh
#   chmod +x setup_k8s_bench_env.sh
#   sudo ./setup_k8s_bench_env.sh --work-dir /mnt/xfs/vmtainer-bench

set -euo pipefail

VMTAINER_REPO="${VMTAINER_REPO:-https://github.com/samirdasiitr/vmtainer.git}"
VMTAINER_BRANCH="${VMTAINER_BRANCH:-main}"
WORK_DIR="${WORK_DIR:-}"
KERNEL_VERSION="${KERNEL_VERSION:-6.10}"
UBUNTU_RELEASE="${UBUNTU_RELEASE:-noble}"
GO_VERSION="${GO_VERSION:-1.24.2}"
K8S_REF="${K8S_REF:-v1.32.2}"
ROOT_SIZE="${ROOT_SIZE:-6G}"
WORK_SIZE="${WORK_SIZE:-30G}"
GO_DIR="${GO_DIR:-}"
K8S_DIR="${K8S_DIR:-}"
BASE_ROOTFS="${BASE_ROOTFS:-}"

SKIP_APT_HOST=0
SKIP_KERNEL=0
SKIP_DISKS=0
ROOT_ONLY=0
FORCE_DISKS=0

usage() {
    cat <<EOF
Usage: sudo $0 [options]

  --work-dir <dir>        Target directory for vmtainer repo & images (default: current repo or ./vmtainer)
  --repo <url>            Git URL for vmtainer (default: https://github.com/samirdasiitr/vmtainer.git)
  --branch <name>         Git branch/tag (default: main)
  --kernel-version <ver>  Linux 6.x kernel version from cdn.kernel.org (default: 6.10)
  --release <codename>    Ubuntu release for k8s-root.ext4: noble|jammy (default: noble)
  --root-size <size>      k8s-root.ext4 size (default: 6G)
  --work-size <size>      k8s-work.ext4 size (default: 30G)
  --go-version <ver>      Go version to download into k8s-work.ext4 (default: 1.24.2)
  --go-dir <dir>          Reuse existing local Go toolchain (e.g. /usr/local/go)
  --k8s-ref <tag>         Kubernetes git tag to clone into k8s-work.ext4 (default: v1.32.2)
  --k8s-dir <dir>         Reuse existing local Kubernetes source tree
  --base-rootfs <path>    Clone an existing Ubuntu ext4 rootfs instead of debootstrap
  --root-only             Build k8s-root.ext4 only (skip k8s-work.ext4)
  --force-disks           Overwrite existing k8s-root.ext4 / k8s-work.ext4
  --skip-apt-host         Skip installing host build packages via apt-get
  --skip-kernel           Skip downloading/building the Linux kernel
  --skip-disks            Skip building k8s-root.ext4 / k8s-work.ext4
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --work-dir)       WORK_DIR="$2"; shift 2 ;;
        --repo)           VMTAINER_REPO="$2"; shift 2 ;;
        --branch)         VMTAINER_BRANCH="$2"; shift 2 ;;
        --kernel-version) KERNEL_VERSION="$2"; shift 2 ;;
        --release)        UBUNTU_RELEASE="$2"; shift 2 ;;
        --root-size)      ROOT_SIZE="$2"; shift 2 ;;
        --work-size)      WORK_SIZE="$2"; shift 2 ;;
        --go-version)     GO_VERSION="$2"; shift 2 ;;
        --go-dir)         GO_DIR="$2"; shift 2 ;;
        --k8s-ref)        K8S_REF="$2"; shift 2 ;;
        --k8s-dir)        K8S_DIR="$2"; shift 2 ;;
        --base-rootfs)    BASE_ROOTFS="$2"; shift 2 ;;
        --root-only)      ROOT_ONLY=1; shift ;;
        --force-disks)    FORCE_DISKS=1; shift ;;
        --skip-apt-host)  SKIP_APT_HOST=1; shift ;;
        --skip-kernel)    SKIP_KERNEL=1; shift ;;
        --skip-disks)     SKIP_DISKS=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                echo "ERROR: unknown argument: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: $0 must be run as root (sudo)." >&2
    exit 1
fi

# 1. Install host build & benchmark packages
if [[ "$SKIP_APT_HOST" -ne 1 ]]; then
    echo "================================================================"
    echo "[1/5] Installing host build and runtime packages..."
    echo "================================================================"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        build-essential g++ make bc bison flex libelf-dev libssl-dev \
        git curl wget xz-utils zstd cpio kmod \
        debootstrap e2fsprogs util-linux dmsetup numactl
fi

# 2. Locate or clone vmtainer source repository
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -z "$WORK_DIR" ]]; then
    if [[ -f "$SCRIPT_DIR/../src/vmm.cpp" ]]; then
        WORK_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
    else
        WORK_DIR="$(pwd)/vmtainer"
    fi
fi

echo "================================================================"
echo "[2/5] Preparing vmtainer source at $WORK_DIR..."
echo "================================================================"
if [[ -f "$WORK_DIR/src/vmm.cpp" ]]; then
    echo "[setup] Using existing vmtainer checkout at $WORK_DIR"
else
    mkdir -p "$(dirname "$WORK_DIR")"
    git clone --branch "$VMTAINER_BRANCH" "$VMTAINER_REPO" "$WORK_DIR"
fi

# 3. Build vmtainer VMM binary (io_uring + ELF64 vmlinux + bzImage + --thp + --jail)
echo "================================================================"
echo "[3/5] Building vmtainer VMM binary..."
echo "================================================================"
bash "$WORK_DIR/scripts/build_vmm.sh"

# 4. Download Linux kernel source and build PCI-disabled vmlinuz + vmlinux
if [[ "$SKIP_KERNEL" -ne 1 ]]; then
    echo "================================================================"
    echo "[4/5] Downloading Linux ${KERNEL_VERSION} and building PCI-disabled vmlinuz/vmlinux..."
    echo "================================================================"
    KERNEL_VERSION="$KERNEL_VERSION" bash "$WORK_DIR/scripts/build_kernel.sh"
    echo "[setup] Verifying PCI is disabled and Virtio-MMIO + THP=always are enabled:"
    grep -E '^(# CONFIG_PCI is not set|CONFIG_ACPI=|# CONFIG_ACPI is not set|CONFIG_VIRTIO_MMIO=|CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=|CONFIG_VIRTIO_BLK=|CONFIG_TRANSPARENT_HUGEPAGE)' \
        "$WORK_DIR/build/kernel/out/.config" || true
fi

# 5. Build k8s-root.ext4 and k8s-work.ext4
if [[ "$SKIP_DISKS" -ne 1 ]]; then
    echo "================================================================"
    echo "[5/5] Creating k8s-root.ext4 and k8s-work.ext4..."
    echo "================================================================"
    DISK_CMD=(
        bash "$WORK_DIR/scripts/create_k8s_disks.sh"
        --out-dir "$WORK_DIR/images"
        --release "$UBUNTU_RELEASE"
        --root-size "$ROOT_SIZE"
        --work-size "$WORK_SIZE"
        --go-version "$GO_VERSION"
        --k8s-ref "$K8S_REF"
    )
    [[ -n "$GO_DIR" ]]      && DISK_CMD+=(--go-dir "$GO_DIR")
    [[ -n "$K8S_DIR" ]]     && DISK_CMD+=(--k8s-dir "$K8S_DIR")
    [[ -n "$BASE_ROOTFS" ]] && DISK_CMD+=(--base-rootfs "$BASE_ROOTFS")
    [[ "$ROOT_ONLY" -eq 1 ]]   && DISK_CMD+=(--root-only)
    [[ "$FORCE_DISKS" -eq 1 ]] && DISK_CMD+=(--force)
    "${DISK_CMD[@]}"
fi

echo ""
echo "================================================================"
echo "[setup_k8s_bench_env] All artifacts ready under $WORK_DIR"
echo "================================================================"
ls -lh "$WORK_DIR/build/vmm/vmtainer" "$WORK_DIR/images/" 2>/dev/null || true
echo ""
echo "Run with THP + Jail + Reflink CoW (requires XFS with reflink=1 or Btrfs):"
echo "  cp --reflink=always $WORK_DIR/images/k8s-root.ext4 $WORK_DIR/images/vm0-root.ext4"
echo "  cp --reflink=always $WORK_DIR/images/k8s-work.ext4 $WORK_DIR/images/vm0-work.ext4"
echo "  sudo $WORK_DIR/build/vmm/vmtainer boot $WORK_DIR/images/vmlinuz none \\"
echo "    --cpus 2 --ram 8192 --thp --jail \\"
echo "    --disk $WORK_DIR/images/vm0-root.ext4,direct \\"
echo "    --disk $WORK_DIR/images/vm0-work.ext4,direct \\"
echo "    --disk-queues 2 --disk-queue-size 256 \\"
echo "    --cmdline \"root=/dev/vda rw rootfstype=ext4 init=/usr/local/bin/k8s-bench-init.sh\""
echo ""
echo "Or via the launcher helper (auto-creates & cleans up reflink clones):"
echo "  sudo DISK_MODE=reflink DISK_DIRECT=on THP=on JAIL=on VCPUS=2 MEM_MB=8192 \\"
echo "    KERNEL=$WORK_DIR/images/vmlinuz \\"
echo "    ROOTFS=$WORK_DIR/images/k8s-root.ext4 \\"
echo "    DATA_IMG=$WORK_DIR/images/k8s-work.ext4 \\"
echo "    EXTRA_CMDLINE=\"root=/dev/vda rw rootfstype=ext4 init=/usr/local/bin/k8s-bench-init.sh\" \\"
echo "    $WORK_DIR/scripts/launch_loop_vm.sh"
