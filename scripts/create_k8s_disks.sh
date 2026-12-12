#!/usr/bin/env bash
# Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
#
# Reproducible builder for vmtainer ext4 benchmark disks:
#   1) k8s-root.ext4  - Ubuntu rootfs with gcc, libc6-dev, time, fio, sysbench,
#                       iperf3, iproute2, util-linux, procps, plus:
#                       - /usr/local/bin/k8s-bench-init.sh (automated k8s compile)
#                       - /usr/local/bin/shell-init.sh     (interactive shell)
#   2) k8s-work.ext4  - Data disk containing /go (Go toolchain) and /kubernetes
#                       (vendored Kubernetes source tree) mounted at /work.
#
# Usage:
#   sudo ./scripts/create_k8s_disks.sh [options]
#
# Examples:
#   # Build both disks from scratch (debootstrap Ubuntu 24.04 + download Go + clone k8s):
#   sudo ./scripts/create_k8s_disks.sh --out-dir ./images
#
#   # Reuse existing local Go (/usr/local/go) and Kubernetes (/root/kubernetes):
#   sudo ./scripts/create_k8s_disks.sh --out-dir ./images \
#        --go-dir /usr/local/go --k8s-dir /root/kubernetes
#
#   # Reuse an existing Ubuntu ext4 rootfs instead of running debootstrap:
#   sudo ./scripts/create_k8s_disks.sh --out-dir ./images \
#        --base-rootfs /path/to/ubuntu-rootfs.ext4
#
#   # Build only one disk:
#   sudo ./scripts/create_k8s_disks.sh --root-only --out-dir ./images
#   sudo ./scripts/create_k8s_disks.sh --work-only --out-dir ./images --go-dir /usr/local/go --k8s-dir /root/kubernetes

set -euo pipefail

OUT_DIR="${OUT_DIR:-./images}"
ROOT_IMG_NAME="${ROOT_IMG_NAME:-k8s-root.ext4}"
WORK_IMG_NAME="${WORK_IMG_NAME:-k8s-work.ext4}"
ROOT_SIZE="${ROOT_SIZE:-6G}"
WORK_SIZE="${WORK_SIZE:-30G}"

UBUNTU_RELEASE="${UBUNTU_RELEASE:-noble}"       # noble (24.04) or jammy (22.04)
UBUNTU_MIRROR="${UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu}"
BASE_ROOTFS="${BASE_ROOTFS:-}"                  # Optional existing .ext4 to clone/extend
SKIP_APT="${SKIP_APT:-0}"                       # 1 = skip apt-get inside --base-rootfs

GO_DIR="${GO_DIR:-}"                            # Existing Go install dir (e.g. /usr/local/go)
GO_VERSION="${GO_VERSION:-1.24.2}"              # Used if GO_DIR not provided
K8S_DIR="${K8S_DIR:-}"                          # Existing Kubernetes checkout (e.g. /root/kubernetes)
K8S_REPO="${K8S_REPO:-https://github.com/kubernetes/kubernetes.git}"
K8S_REF="${K8S_REF:-v1.32.2}"                   # Tag/branch if K8S_DIR not provided
KEEP_GIT="${KEEP_GIT:-0}"                       # 1 = keep .git inside k8s-work.ext4

BUILD_ROOT=1
BUILD_WORK=1
FORCE=0

usage() {
    cat <<EOF
Usage: sudo $0 [options]

Output options:
  --out-dir <dir>         Output directory for ext4 images (default: ./images)
  --root-name <file>      Root image filename (default: k8s-root.ext4)
  --work-name <file>      Work image filename (default: k8s-work.ext4)
  --root-size <size>      Root ext4 size (default: 6G)
  --work-size <size>      Work ext4 size (default: 30G)
  --root-only             Build only the root ext4 image
  --work-only             Build only the work ext4 image
  --force                 Overwrite existing output images

Rootfs options:
  --release <codename>    Ubuntu release for debootstrap: noble|jammy (default: noble)
  --mirror <url>          Ubuntu APT mirror (default: http://archive.ubuntu.com/ubuntu)
  --base-rootfs <path>    Clone & extend an existing ext4 rootfs instead of debootstrap
  --skip-apt              Skip apt-get install when using --base-rootfs (offline mode)

Work disk options (Go + Kubernetes):
  --go-dir <dir>          Copy Go toolchain from local dir (auto-detects /usr/local/go if unset and --go-version not given)
  --go-version <ver>      Download official Go <ver> linux-amd64 tarball (default: 1.24.2)
  --k8s-dir <dir>         Copy Kubernetes source from local dir (must include vendor/)
  --k8s-repo <url>        Git URL to clone if --k8s-dir not given (default: upstream k8s)
  --k8s-ref <tag|branch>  Git ref to clone (default: v1.32.2)
  --keep-git              Keep .git directory when copying/cloning Kubernetes

  -h, --help              Show this help
EOF
}

GO_VERSION_EXPLICIT=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)      OUT_DIR="$2"; shift 2 ;;
        --root-name)    ROOT_IMG_NAME="$2"; shift 2 ;;
        --work-name)    WORK_IMG_NAME="$2"; shift 2 ;;
        --root-size)    ROOT_SIZE="$2"; shift 2 ;;
        --work-size)    WORK_SIZE="$2"; shift 2 ;;
        --root-only)    BUILD_ROOT=1; BUILD_WORK=0; shift ;;
        --work-only)    BUILD_ROOT=0; BUILD_WORK=1; shift ;;
        --force)        FORCE=1; shift ;;
        --release)      UBUNTU_RELEASE="$2"; shift 2 ;;
        --mirror)       UBUNTU_MIRROR="$2"; shift 2 ;;
        --base-rootfs)  BASE_ROOTFS="$2"; shift 2 ;;
        --skip-apt)     SKIP_APT=1; shift ;;
        --go-dir)       GO_DIR="$2"; shift 2 ;;
        --go-version)   GO_VERSION="$2"; GO_VERSION_EXPLICIT=1; shift 2 ;;
        --k8s-dir)      K8S_DIR="$2"; shift 2 ;;
        --k8s-repo)     K8S_REPO="$2"; shift 2 ;;
        --k8s-ref)      K8S_REF="$2"; shift 2 ;;
        --keep-git)     KEEP_GIT=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *)              echo "ERROR: unknown argument: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: $0 must be run as root (needed for mount/chroot/debootstrap). Run with sudo." >&2
    exit 1
fi

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "ERROR: required host tool '$1' not found. $2" >&2
        exit 1
    fi
}

require_cmd mkfs.ext4 "Install e2fsprogs."
require_cmd e2fsck    "Install e2fsprogs."
require_cmd mount     "Install util-linux."
require_cmd truncate  "Install coreutils."

if [[ "$BUILD_ROOT" -eq 1 && -z "$BASE_ROOTFS" ]]; then
    require_cmd debootstrap "Install debootstrap (sudo apt-get install -y debootstrap) or pass --base-rootfs <img.ext4>."
fi
if [[ "$BUILD_ROOT" -eq 1 && -n "$BASE_ROOTFS" ]]; then
    require_cmd resize2fs "Install e2fsprogs."
    if [[ ! -f "$BASE_ROOTFS" ]]; then
        echo "ERROR: --base-rootfs file not found: $BASE_ROOTFS" >&2
        exit 1
    fi
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
ROOT_IMG="$OUT_DIR/$ROOT_IMG_NAME"
WORK_IMG="$OUT_DIR/$WORK_IMG_NAME"

if [[ "$BUILD_ROOT" -eq 1 && -e "$ROOT_IMG" && "$FORCE" -ne 1 ]]; then
    echo "ERROR: $ROOT_IMG already exists (pass --force to overwrite)." >&2
    exit 1
fi
if [[ "$BUILD_WORK" -eq 1 && -e "$WORK_IMG" && "$FORCE" -ne 1 ]]; then
    echo "ERROR: $WORK_IMG already exists (pass --force to overwrite)." >&2
    exit 1
fi

STAGE_DIR="$(mktemp -d "$OUT_DIR/.vmtainer-mkdisks.XXXXXX")"
MNT_ROOT="$STAGE_DIR/mnt-root"
MNT_WORK="$STAGE_DIR/mnt-work"
TMP_ROOT="$STAGE_DIR/$ROOT_IMG_NAME"
TMP_WORK="$STAGE_DIR/$WORK_IMG_NAME"

umount_if_mounted() {
    local target="$1"
    if mountpoint -q "$target" 2>/dev/null; then
        umount "$target" 2>/dev/null || umount -l "$target" 2>/dev/null || true
    fi
}

cleanup() {
    set +e
    umount_if_mounted "$MNT_ROOT/dev/pts"
    umount_if_mounted "$MNT_ROOT/dev"
    umount_if_mounted "$MNT_ROOT/proc"
    umount_if_mounted "$MNT_ROOT/sys"
    umount_if_mounted "$MNT_ROOT"
    umount_if_mounted "$MNT_WORK"
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

install_guest_init_scripts() {
    local root_dir="$1"
    mkdir -p "$root_dir/usr/local/bin" "$root_dir/work" "$root_dir/tmp" "$root_dir/proc" "$root_dir/sys" "$root_dir/dev"

    cat > "$root_dir/usr/local/bin/k8s-bench-init.sh" <<'EOF'
#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /work
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
mount -t ext4 -o noatime /dev/vdb /work

# Determine concurrency: honor k8s_procs=N on kernel cmdline, else nproc
PROCS="$(nproc)"
for tok in $(cat /proc/cmdline); do
    case "$tok" in
        k8s_procs=*) PROCS="${tok#k8s_procs=}" ;;
    esac
done

echo "=== GUEST ENV ==="
echo "KERNEL=$(uname -r) NPROC=$(nproc) PROCS=${PROCS} MEM_MB=$(free -m | awk '/Mem:/{print $2}')"
echo "CLOCKSOURCE=$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null || echo unknown)"
echo "CLOCKEVENT0=$(cat /sys/devices/system/clockevents/clockevent0/current_device 2>/dev/null || true)"
lsblk -o NAME,SIZE,RO,RQ-SIZE,SCHED 2>/dev/null || true
echo "VDA_MQ=$(ls -d /sys/block/vda/mq/* 2>/dev/null | wc -l) VDB_MQ=$(ls -d /sys/block/vdb/mq/* 2>/dev/null | wc -l)"
/work/go/bin/go version
gcc --version | head -n 1

cd /work/kubernetes
rm -rf /work/go-build /work/tmp
mkdir -p /work/go-build /work/tmp
export GOROOT=/work/go
export GOCACHE=/work/go-build
export TMPDIR=/work/tmp
export HOME=/work
export GOMAXPROCS="$PROCS"
export GOFLAGS=-mod=vendor
export GOPROXY=off
export GOSUMDB=off

echo "=== K8S_BUILD_START $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
T0=$(date +%s.%N)
/usr/bin/time -v -o /work/k8s-time.txt /work/go/bin/go build -p "$PROCS" ./... >/work/k8s.stdout.txt 2>/work/k8s.stderr.txt
RC=$?
T1=$(date +%s.%N)
echo "=== K8S_BUILD_END rc=$RC wall=$(awk "BEGIN{printf \"%.2f\", $T1-$T0}")s ==="
echo "=== TIME_V_OUTPUT ==="
cat /work/k8s-time.txt
echo "=== STDERR_TAIL ==="
tail -n 20 /work/k8s.stderr.txt || true
echo "=== VMSTAT ==="
cat /proc/vmstat | grep -E '^(pgfault|pgmajfault|pgpgin|pgpgout) ' || true
echo "=== PROC_STAT ==="
grep '^cpu' /proc/stat
echo "=== INTERRUPTS ==="
cat /proc/interrupts
echo "=== BENCH_COMPLETE ==="
sync
umount /work || true
sync
if grep -q acpi=off /proc/cmdline; then reboot -f; else poweroff -f; fi
EOF
    chmod 0755 "$root_dir/usr/local/bin/k8s-bench-init.sh"

    cat > "$root_dir/usr/local/bin/shell-init.sh" <<'EOF'
#!/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /work
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
if [ -b /dev/vdb ]; then
    mount -t ext4 -o noatime /dev/vdb /work 2>/dev/null || true
fi
export HOME=/root
export TERM=xterm-256color
echo "vmtainer guest shell: kernel=$(uname -r) cpus=$(nproc) ram=$(free -m | awk '/Mem:/{print $2}')MiB"
exec /bin/bash -i
EOF
    chmod 0755 "$root_dir/usr/local/bin/shell-init.sh"
}

build_root_disk() {
    echo "================================================================"
    echo "[create_k8s_disks] Building root disk: $ROOT_IMG ($ROOT_SIZE)"
    echo "================================================================"
    mkdir -p "$MNT_ROOT"

    if [[ -n "$BASE_ROOTFS" ]]; then
        echo "[root] Cloning base rootfs $BASE_ROOTFS..."
        cp --sparse=always "$BASE_ROOTFS" "$TMP_ROOT"
        local cur_sz req_sz
        cur_sz="$(stat -c %s "$TMP_ROOT")"
        req_sz="$(numfmt --from=iec "$ROOT_SIZE")"
        if (( req_sz > cur_sz )); then
            truncate -s "$ROOT_SIZE" "$TMP_ROOT"
            e2fsck -fy "$TMP_ROOT" || true
            resize2fs "$TMP_ROOT"
        fi
    else
        echo "[root] Creating empty ext4 image ($ROOT_SIZE)..."
        truncate -s "$ROOT_SIZE" "$TMP_ROOT"
        mkfs.ext4 -F -L k8s-root -q "$TMP_ROOT"
    fi

    mount -o loop "$TMP_ROOT" "$MNT_ROOT"

    if [[ -z "$BASE_ROOTFS" ]]; then
        echo "[root] Bootstrapping Ubuntu $UBUNTU_RELEASE from $UBUNTU_MIRROR..."
        debootstrap --arch=amd64 --variant=minbase \
            --include=bash,coreutils,util-linux,procps,iproute2,ca-certificates,systemd-sysv \
            "$UBUNTU_RELEASE" "$MNT_ROOT" "$UBUNTU_MIRROR"

        cat > "$MNT_ROOT/etc/apt/sources.list" <<EOF
deb $UBUNTU_MIRROR $UBUNTU_RELEASE main universe
deb $UBUNTU_MIRROR ${UBUNTU_RELEASE}-updates main universe
deb $UBUNTU_MIRROR ${UBUNTU_RELEASE}-security main universe
EOF
        echo "vmtainer-bench" > "$MNT_ROOT/etc/hostname"
        cat > "$MNT_ROOT/etc/hosts" <<EOF
127.0.0.1 localhost vmtainer-bench
EOF
        cat > "$MNT_ROOT/etc/fstab" <<EOF
/dev/vda / ext4 errors=remount-ro 0 1
EOF
    fi

    if [[ "$SKIP_APT" -ne 1 ]]; then
        echo "[root] Installing compiler & benchmark packages in chroot..."
        mount --bind /dev     "$MNT_ROOT/dev"
        mount --bind /dev/pts "$MNT_ROOT/dev/pts"
        mount --bind /proc    "$MNT_ROOT/proc"
        mount --bind /sys     "$MNT_ROOT/sys"

        local had_resolv=0
        if [[ -e "$MNT_ROOT/etc/resolv.conf" ]]; then
            cp -a "$MNT_ROOT/etc/resolv.conf" "$STAGE_DIR/resolv.conf.bak" || true
            had_resolv=1
        fi
        cp /etc/resolv.conf "$MNT_ROOT/etc/resolv.conf" 2>/dev/null || true

        DEBIAN_FRONTEND=noninteractive chroot "$MNT_ROOT" /bin/bash -euc '
            apt-get update -qq
            apt-get install -y -qq --no-install-recommends \
                gcc libc6-dev make time fio sysbench iperf3 iproute2 \
                procps util-linux gawk findutils grep sed tar gzip
            apt-get clean
            rm -rf /var/lib/apt/lists/*
        '

        if [[ "$had_resolv" -eq 1 && -e "$STAGE_DIR/resolv.conf.bak" ]]; then
            mv "$STAGE_DIR/resolv.conf.bak" "$MNT_ROOT/etc/resolv.conf"
        fi

        umount_if_mounted "$MNT_ROOT/dev/pts"
        umount_if_mounted "$MNT_ROOT/dev"
        umount_if_mounted "$MNT_ROOT/proc"
        umount_if_mounted "$MNT_ROOT/sys"
    fi

    echo "[root] Installing guest benchmark init scripts..."
    install_guest_init_scripts "$MNT_ROOT"

    sync
    umount "$MNT_ROOT"
    e2fsck -fy "$TMP_ROOT" >/dev/null 2>&1 || true

    mv -f "$TMP_ROOT" "$ROOT_IMG"
    chmod 0644 "$ROOT_IMG"
    echo "[root] Built $ROOT_IMG ($(du -h "$ROOT_IMG" | awk '{print $1}') on disk, $(ls -lh "$ROOT_IMG" | awk '{print $5}') virtual)"
}

build_work_disk() {
    echo "================================================================"
    echo "[create_k8s_disks] Building work disk: $WORK_IMG ($WORK_SIZE)"
    echo "================================================================"
    mkdir -p "$MNT_WORK"

    truncate -s "$WORK_SIZE" "$TMP_WORK"
    mkfs.ext4 -F -L k8s-work -q "$TMP_WORK"
    mount -o loop "$TMP_WORK" "$MNT_WORK"

    # 1) Populate /go
    if [[ -z "$GO_DIR" && "$GO_VERSION_EXPLICIT" -eq 0 && -x /usr/local/go/bin/go ]]; then
        GO_DIR="/usr/local/go"
        echo "[work] Auto-detected local Go toolchain at $GO_DIR"
    fi

    if [[ -n "$GO_DIR" ]]; then
        if [[ ! -x "$GO_DIR/bin/go" ]]; then
            echo "ERROR: --go-dir $GO_DIR does not contain bin/go" >&2
            exit 1
        fi
        echo "[work] Copying Go toolchain from $GO_DIR..."
        cp -a "$GO_DIR" "$MNT_WORK/go"
    else
        require_cmd curl "Install curl or pass --go-dir /usr/local/go."
        local go_tgz="$STAGE_DIR/go${GO_VERSION}.linux-amd64.tar.gz"
        local go_url="https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
        echo "[work] Downloading Go ${GO_VERSION} from ${go_url}..."
        curl -fL --retry 3 -o "$go_tgz" "$go_url"
        tar -C "$MNT_WORK" -xzf "$go_tgz"
    fi
    echo "[work] Go version: $("$MNT_WORK/go/bin/go" version)"

    # 2) Populate /kubernetes
    if [[ -z "$K8S_DIR" && -d /root/kubernetes/vendor ]]; then
        K8S_DIR="/root/kubernetes"
        echo "[work] Auto-detected local Kubernetes tree at $K8S_DIR"
    fi

    if [[ -n "$K8S_DIR" ]]; then
        if [[ ! -f "$K8S_DIR/go.mod" ]]; then
            echo "ERROR: --k8s-dir $K8S_DIR does not look like a Kubernetes source tree (missing go.mod)" >&2
            exit 1
        fi
        echo "[work] Copying Kubernetes source tree from $K8S_DIR..."
        mkdir -p "$MNT_WORK/kubernetes"
        if [[ "$KEEP_GIT" -eq 1 ]]; then
            cp -a "$K8S_DIR/." "$MNT_WORK/kubernetes/"
        else
            tar -C "$K8S_DIR" --exclude='./.git' --exclude='./_output' -cf - . | tar -C "$MNT_WORK/kubernetes" -xf -
        fi
    else
        require_cmd git "Install git or pass --k8s-dir /path/to/kubernetes."
        echo "[work] Cloning Kubernetes ($K8S_REF) from $K8S_REPO..."
        git clone --depth 1 --branch "$K8S_REF" "$K8S_REPO" "$MNT_WORK/kubernetes"
        if [[ "$KEEP_GIT" -ne 1 ]]; then
            rm -rf "$MNT_WORK/kubernetes/.git"
        fi
    fi

    if [[ ! -d "$MNT_WORK/kubernetes/vendor" ]]; then
        echo "WARNING: $MNT_WORK/kubernetes/vendor not found; offline '-mod=vendor' builds require vendor/." >&2
    fi

    mkdir -p "$MNT_WORK/go-build" "$MNT_WORK/tmp"

    echo "[work] Disk usage inside k8s-work.ext4:"
    df -h "$MNT_WORK"

    sync
    umount "$MNT_WORK"
    e2fsck -fy "$TMP_WORK" >/dev/null 2>&1 || true

    mv -f "$TMP_WORK" "$WORK_IMG"
    chmod 0644 "$WORK_IMG"
    echo "[work] Built $WORK_IMG ($(du -h "$WORK_IMG" | awk '{print $1}') on disk, $(ls -lh "$WORK_IMG" | awk '{print $5}') virtual)"
}

if [[ "$BUILD_ROOT" -eq 1 ]]; then
    build_root_disk
fi
if [[ "$BUILD_WORK" -eq 1 ]]; then
    build_work_disk
fi

echo ""
echo "================================================================"
echo "[create_k8s_disks] Done!"
echo "================================================================"
[[ "$BUILD_ROOT" -eq 1 ]] && sha256sum "$ROOT_IMG"
[[ "$BUILD_WORK" -eq 1 ]] && sha256sum "$WORK_IMG"
echo ""
echo "Example launch with host vmlinux (or bzImage) + THP + jail:"
echo "  LO_ROOT=\$(sudo losetup --find --show --direct-io=on $ROOT_IMG)"
echo "  LO_WORK=\$(sudo losetup --find --show --direct-io=on $WORK_IMG)"
echo "  sudo ./vmtainer boot /path/to/vmlinux none \\"
echo "    --cpus 2 --ram 8192 --thp --jail \\"
echo "    --disk \"\$LO_ROOT\" --disk \"\$LO_WORK\" \\"
echo "    --disk-queues 2 --disk-queue-size 256 \\"
echo "    --cmdline \"root=/dev/vda rw rootfstype=ext4 init=/usr/local/bin/k8s-bench-init.sh\""
echo "  sudo losetup -d \"\$LO_ROOT\" \"\$LO_WORK\""
