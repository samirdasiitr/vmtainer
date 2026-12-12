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

mkdir -p "$ROOT/build/vmm"

ARCH="$(uname -m)"
EXTRA_LIBS=()
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
    EXTRA_LIBS+=("-lfdt")
fi

echo "[build_vmm] Compiling vmtainer ($ARCH: vmm.cpp + virtio.cpp + qcow2.cpp)..."
g++ -O2 -std=c++17 -Wall -Wextra \
    -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    "$ROOT/src/vmm.cpp" \
    "$ROOT/src/virtio.cpp" \
    "$ROOT/src/qcow2.cpp" \
    -o "$ROOT/build/vmm/vmtainer" \
    -pthread "${EXTRA_LIBS[@]}"

echo "[build_vmm] Successfully built $ROOT/build/vmm/vmtainer"
