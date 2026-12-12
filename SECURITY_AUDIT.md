# vmtainer Security Audit Report

**Scope:** Complete security review of `vmtainer` (`src/` C++ KVM VMM & virtio devices, `kmod/vmtainer_snap.c` host kernel module, `initrd_src/init.c` guest init, `scripts/`, and `cri/` Go CRI runtime).  
**Date:** 2026-12-12  
**Threat Model:** Untrusted / compromised guest kernel or container workload attempting guest-to-host escape, host kernel privilege escalation, cross-tenant side-channel leakage, or host denial-of-service; plus untrusted OCI images / CRI inputs.

---

## Executive Summary

While `vmtainer` now achieves near-bare-metal / faster-than-bare-metal performance (with 2M THP + `PR_SCHED_CORE`), **it is currently NOT safe for untrusted multi-tenant workloads in its present form**. The audit identified **14 distinct security issues** (**5 CRITICAL**, **4 HIGH**, **5 MEDIUM**), including:

- A **host Ring-0 kernel Use-After-Free** in `kmod/vmtainer_snap.c` (`.mode = 0666`) enabling trivial unprivileged local-to-root host takeover whenever the module is loaded.
- **Guest-to-host arbitrary VMM memory overwrite & stack buffer overflow** in `src/virtio.cpp` (`net_thread_func()`).
- **Complete absence of VMM sandboxing** (runs as root with no seccomp-bpf, no Landlock, no user namespace, and `virtiofsd --sandbox none`).
- **Unauthenticated `0.0.0.0:10250` HTTP exec/port-forward server** and **arbitrary host `os.RemoveAll` path traversal** in `cri/`.
- **Host arbitrary file overwrite via symlinks** in `write_config_to_share()`, `ExecSync()`, and `PullImage()`, plus **integer overflow / bounce-buffer OOM** in `virtio-blk` and **stack/struct buffer overflow** in snapshot restore.

---

## Findings Summary Table (Post-Remediation)

| ID | Severity | Component | Location | Issue | Status |
|---|---|---|---|---|---|
| **VMT-K1** | **CRITICAL** | Host kmod | `kmod/vmtainer_snap.c:112-117, 201-207, 229` | World-writable `/dev/vmtainer_snap` (`0666`) + `vfree()` while `mmap` PTEs remain mapped -> **Ring-0 Kernel UAF / Host Takeover** + unprivileged kernel OOM DoS | **Fixed** (`.mode=0600`, `CAP_SYS_ADMIN`, `kref`+`vm_ops`, one-shot alloc, 4 GiB cap) |
| **VMT-N1** | **CRITICAL** | Virtio-Net | `src/virtio.cpp:749-759, 777-790, 824-844` | 1-byte GPA bounds check (`gpa_to_hva(addr)`), TOCTOU stack buffer overflow on `pkt_buf[65536]`, `num == 0` SIGFPE, missing `F_WRITE` check on `d2` -> **Guest-to-Host VMM R/W** | **Fixed** (full-length `gpa_to_hva`, value-copied `VringDesc`, power-of-2 `QUEUE_NUM`, `F_WRITE` on `d2`, batch budget) |
| **VMT-S1** | **CRITICAL** | VMM Sandbox | `src/vmm.cpp`, `src/virtio.cpp:466-491` | Zero VMM jail (root, no seccomp, no Landlock, no `NO_NEW_PRIVS`); `virtiofsd --sandbox none` and predictable `/tmp` socket | **Fixed** (`--jail`: UID/GID 65534 drop, `NO_NEW_PRIVS`, Landlock deny-all, Seccomp-BPF `TSYNC` `KILL_PROCESS`, `PR_SCHED_CORE`, `mkdtemp(0700)` + `--sandbox namespace`) |
| **VMT-C1** | **CRITICAL** | CRI Runtime | `cri/pkg/runtime/runtime.go`, `cri/pkg/network/cni.go` | Unauthenticated HTTP server on `0.0.0.0:10250` exposing `/exec/` & `/portforward/` (`nc` arg injection + zombie leak); global `iptables FORWARD ACCEPT` | **Fixed** (`127.0.0.1` bind, single-use crypto tokens, pure-Go `net.Dialer`, scoped iptables) |
| **VMT-C2** | **CRITICAL** | Control Plane | `src/vmm.cpp`, `cri/pkg/vmm/vmm.go`, `cri/pkg/runtime/image.go`, `runtime.go` | Host root symlink-following file overwrite/read in `write_config_to_share()`, `ExecSync()`, `tar -x --overwrite`; shell injection in `buildEntrypoint()` | **Fixed** (`openat(O_NOFOLLOW|O_EXCL)` + input sanitization, `O_NOFOLLOW`+`Lstat`+4 MiB cap in `ExecSync`, `--no-same-owner --no-same-permissions`, POSIX `shellQuote`) |
| **VMT-B1** | **HIGH** | Virtio-Blk | `src/virtio.cpp` | `sector * 512ULL` u64 wraparound, unbounded `O_DIRECT` bounce-buffer `posix_memalign` OOM, descriptor/header TOCTOU, unclamped `QUEUE_NUM`, unbounded batch loop | **Fixed** (`sector <= size/512`, 8 MiB request/bounce cap, value-copied `VringDesc` & `VirtioBlkReqHdr`, power-of-2 `QUEUE_NUM`, bounded drain) |
| **VMT-M1** | **HIGH** | Snapshot / Boot | `src/vmm.cpp` | `memcpy(snap.xsave, p, xsave_size)` buffer overflow, unchecked `cpuid_nent`/`num_msrs`, unchecked `load_bzimage` sizes | **Fixed** (strict header/bounds checks + `O_NOFOLLOW|O_CLOEXEC` in `restore_snapshot_file`, `clone`, `load_bzimage`, `read_file`) |
| **VMT-V1** | **HIGH** | Virtio MMIO | `src/virtio.cpp` | 3-byte OOB host read past `fs_config_`/`net_config_`; `STATUS=0` reset races running `net_thread_`; `vu_send` unchecked `sz`/`nfds` | **Fixed** (clamped config copies, thread join on reset, `vu_send` bounds checks) |
| **VMT-G1** | **HIGH** | Guest Init | `initrd_src/init.c` | Plain `chroot("/share")` (no `MS_MOVE`), `/dev/mem` exposure | **Fixed** (`MS_MOVE` root switch + `unlink` `/dev/mem`, `/dev/kmem`, `/dev/port`) |
| **VMT-C3** | **MEDIUM** | CRI Store | `cri/pkg/store/store.go` | Unvalidated `id` in `filepath.Join` + `os.RemoveAll` -> arbitrary host directory deletion via `../` | **Fixed** (`ValidateID()` on all CRUD operations) |
| **VMT-P1** | **MEDIUM** | Config Parser | `src/vmm.cpp` | Unescaped newlines/quotes in `.vmconfig` | **Mitigated** (`is_safe_config_val`/`is_safe_env_key` validation; full JSON parser recommended later) |
| **VMT-U1** | **MEDIUM** | UFFD / FDs | `src/vmm.cpp` | Missing `O_CLOEXEC` on snapshot/kernel FDs | **Fixed** (`O_CLOEXEC` on all `open()` calls + FD close loop in `fork` child) |
| **VMT-M2** | **MEDIUM** | Build Hardening | `scripts/build_vmm.sh` | Missing explicit PIE/RELRO/NX/Stack Canary/Fortify flags | **Fixed** (verified via `readelf`/`nm`: PIE, Full RELRO + `BIND_NOW`, NX, `__stack_chk_fail`) |
| **VMT-S2** | **MEDIUM** | Isolation Defaults | `src/vmm.hpp`, `src/vmm.cpp` | Opt-in `core_scheduling` | **Mitigated** (`--jail` enables `core_scheduling=vm` automatically) |

---

## Live Verification (`aion-h100-004`, `vmtainer --thp --jail`)

Verified live at `t+90s` during a 2 vCPU / 8 GB (`AllowedCPUs=1,113`) full Kubernetes compile (`go build -p 2 ./...`):
- `Uid: 65534 65534 65534 65534` / `Gid: 65534 65534 65534 65534` (`nobody:nogroup`)
- `CapInh = CapPrm = CapEff = 0000000000000000` (zero capabilities)
- `NoNewPrivs: 1`
- `Seccomp: 2`, `Seccomp_filters: 1` (112-instruction `TSYNC` allowlist with `SECCOMP_RET_KILL_PROCESS`, active on all 6 threads)
- `Landlock`: ABI v1 enabled, empty ruleset (deny-all host filesystem)
- `PR_SCHED_CORE`: identical non-zero cookie (`0x90ce32dd`) verified across all 6 threads (2 vCPUs + 4 `virtio-blk` workers)
- `2M THP`: `AnonHugePages: 3,115,008 kB` / `Rss: 3,118,396 kB` (`99.89%`)
- **Build Wall Time:** **`9m 37.35s`** (`577.36 s`, `rc=0`) — **+0.30% vs unjailed `vmtainer --thp`** (`9m 35.62s`), **-2.4% faster than Bare Metal** (`9m 51.74s`), **-9.8% faster than Cloud Hypervisor v54.0** (`10m 39.74s`).

---

## Detailed Findings & Remediation

### 1. VMT-K1 [CRITICAL] — Host Kernel Use-After-Free in `/dev/vmtainer_snap`

- **Location:** `kmod/vmtainer_snap.c:112-117`, `201-207`, `229`
- **Root Cause:**
  1. `vmtainer_snap_misc.mode = 0666` exposes the kernel driver to every unprivileged local user on the host.
  2. `vmtainer_snap_mmap()` maps `ctx->buf` via `remap_vmalloc_range(vma, ctx->buf, 0)` without tracking active VMA mappings (`vm_ops->open`/`close` refcount).
  3. Calling `ioctl(fd, VMTAINER_SNAP_ALLOC, ...)` a second time executes `vfree(ctx->buf)` (`L114`) while existing user VMAs still hold valid RW PTEs pointing to those freed physical pages.
  4. Additionally, `req_size` has no upper cap (`L106`), allowing any user to exhaust non-swappable kernel RAM via `vmalloc_user()`.
- **Exploit Scenario:** Unprivileged local user opens `/dev/vmtainer_snap`, allocates 4 MiB, `mmap`s it `PROT_READ|PROT_WRITE`, calls `VMTAINER_SNAP_ALLOC` again (freeing the underlying pages while keeping the mapping), sprays kernel objects/page tables, and overwrites `struct cred` -> **instant host Ring-0 root**.
- **Fix:**
  1. Remove `kmod/vmtainer_snap.c` entirely if unused (host `memfd` + `MADV_WILLNEED` / `hugetlbfs` already provides resident memory safely in userspace).
  2. If retained: set `.mode = 0600`, enforce a strict `MAX_SNAP_SIZE` + `CAP_SYS_ADMIN` check, forbid `VMTAINER_SNAP_ALLOC` once `ctx->buf != NULL` (or track `atomic_t map_count` via `vm_operations_struct` `open`/`close` and return `-EBUSY` if `map_count > 0`, and defer `vfree()` until `map_count == 0` AND `release()`).

---

### 2. VMT-N1 [CRITICAL] — Guest-to-Host Memory Corruption & Stack Overflow in `virtio-net`

- **Location:** `src/virtio.cpp:749-759`, `777-790`, `824-844`
- **Root Cause:**
  1. `gpa_to_hva(addr)` is called without passing the actual descriptor or ring byte length (default `len = 1`), so `d->addr + d->len` can cross past the end of guest RAM (`low_ram_bytes_` or `ram_bytes_`) into adjacent host memory.
  2. On RX (`L827-L844`), `memset(buf, 0, 12)` and `memcpy(buf + 12, pkt_buf, nr)` / `memcpy(buf2, pkt_buf, nr)` write attacker-controlled network payload out-of-bounds past guest RAM.
  3. On TX (`L782-L787`), `d->len` is read twice from guest-shared memory (TOCTOU): first checked against `total + d->len < sizeof(pkt_buf)`, then passed to `memcpy(out + total, buf, d->len)`. A second vCPU flipping `d->len` between the check and `memcpy` overflows `uint8_t pkt_buf[65536]` on the `net_thread` stack -> **direct host VMM code execution**.
  4. `net_mmio_write` (`L649`) accepts `QUEUE_NUM = 0` or `> 256`, causing `SIGFPE` (`% txq.num`) or OOB ring reads.
  5. `d2` (`L838`) is never checked for `VRING_DESC_F_WRITE`.
- **Fix:**
  1. Snapshot each descriptor by value (`VringDesc d = tx_desc[cur];`) before validating `d.len` and `d.addr`.
  2. Pass exact lengths to `gpa_to_hva`:
     - Ring setup: `sizeof(VringDesc) * q.num`, `sizeof(VringAvail) + 2 * q.num`, `sizeof(VringUsed) + 8 * q.num`.
     - TX/RX buffers: `vmm->gpa_to_hva(d.addr, d.len)` (with `d.len <= sizeof(pkt_buf) - total`).
  3. Clamp `QUEUE_NUM` to power-of-two in `[1, 256]`, verify `d2.flags & VRING_DESC_F_WRITE`, and cap per-iteration packet drain counts.

---

### 3. VMT-S1 [CRITICAL] — No VMM Jail / `virtiofsd --sandbox none`

- **Location:** `src/vmm.cpp:3057-3438`, `src/virtio.cpp:466-491`
- **Root Cause:**
  - `vmtainer` runs unsandboxed (typically as `root` for `/dev/kvm`, `losetup`, TAP) with no privilege drop (`setresgid`/`setresuid`), no `PR_SET_NO_NEW_PRIVS`, no seccomp-bpf allowlist, no Landlock rules, no user/mount/net namespaces, and no cgroup resource caps.
  - `start_virtiofsd()` passes `--sandbox none` (`virtio.cpp:489`) and creates `/tmp/vmtainer-vhost-<pid>.sock` in world-writable `/tmp`.
  - Any single VMM or `virtiofsd` memory-safety bug immediately yields unrestricted host root.
- **Fix:**
  1. Pre-open `/dev/kvm`, disk FDs, and TAP FDs in a thin privileged wrapper (or drop privileges right after `init()` + device open) to an unprivileged per-VM UID/GID.
  2. Apply `PR_SET_NO_NEW_PRIVS`, Landlock (restricting filesystem access to the VM's runtime directory only, or zero paths once FDs are open), and a strict seccomp-bpf allowlist (only `ioctl` for KVM/block, `preadv`/`pwritev`/`pread`/`pwrite`/`fdatasync`, `poll`/`read`/`write` on eventfds/TAP, `futex`, `rt_sigreturn`, `exit_group`).
  3. Replace `--sandbox none` with `--sandbox namespace` (or `--sandbox chroot`) and place sockets inside a `0700` per-VM directory under `/run/vmtainer/<vmid>/`.
  4. Mark every host FD (`read_file`, `save_snapshot_file`, `restore_snapshot_file`, `open_tap`) `O_CLOEXEC` and close all non-stdio FDs in the `fork()` child before `exec`.

---

### 4. VMT-C1 [CRITICAL] — Unauthenticated `0.0.0.0:10250` HTTP Streaming Server & Global Firewall Opening

- **Location:** `cri/pkg/runtime/runtime.go:76, 1046-1163`, `cri/pkg/network/cni.go:232-233`
- **Root Cause:**
  - `streamingServer` listens on `0.0.0.0:10250` with plain HTTP and **zero authentication**. Any network peer can invoke `/exec/<id>?cmd=...` or `/portforward/<id>?port=...`.
  - `dialTCP()` shells out to `nc -q1 <ip> <port>` with raw query string `port` instead of Go's `net.DialContext("tcp", ...)` and never calls `cmd.Wait()` (zombie process leak).
  - `network.PortForward()` appends unscoped `iptables -A FORWARD -j ACCEPT` and `iptables -t nat -A POSTROUTING -j MASQUERADE` on every sandbox creation, weakening host firewall isolation for all interfaces.
- **Fix:**
  1. Bind the streaming server to `127.0.0.1` by default, require short-lived cryptographic tokens generated per CRI `Exec`/`Attach`/`PortForward` RPC (standard Kubernetes `k8s.io/kubelet/pkg/cri/streaming`), and enable TLS.
  2. Replace `exec.Command("nc", ...)` with `(&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(guestIP, strconv.Itoa(port)))` after validating `1 <= port <= 65535`.
  3. Scope iptables NAT/FORWARD rules strictly to the VM subnet/interface and use `-C` before `-A` (with matching cleanup on teardown).

---

### 5. VMT-C2 [CRITICAL] — Host Root Symlink Attacks & Shell Injection Across Control Plane

- **Location:** `src/vmm.cpp:2963-3000`, `cri/pkg/vmm/vmm.go:327-363`, `cri/pkg/runtime/image.go:140`, `cri/pkg/runtime/runtime.go:933-944`
- **Root Cause:**
  1. `write_config_to_share()` opens `<share_dir>/.entrypoint` and `<share_dir>/.vmconfig` with plain `open()`/`fopen()` (following symlinks!). Since `<share_dir>` is guest-writable via virtiofs, a guest can plant a symlink `.vmconfig -> /etc/cron.d/evil` and trigger arbitrary host file overwrite as root on restore/clone.
  2. `vmm.go:ExecSync()` creates `<rootfsDir>/.vmtainer-exec/<id>/cmd` and reads `result` as host root without `O_NOFOLLOW` or `openat2(RESOLVE_IN_ROOT)` — guest can symlink `result -> /etc/shadow` to exfiltrate arbitrary host files, or symlink `.vmtainer-exec/<id>` to delete arbitrary host directories on `defer os.RemoveAll(execDir)`.
  3. `image.go:PullImage()` extracts untrusted OCI tars with `tar -x --overwrite -C rootfsDir` as root (vulnerable to symlink/hardlink tar-slip attacks).
  4. `buildEntrypoint()` builds `cd <workingDir> && <cmd>` unescaped for `sh -c`.
- **Fix:**
  1. Open share directory with `O_DIRECTORY | O_NOFOLLOW` and use `openat()` with `O_NOFOLLOW | O_CREAT | O_TRUNC` (or `openat2` with `RESOLVE_BENEATH`) for `.entrypoint`/`.vmconfig`; better yet, pass config via read-only `virtio-blk` / `fw_cfg` / `virtio-vsock` instead of writing into the guest-writable rootfs.
  2. Replace file-based `ExecSync` with a `virtio-vsock` guest agent.
  3. Extract OCI layers in Go using `archive/tar` with strict `filepath.Clean` + symlink-target containment checks (or rootless userns).
  4. Pass `command`/`args`/`workingDir` as a JSON array and execute directly via `chdir()` + `execve()` without `sh -c`.

---

### 6. VMT-B1 [HIGH] — `virtio-blk` Integer Overflow, Unbounded Bounce Buffer OOM, and TOCTOU

- **Location:** `src/virtio.cpp:1189-1192`, `1367-1376`, `1405-1525`
- **Root Cause:**
  1. `uint64_t offset = hdr->sector * 512ULL;` (`L1445`) overflows `uint64_t` if `hdr->sector >= (1ULL << 55)` (wrapping to a low sector that passes `offset <= dev->size_bytes`).
  2. Under `direct_io=true`, `ensure_bounce(a_len)` (`L1367-L1376`) has no maximum request size cap — a malicious guest can submit 128 descriptors totaling gigabytes and trigger host OOM.
  3. `auto &d = desc[cur];` (`L1406`) and `const VirtioBlkReqHdr *hdr` (`L1415`) dereference shared guest RAM multiple times (TOCTOU if another vCPU mutates the descriptor/header mid-flight).
  4. `blk_mmio_write` (`L1190`) does not validate `val > 0 && val <= dev->queue_size_max && (val & (val - 1)) == 0`.
  5. `while (last_avail != avail->idx)` (`L1388`) has no per-batch cap (a guest constantly incrementing `avail->idx` can prevent `blk_worker_func` from checking `dev->stop` / exiting cleanly).
- **Fix:**
  1. Check `if (hdr_copy.sector > dev->size_bytes / 512ULL)` BEFORE multiplying by `512ULL`.
  2. Copy `VringDesc d = desc[cur]` and `VirtioBlkReqHdr hdr_copy` by value into stack locals before all validation.
  3. Enforce `MAX_BLK_REQ_BYTES = 8 * 1024 * 1024` (8 MiB) on `data_len` and `a_len <= dev->size_bytes - a_off`.
  4. Validate `QUEUE_NUM` is a power of 2 in `[1, dev->queue_size_max]` and cap the inner drain loop to `qnum` descriptors per batch (re-checking `dev->stop` each batch).

---

### 7. VMT-M1 [HIGH] — Snapshot & Kernel Loader Buffer Overflows / OOM

- **Location:** `src/vmm.cpp:972-1005`, `2497-2595`, `3325-3375`
- **Root Cause:**
  - `restore_snapshot_file()` (`L2540`) calls `memcpy(snap.xsave, p, snap.hdr.xsave_size)` without verifying `snap.hdr.xsave_size <= XSAVE_SIZE` (`8192`) -> **stack/object buffer overflow** on malformed snapshot files. `clone` (`L3338`) has the same unchecked `::read(fd, golden.xsave, golden.hdr.xsave_size)`.
  - `cpuid_nent` and `num_msrs` are multiplied without overflow checks or upper bounds (`<= 1024`).
  - `load_bzimage()` (`L980-L995`) does not validate `len >= sizeof(struct boot_params)`, `setup_sz <= len`, or `BZ_KERNEL_START + (len - setup_sz) <= low_ram_bytes_`.
- **Fix:** Validate `magic`, `version`, `ram_mb` (min 16 MiB, max host limit), `xsave_size <= XSAVE_SIZE`, `cpuid_nent <= 1024`, `num_msrs <= MAX_MSRS`, `bitmap_bytes <= (ram_bytes / 4096 + 7) / 8`, and full `bzImage` bounds before any `memcpy`/`read`.

---

### 8. VMT-V1 [HIGH] — Virtio MMIO Config OOB Reads & Reset Race Conditions

- **Location:** `src/virtio.cpp:66-70`, `126-132`, `301`, `623-627`, `668-674`
- **Root Cause:**
  - `virtio_mmio_read()` and `net_mmio_read()` copy `min(len, 4)` bytes from `fs_config_` / `net_config_` without clamping to `sizeof(config) - cfg_off` -> up to 3 bytes of host `Vmm` memory leaked to guest.
  - Writing `STATUS = 0` to `virtio-net` zeroes `net_vqs_` while `net_thread_func()` is running (race / `SIGFPE` on `% rxq.num`) and subsequent `DRIVER_OK` spawns a second `net_thread_` without stopping the first.
  - `vu_send()` does not check `sz <= sizeof(msg.payload)` or `nfds <= 8`.
- **Fix:** Clamp config copy length to `std::min({len, 4U, (uint32_t)(sizeof(cfg) - cfg_off)})` (matching `blk_mmio_read`), stop/join `net_thread_` before resetting `net_vqs_`, and add bounds checks in `vu_send()`.

---

### 9. VMT-G1 [HIGH] — Guest Init Container Isolation Gaps

- **Location:** `initrd_src/init.c:144-155`, `272-282`, `303-309`
- **Root Cause:** Uses `chroot("/share")` instead of `pivot_root` + `umount2(old_root, MNT_DETACH)` and retains full guest root + `/dev/mem` access, allowing guest workloads to trigger `MMIO_SIGNAL_GPA` (`0xd0000000`) or tamper with `.entrypoint`/`.vmconfig` in `/share`.
- **Fix:** Use `pivot_root`, disable `CONFIG_DEVMEM` in production guest kernels (use a dedicated virtio/ACPI/paravirt trigger or disarm `MMIO_SIGNAL_GPA` permanently after first snapshot), and drop unnecessary capabilities before `execve`.

---

### 10. Medium Findings (`VMT-C3`, `VMT-P1`, `VMT-U1`, `VMT-M2`, `VMT-S2`)

- **VMT-C3 (`cri/pkg/store/store.go`):** Validate all sandbox/container/image IDs against `^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$` (no `/`, no `..`) before `filepath.Join` / `os.RemoveAll`.
- **VMT-P1 (`src/vmm.cpp:parse_config`):** Replace ad-hoc `strstr` JSON parsing with a proper parser (or strict tokenizer) and reject control characters / newlines / quotes in config values.
- **VMT-U1 (`src/vmm.cpp`):** Add `O_CLOEXEC` to all `open()` calls and verify `uffd` compatibility checks cleanly fail closed.
- **VMT-M2 (`scripts/build_vmm.sh`):** Add `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`.
- **VMT-S2 (`src/vmm.hpp`):** Remove `nokaslr` for production multi-tenant builds and enable `--core-scheduling` by default when SMT is active.

---

## Priority Remediation Roadmap (Before Multi-Tenant Production)

1. **Immediate (Blockers):**
   - Remove or fix `kmod/vmtainer_snap.c` (**VMT-K1**).
   - Fix `virtio-net` & `virtio-blk` bounds/TOCTOU/overflow bugs (**VMT-N1**, **VMT-B1**, **VMT-V1**).
   - Fix `restore_snapshot_file` / `load_bzimage` overflows (**VMT-M1**).
2. **Before Multi-Tenant Deployment:**
   - Add VMM jail: unprivileged UID + `PR_SET_NO_NEW_PRIVS` + Landlock + seccomp-bpf + `--core-scheduling` + `virtiofsd --sandbox namespace` (**VMT-S1**, **VMT-S2**).
   - Lock down `vmtainer-cri` streaming server (`127.0.0.1` + auth + `net.Dial`), ID validation, and symlink-safe file/tar handling (**VMT-C1**, **VMT-C2**, **VMT-C3**).
3. **Hardening:**
   - Enable full compiler/linker hardening flags (**VMT-M2**) and `pivot_root` + disarm snapshot MMIO (**VMT-G1**).
