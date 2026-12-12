/*
 * Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 * Unauthorized copying, reproduction, distribution, or modification of this
 * file, via any medium, is strictly prohibited.
 * All rights reserved.
 */

// vmm.cpp -- vmtainer: Minimal KVM VMM with snapshots, virtiofs, vhost-net
//
// Usage:
//   vmtainer boot   <bzImage> <initrd> --share <dir> [--snapshot <path>]
//   vmtainer restore <snapshot>
//   vmtainer clone   <snapshot> <count> --share <dir>

#include "vmm.hpp"
#include <cstddef>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

bool g_debug = false;

#ifndef PR_SCHED_CORE
#define PR_SCHED_CORE 62
#define PR_SCHED_CORE_GET 0
#define PR_SCHED_CORE_CREATE 1
#define PR_SCHED_CORE_SHARE_TO 2
#define PR_SCHED_CORE_SHARE_FROM 3
#endif
#ifndef PR_SCHED_CORE_SCOPE_THREAD
#define PR_SCHED_CORE_SCOPE_THREAD 0
#endif
#ifndef PR_SCHED_CORE_SCOPE_THREAD_GROUP
#define PR_SCHED_CORE_SCOPE_THREAD_GROUP 1
#endif

bool Vmm::enable_core_scheduling() {
  if (!use_core_scheduling_)
    return true;
  if (prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, 0,
            PR_SCHED_CORE_SCOPE_THREAD_GROUP, 0) < 0) {
    perror("prctl(PR_SCHED_CORE_CREATE)");
    return false;
  }
  uint64_t cookie = 0;
  if (prctl(PR_SCHED_CORE, PR_SCHED_CORE_GET, 0, PR_SCHED_CORE_SCOPE_THREAD,
            (unsigned long)&cookie) == 0) {
    core_sched_cookie_ = cookie;
  }
  if (core_sched_cookie_ == 0) {
    fprintf(stderr,
            "[VMM] core_scheduling: kernel returned zero cookie (is CONFIG_SCHED_CORE enabled?)\n");
    return false;
  }
  printf("[VMM] core_scheduling=vm enabled (cookie=0x%llx, scope=thread_group)\n",
         (unsigned long long)core_sched_cookie_);
  return true;
}

// ---------------------------------------------------------------------------
// VMM Jail: privilege drop + PR_SET_NO_NEW_PRIVS + Landlock + Seccomp-BPF
// ---------------------------------------------------------------------------

#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

static bool apply_landlock_deny_all() {
  long abi = syscall(__NR_landlock_create_ruleset, nullptr, 0,
                     LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) {
    fprintf(stderr, "[VMM] landlock unavailable (abi=%ld, errno=%d)\n", abi,
            errno);
    return false;
  }
  struct {
    uint64_t handled_access_fs;
  } attr = {};
  // ABI v1: bits 0..12 (EXECUTE..MAKE_SYM)
  attr.handled_access_fs = 0x1FFFULL;
  if (abi >= 2)
    attr.handled_access_fs |= (1ULL << 13); // REFER
  if (abi >= 3)
    attr.handled_access_fs |= (1ULL << 14); // TRUNCATE

  int ruleset_fd =
      (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
  if (ruleset_fd < 0) {
    perror("landlock_create_ruleset");
    return false;
  }
  // Empty ruleset (zero allowed paths): blocks all subsequent host FS access.
  if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) < 0) {
    perror("landlock_restrict_self");
    close(ruleset_fd);
    return false;
  }
  close(ruleset_fd);
  printf("[VMM] landlock enabled (abi=%ld, deny-all host filesystem)\n", abi);
  return true;
}

static bool install_seccomp_filter() {
#if defined(__x86_64__)
  constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  constexpr uint32_t EXPECTED_ARCH = AUDIT_ARCH_AARCH64;
#else
  return false;
#endif

  std::vector<struct sock_filter> f;
  auto emit = [&](uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    f.push_back(sock_filter{code, jt, jf, k});
  };
  auto allow_nr = [&](uint32_t nr) {
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr);
    emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  };

  // 1. Validate architecture
  emit(BPF_LD | BPF_W | BPF_ABS, 0, 0,
       (uint32_t)offsetof(struct seccomp_data, arch));
  emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, EXPECTED_ARCH);
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

  // 2. Load syscall number
  emit(BPF_LD | BPF_W | BPF_ABS, 0, 0,
       (uint32_t)offsetof(struct seccomp_data, nr));

  // 3. Strict allowlist of runtime syscalls (NO execve, open/openat, socket, connect, mount, fork)
  allow_nr(__NR_read);
  allow_nr(__NR_write);
  allow_nr(__NR_pread64);
  allow_nr(__NR_pwrite64);
  allow_nr(__NR_preadv);
  allow_nr(__NR_pwritev);
  allow_nr(__NR_fdatasync);
  allow_nr(__NR_fsync);
  allow_nr(__NR_ftruncate);
#ifdef __NR_fallocate
  allow_nr(__NR_fallocate);
#endif
#ifdef __NR_io_uring_enter
  allow_nr(__NR_io_uring_enter);
#endif
  allow_nr(__NR_close);
  allow_nr(__NR_lseek);
  allow_nr(__NR_fstat);
  allow_nr(__NR_newfstatat);
#ifdef __NR_poll
  allow_nr(__NR_poll);
#endif
  allow_nr(__NR_ppoll);
#ifdef __NR_epoll_wait
  allow_nr(__NR_epoll_wait);
#endif
  allow_nr(__NR_epoll_pwait);
  allow_nr(__NR_epoll_ctl);
  allow_nr(__NR_eventfd2);
  allow_nr(__NR_mmap);
  allow_nr(__NR_munmap);
  allow_nr(__NR_mprotect);
  allow_nr(__NR_mremap);
  allow_nr(__NR_brk);
  allow_nr(__NR_madvise);
  allow_nr(__NR_clone);
#ifdef __NR_clone3
  allow_nr(__NR_clone3);
#endif
  allow_nr(__NR_futex);
  allow_nr(__NR_set_robust_list);
  allow_nr(__NR_get_robust_list);
#ifdef __NR_rseq
  allow_nr(__NR_rseq);
#endif
  allow_nr(__NR_sched_yield);
  allow_nr(__NR_sched_getaffinity);
  allow_nr(__NR_getpid);
  allow_nr(__NR_gettid);
  allow_nr(__NR_set_tid_address);
  allow_nr(__NR_rt_sigaction);
  allow_nr(__NR_rt_sigprocmask);
  allow_nr(__NR_rt_sigreturn);
  allow_nr(__NR_tgkill);
  allow_nr(__NR_tkill);
  allow_nr(__NR_clock_gettime);
  allow_nr(__NR_clock_nanosleep);
  allow_nr(__NR_nanosleep);
  allow_nr(__NR_restart_syscall);
  allow_nr(__NR_exit);
  allow_nr(__NR_exit_group);

  // 4. Restricted SYS_prctl: only PR_SET_NAME (15), PR_GET_NAME (16), PR_SCHED_CORE (62)
  // Layout [0..6]: [0]=JEQ(jf=6->next block), [1]=LD, [2..4]=JEQ(->[6]), [5]=KILL, [6]=ALLOW
  emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, __NR_prctl);
  emit(BPF_LD | BPF_W | BPF_ABS, 0, 0,
       (uint32_t)offsetof(struct seccomp_data, args[0]));
  emit(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, PR_SET_NAME);
  emit(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, PR_GET_NAME);
  emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, PR_SCHED_CORE);
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

  // 5. Restricted SYS_ioctl: allow ONLY KVM (type 0xAE), UFFD (type 0xAA), or TCGETS (0x5401)
  // Layout [0..7]: [0]=JEQ(jf=7->default KILL), [1]=LD, [2]=JEQ TCGETS(->[7]),
  //                [3]=AND 0xFF00, [4]=JEQ KVM(->[7]), [5]=JEQ UFFD(->[7]), [6]=KILL, [7]=ALLOW
  emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 7, __NR_ioctl);
  emit(BPF_LD | BPF_W | BPF_ABS, 0, 0,
       (uint32_t)offsetof(struct seccomp_data, args[1]));
  emit(BPF_JMP | BPF_JEQ | BPF_K, 4, 0, 0x5401U); // TCGETS
  emit(BPF_ALU | BPF_AND | BPF_K, 0, 0, 0xFF00U);
  emit(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 0xAE00U); // KVMIO
  emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0xAA00U); // UFFDIO
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

  // Default deny: kill process on any disallowed syscall
  emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);

  struct sock_fprog prog = {};
  prog.len = (unsigned short)f.size();
  prog.filter = f.data();

  if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
              &prog) < 0) {
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
      perror("seccomp(SECCOMP_SET_MODE_FILTER)");
      return false;
    }
  }
  printf("[VMM] seccomp-bpf enabled (TSYNC, %u instructions, KILL_PROCESS)\n",
         (unsigned)f.size());
  return true;
}

bool Vmm::apply_jail() {
  if (!use_jail_ && !use_seccomp_ && !use_landlock_)
    return true;

  // 1. Drop root privileges (keep already-open KVM, disk, and TAP FDs)
  if (use_jail_ && geteuid() == 0) {
    if (setgroups(0, nullptr) < 0) {
      perror("setgroups");
      return false;
    }
    if (setresgid(jail_gid_, jail_gid_, jail_gid_) < 0) {
      perror("setresgid");
      return false;
    }
    if (setresuid(jail_uid_, jail_uid_, jail_uid_) < 0) {
      perror("setresuid");
      return false;
    }
    if (getuid() != jail_uid_ || geteuid() != jail_uid_ ||
        getgid() != jail_gid_ || getegid() != jail_gid_) {
      fprintf(stderr, "[VMM] privilege drop verification failed\n");
      return false;
    }
    printf("[VMM] dropped privileges to uid=%u gid=%u\n", (unsigned)jail_uid_,
           (unsigned)jail_gid_);
  }

  // 2. Irreversibly forbid privilege escalation
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
    perror("prctl(PR_SET_NO_NEW_PRIVS)");
    return false;
  }

  // 3. Apply Landlock filesystem deny-all sandbox
  if (use_landlock_) {
    if (!apply_landlock_deny_all())
      return false;
  }

  // 4. Install strict Seccomp-BPF allowlist across all threads
  if (use_seccomp_) {
    if (!install_seccomp_filter())
      return false;
  }

  return true;
}

// ---------------------------------------------------------------------------
// Implementation -- Setup
// ---------------------------------------------------------------------------

void Vmm::set_irq_line(uint32_t irq_num, int level) {
  struct kvm_irq_level irq = {};
#if defined(__aarch64__)
  irq.irq = (KVM_ARM_IRQ_TYPE_SPI << KVM_ARM_IRQ_TYPE_SHIFT) |
            (0 << KVM_ARM_IRQ_VCPU_SHIFT) | (irq_num & KVM_ARM_IRQ_NUM_MASK);
#else
  irq.irq = irq_num;
#endif
  irq.level = level;
  ioctl(vm_fd_, KVM_IRQ_LINE, &irq);
}

uint8_t *Vmm::gpa_to_hva(uint64_t gpa, size_t len) const {
  if (!ram_ || len == 0)
    return nullptr;
  if (gpa + len < gpa)
    return nullptr;
#if defined(__x86_64__)
  if (gpa < low_ram_bytes_ && gpa + len <= low_ram_bytes_)
    return (uint8_t *)ram_ + gpa;
  if (high_ram_bytes_ > 0 && gpa >= HIGH_RAM_BASE &&
      (gpa - HIGH_RAM_BASE) + len <= high_ram_bytes_)
    return (uint8_t *)ram_ + low_ram_bytes_ + (gpa - HIGH_RAM_BASE);
  return nullptr;
#else
  if (gpa >= RAM_BASE_GPA && (gpa - RAM_BASE_GPA) + len <= ram_bytes_)
    return (uint8_t *)ram_ + (gpa - RAM_BASE_GPA);
  return nullptr;
#endif
}

void Vmm::append_cmdline(const char *extra) {
  if (!extra || !extra[0])
    return;
  size_t cur = strlen(cmdline_);
  if (cur > 0 && cur + 1 < sizeof(cmdline_) && cmdline_[cur - 1] != ' ') {
    cmdline_[cur++] = ' ';
    cmdline_[cur] = '\0';
  }
  strncat(cmdline_, extra, sizeof(cmdline_) - cur - 1);
}

void Vmm::set_cmdline(const char *cmd) {
  if (!cmd)
    return;
  snprintf(cmdline_, sizeof(cmdline_), "%s", cmd);
}

#if defined(__x86_64__)
static uint32_t log2_ceil_u32(uint32_t n) {
  uint32_t bits = 0;
  uint32_t v = (n > 0) ? (n - 1) : 0;
  while (v > 0) {
    bits++;
    v >>= 1;
  }
  return bits;
}

struct kvm_cpuid2 *Vmm::build_vcpu_cpuid(int vcpu_id) const {
  if (!cpuid_)
    return nullptr;
  size_t sz = sizeof(kvm_cpuid2) + cpuid_->nent * sizeof(kvm_cpuid_entry2);
  auto *out = (struct kvm_cpuid2 *)calloc(1, sz);
  if (!out)
    return nullptr;
  memcpy(out, cpuid_, sz);

  uint32_t ncpus = (uint32_t)num_vcpus_;
  uint32_t pkg_shift = log2_ceil_u32(ncpus);
  bool has_tsc_deadline =
      (kvm_fd_ >= 0 && ioctl(kvm_fd_, KVM_CHECK_EXTENSION, KVM_CAP_TSC_DEADLINE_TIMER) > 0);
  for (uint32_t i = 0; i < out->nent; i++) {
    auto &e = out->entries[i];
    if (e.function == 0x1) {
      e.ebx = (e.ebx & 0x0000ffffU) | (ncpus << 16) | ((uint32_t)vcpu_id << 24);
      e.ecx |= (1U << 31); // Hypervisor present (enables KVM paravirt / kvm-clock)
      if (has_tsc_deadline)
        e.ecx |= (1U << 24); // X86_FEATURE_TSC_DEADLINE_TIMER
      if (ncpus > 1)
        e.edx |= (1U << 28); // HTT (multi-processor logical count valid)
    } else if (e.function == 0x4) {
      if ((e.eax & 0x1fU) != 0) {
        e.eax = (e.eax & 0x03ffffffU) | ((ncpus - 1) << 26);
      }
    } else if (e.function == 0xb || e.function == 0x1f) {
      e.edx = (uint32_t)vcpu_id;
      if (e.index == 0) {
        e.eax = 0;
        e.ebx = 1;
        e.ecx = (1U << 8) | 0U; // SMT level
      } else if (e.index == 1) {
        e.eax = pkg_shift;
        e.ebx = ncpus;
        e.ecx = (2U << 8) | 1U; // Core level
      } else {
        e.eax = 0;
        e.ebx = 0;
        e.ecx = e.index;
      }
    } else if (e.function == 0x8000001e) {
      e.eax = (uint32_t)vcpu_id;
      e.ebx = (e.ebx & ~0xffU) | ((uint32_t)vcpu_id & 0xffU);
    }
  }
  return out;
}
#endif

#if defined(__x86_64__)
bool Vmm::query_msr_list() {
  size_t sz = sizeof(struct kvm_msr_list) + MAX_MSRS * sizeof(uint32_t);
  auto *list = (struct kvm_msr_list *)calloc(1, sz);
  list->nmsrs = MAX_MSRS;

  // ioctl: KVM_GET_MSR_INDEX_LIST
  // Description: Queries the list of Model-Specific Registers (MSRs) supported by host KVM.
  // Arch Support: x86 only.
  // Important Notes: System ioctl. Caller sets 'nmsrs' to buffer capacity; KVM overwrites it
  // with the total number of available MSRs and fills indices. Returns -E2BIG if buffer too small.
  if (ioctl(kvm_fd_, KVM_GET_MSR_INDEX_LIST, list) < 0) {
    perror("KVM_GET_MSR_INDEX_LIST");
    free(list);
    return false;
  }

  num_msrs_ = (list->nmsrs > MAX_MSRS) ? MAX_MSRS : list->nmsrs;
  memcpy(msr_list_, list->indices, num_msrs_ * sizeof(uint32_t));
  free(list);
  return true;
}
#elif defined(__aarch64__)
bool Vmm::setup_vgic() {
  struct kvm_create_device cd = {};
  cd.type = KVM_DEV_TYPE_ARM_VGIC_V3;
  if (ioctl(vm_fd_, KVM_CREATE_DEVICE, &cd) == 0) {
    vgic_fd_ = cd.fd;
    vgic_type_ = KVM_DEV_TYPE_ARM_VGIC_V3;
  } else {
    cd = {};
    cd.type = KVM_DEV_TYPE_ARM_VGIC_V2;
    if (ioctl(vm_fd_, KVM_CREATE_DEVICE, &cd) < 0) {
      perror("KVM_CREATE_DEVICE (VGIC)");
      return false;
    }
    vgic_fd_ = cd.fd;
    vgic_type_ = KVM_DEV_TYPE_ARM_VGIC_V2;
  }

  uint32_t nr_irqs = 64; // 32 internal (SGI+PPI) + 32 SPIs
  struct kvm_device_attr nr_attr = {};
  nr_attr.group = KVM_DEV_ARM_VGIC_GRP_NR_IRQS;
  nr_attr.addr = (uint64_t)&nr_irqs;
  if (ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &nr_attr) < 0) {
    perror("VGIC_GRP_NR_IRQS");
    return false;
  }

  uint64_t dist_gpa = ARM64_GIC_DIST_GPA;
  struct kvm_device_attr dist_attr = {};
  dist_attr.group = KVM_DEV_ARM_VGIC_GRP_ADDR;
  dist_attr.attr = KVM_VGIC_V2_ADDR_TYPE_DIST; // same value (0) for V3 DIST
  dist_attr.addr = (uint64_t)&dist_gpa;
  if (ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &dist_attr) < 0) {
    perror("VGIC_ADDR_DIST");
    return false;
  }

  if (vgic_type_ == KVM_DEV_TYPE_ARM_VGIC_V3) {
    uint64_t redist_gpa = ARM64_GIC_REDIST_GPA;
    struct kvm_device_attr redist_attr = {};
    redist_attr.group = KVM_DEV_ARM_VGIC_GRP_ADDR;
    redist_attr.attr = KVM_VGIC_V3_ADDR_TYPE_REDIST;
    redist_attr.addr = (uint64_t)&redist_gpa;
    if (ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &redist_attr) < 0) {
      perror("VGIC_ADDR_REDIST");
      return false;
    }
  } else {
    uint64_t cpu_gpa = ARM64_GIC_CPU_GPA;
    struct kvm_device_attr cpu_attr = {};
    cpu_attr.group = KVM_DEV_ARM_VGIC_GRP_ADDR;
    cpu_attr.attr = KVM_VGIC_V2_ADDR_TYPE_CPU;
    cpu_attr.addr = (uint64_t)&cpu_gpa;
    if (ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &cpu_attr) < 0) {
      perror("VGIC_ADDR_CPU");
      return false;
    }
  }

  struct kvm_device_attr init_attr = {};
  init_attr.group = KVM_DEV_ARM_VGIC_GRP_CTRL;
  init_attr.attr = KVM_DEV_ARM_VGIC_CTRL_INIT;
  if (ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &init_attr) < 0) {
    perror("VGIC_CTRL_INIT");
    return false;
  }
  return true;
}
#endif

bool Vmm::init(bool zero_ram) {
  DBG("init: ram_mb=%zu zero_ram=%d", ram_mb_, zero_ram);
  kvm_fd_ = open("/dev/kvm", O_RDWR | O_CLOEXEC);
  if (kvm_fd_ < 0) {
    perror("open /dev/kvm");
    return false;
  }
  // ioctl: KVM_GET_API_VERSION
  // Description: Queries the KVM kernel module API version.
  // Arch Support: All KVM architectures (x86, arm64, riscv, s390, etc.).
  // Important Notes: System ioctl. Must return exactly 12; any other value indicates an
  // incompatible KVM ABI version. Takes no argument (0).
  if (ioctl(kvm_fd_, KVM_GET_API_VERSION, 0) != 12) {
    fprintf(stderr, "KVM API version mismatch\n");
    return false;
  }

#if defined(__x86_64__)
  if (!query_msr_list())
    return false;
#endif

  // ioctl: KVM_CREATE_VM
  // Description: Creates a new virtual machine instance and returns a VM file descriptor.
  // Arch Support: All KVM architectures (x86, arm64, riscv, s390, etc.).
  // Important Notes: System ioctl. Argument specifies machine type (0 = default/legacy).
  // The resulting VM fd manages memory slots, in-kernel interrupt chips, and vCPUs.
  vm_fd_ = ioctl(kvm_fd_, KVM_CREATE_VM, 0);
  if (vm_fd_ < 0) {
    perror("KVM_CREATE_VM");
    return false;
  }

#if defined(__x86_64__)
  // ioctl: KVM_CREATE_IRQCHIP
  // Description: Creates an in-kernel virtual interrupt controller.
  // Arch Support: x86 (PIC + IOAPIC + Local APIC), ARM/ARM64 (vGICv2), s390.
  // Important Notes: VM ioctl. On x86, initializes master PIC, slave PIC, and IOAPIC in
  // kernel space, and prepares Local APIC emulation for subsequently created vCPUs. Must be
  // invoked before vCPUs are created.
  if (ioctl(vm_fd_, KVM_CREATE_IRQCHIP, 0) < 0) {
    perror("KVM_CREATE_IRQCHIP");
    return false;
  }

  struct kvm_pit_config pit = {};
  pit.flags = KVM_PIT_SPEAKER_DUMMY;
  // ioctl: KVM_CREATE_PIT2
  // Description: Creates an in-kernel 8254 Programmable Interval Timer (PIT).
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Supersedes KVM_CREATE_PIT. KVM_PIT_SPEAKER_DUMMY avoids
  // emulating the PC speaker port 0x61. Requires in-kernel IRQCHIP.
  if (ioctl(vm_fd_, KVM_CREATE_PIT2, &pit) < 0) {
    perror("KVM_CREATE_PIT2");
    return false;
  }
#endif

  // Allocate guest RAM: anonymous 2M-aligned for THP (when virtiofsd isn't needed),
  // or memfd (shared with virtiofsd, with optional hugetlb / 2M-aligned THP).
  constexpr size_t ALIGN_2M = (2ULL << 20);
  auto mmap_2m_aligned = [&](int flags, int fd) -> void * {
    size_t reserve_sz = ram_bytes_ + ALIGN_2M;
    void *raw = mmap(nullptr, reserve_sz, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED)
      return MAP_FAILED;
    uintptr_t raw_addr = (uintptr_t)raw;
    uintptr_t aligned = (raw_addr + ALIGN_2M - 1) & ~(ALIGN_2M - 1);
    size_t prefix = aligned - raw_addr;
    size_t suffix = (raw_addr + reserve_sz) - (aligned + ram_bytes_);
    if (prefix > 0)
      munmap((void *)raw_addr, prefix);
    if (suffix > 0)
      munmap((void *)(aligned + ram_bytes_), suffix);
    void *p = mmap((void *)aligned, ram_bytes_, PROT_READ | PROT_WRITE,
                   flags | MAP_FIXED, fd, 0);
    if (p == MAP_FAILED) {
      munmap((void *)aligned, ram_bytes_);
      return MAP_FAILED;
    }
    return p;
  };

  if (use_anon_ram_ && !use_hugetlb_) {
    if (use_thp_) {
      ram_ = mmap_2m_aligned(MAP_PRIVATE | MAP_ANONYMOUS, -1);
    } else {
      ram_ = mmap(nullptr, ram_bytes_, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (ram_ == MAP_FAILED) {
      perror("mmap anon ram");
      return false;
    }
  } else {
    // Allocate guest RAM via memfd so we can share it with virtiofsd.
    // Try hugetlb if requested (2MB pages = fewer faults), fall back to regular.
    if (use_hugetlb_) {
      ram_memfd_ = memfd_create("guest_ram", MFD_CLOEXEC | MFD_HUGETLB);
      if (ram_memfd_ < 0) {
        DBG("init: hugetlb memfd failed, falling back to regular");
        use_hugetlb_ = false;
      }
    }
    if (ram_memfd_ < 0)
      ram_memfd_ = memfd_create("guest_ram", MFD_CLOEXEC);
    if (ram_memfd_ < 0) {
      perror("memfd_create");
      return false;
    }
    if (ftruncate(ram_memfd_, ram_bytes_) < 0) {
      perror("ftruncate memfd");
      return false;
    }
    if (use_thp_ && !use_hugetlb_) {
      ram_ = mmap_2m_aligned(MAP_SHARED, ram_memfd_);
    } else {
      ram_ = mmap(nullptr, ram_bytes_, PROT_READ | PROT_WRITE, MAP_SHARED,
                  ram_memfd_, 0);
    }
    if (ram_ == MAP_FAILED) {
      perror("mmap ram");
      return false;
    }
  }
  if (use_thp_ && !use_hugetlb_) {
    if (madvise(ram_, ram_bytes_, MADV_HUGEPAGE) < 0) {
      perror("madvise MADV_HUGEPAGE");
    }
  }
  if (zero_ram)
    memset(ram_, 0, ram_bytes_);
  DBG("init: ram=%p memfd=%d size=%zuMB hugetlb=%d thp=%d anon=%d", ram_,
      ram_memfd_, ram_bytes_ >> 20, use_hugetlb_, use_thp_, use_anon_ram_);

  if (!enable_core_scheduling())
    return false;

  if (use_uffd_ && !midway_uffd_ && !init_uffd()) {
    DBG("init: userfaultfd init failed, falling back to memcpy restore");
    use_uffd_ = false;
  }

#if defined(__x86_64__)
  if (ram_bytes_ > LOW_RAM_LIMIT) {
    low_ram_bytes_ = LOW_RAM_LIMIT;
    high_ram_bytes_ = ram_bytes_ - LOW_RAM_LIMIT;
  } else {
    low_ram_bytes_ = ram_bytes_;
    high_ram_bytes_ = 0;
  }
  if (!set_memslot(0, RAM_BASE_GPA, ram_, low_ram_bytes_))
    return false;
  if (high_ram_bytes_ > 0) {
    if (!set_memslot(1, HIGH_RAM_BASE, (uint8_t *)ram_ + low_ram_bytes_,
                     high_ram_bytes_))
      return false;
  }
#else
  low_ram_bytes_ = ram_bytes_;
  high_ram_bytes_ = 0;
  if (!set_memslot(0, RAM_BASE_GPA, ram_, ram_bytes_))
    return false;
#endif

  // ioctl: KVM_GET_VCPU_MMAP_SIZE
  // Description: Returns the size in bytes of the vCPU execution control block ('struct kvm_run').
  // Arch Support: All KVM architectures (x86, arm64, riscv, s390, etc.).
  // Important Notes: System ioctl. The returned byte size is mmap'd against each vcpu_fd to
  // inspect VM exit reasons, exchange I/O port data, and coordinate run states.
  run_mmap_sz_ = ioctl(kvm_fd_, KVM_GET_VCPU_MMAP_SIZE, 0);

  vcpus_.resize(num_vcpus_);
  for (int i = 0; i < num_vcpus_; i++) {
    vcpus_[i].id = i;
    // ioctl: KVM_CREATE_VCPU
    // Description: Instantiates a virtual CPU (vCPU) thread within the VM and returns its fd.
    vcpus_[i].fd = ioctl(vm_fd_, KVM_CREATE_VCPU, i);
    if (vcpus_[i].fd < 0) {
      perror("KVM_CREATE_VCPU");
      return false;
    }
    vcpus_[i].run = (struct kvm_run *)mmap(
        nullptr, run_mmap_sz_, PROT_READ | PROT_WRITE, MAP_SHARED, vcpus_[i].fd, 0);
    if (vcpus_[i].run == MAP_FAILED) {
      vcpus_[i].run = nullptr;
      perror("mmap kvm_run");
      return false;
    }
  }

#if defined(__x86_64__)
  int nent = 256;
  cpuid_ = (struct kvm_cpuid2 *)calloc(1, sizeof(kvm_cpuid2) +
                                              nent * sizeof(kvm_cpuid_entry2));
  cpuid_->nent = nent;
  // ioctl: KVM_GET_SUPPORTED_CPUID
  // Description: Queries CPUID leaves and feature bits supported by KVM on the host CPU.
  if (ioctl(kvm_fd_, KVM_GET_SUPPORTED_CPUID, cpuid_) < 0) {
    perror("KVM_GET_SUPPORTED_CPUID");
    return false;
  }
  for (int i = 0; i < num_vcpus_; i++) {
    vcpus_[i].cpuid = build_vcpu_cpuid(i);
    if (!vcpus_[i].cpuid)
      return false;
  }
#elif defined(__aarch64__)
  for (int i = 0; i < num_vcpus_; i++) {
    struct kvm_vcpu_init vcpu_init = {};
    if (ioctl(vm_fd_, KVM_ARM_PREFERRED_TARGET, &vcpu_init) < 0) {
      perror("KVM_ARM_PREFERRED_TARGET");
      return false;
    }
    vcpu_init.features[0] |= (1U << KVM_ARM_VCPU_PSCI_0_2);
    if (i > 0)
      vcpu_init.features[0] |= (1U << KVM_ARM_VCPU_POWER_OFF);
    if (ioctl(vcpus_[i].fd, KVM_ARM_VCPU_INIT, &vcpu_init) < 0) {
      perror("KVM_ARM_VCPU_INIT");
      return false;
    }
  }
  if (!setup_vgic())
    return false;
#endif

  return true;
}

bool Vmm::set_memslot(uint32_t slot, uint64_t gpa, void *hva, size_t len) {
  struct kvm_userspace_memory_region r = {};
  r.slot = slot;
  r.guest_phys_addr = gpa;
  r.memory_size = len;
  r.userspace_addr = (uint64_t)hva;
  // ioctl: KVM_SET_USER_MEMORY_REGION
  // Description: Maps a host virtual address (HVA) buffer into a guest physical address (GPA) slot.
  // Arch Support: All KVM architectures (x86, arm64, riscv, s390, etc.).
  // Important Notes: VM ioctl. Maps guest physical memory to userspace memory (memfd/mmap).
  // GPA and size must be page-aligned (4KB or huge pages). Setting memory_size to 0 removes the slot.
  if (ioctl(vm_fd_, KVM_SET_USER_MEMORY_REGION, &r) < 0) {
    perror("KVM_SET_USER_MEMORY_REGION");
    return false;
  }
  return true;
}

int Vmm::read_file(const char *path, void **buf, size_t *len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat(fd, &st) < 0 || st.st_size <= 0 || st.st_size > (512LL << 20)) {
    close(fd);
    return -1;
  }
  size_t fsz = (size_t)st.st_size;
  void *mem = malloc(fsz);
  if (!mem) {
    close(fd);
    return -1;
  }
  size_t done = 0;
  while (done < fsz) {
    ssize_t n = ::read(fd, (uint8_t *)mem + done, fsz - done);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      free(mem);
      close(fd);
      return -1;
    }
    if (n == 0)
      break;
    done += (size_t)n;
  }
  close(fd);
  if (done != fsz) {
    free(mem);
    return -1;
  }
  *buf = mem;
  *len = fsz;
  return 0;
}

// ---------------------------------------------------------------------------
// BIOS / FDT / boot
// ---------------------------------------------------------------------------

#if defined(__x86_64__)
static uint8_t table_checksum(const void *buf, size_t len) {
  const auto *p = (const uint8_t *)buf;
  uint8_t sum = 0;
  for (size_t i = 0; i < len; i++)
    sum = (uint8_t)(sum + p[i]);
  return (uint8_t)(0 - sum);
}

bool Vmm::setup_bios() {
  memset(gpa_ptr(BDA_START), 0, BDA_END - BDA_START + 1);
  memset(gpa_ptr(EBDA_START), 0, EBDA_END - EBDA_START + 1);
  memset(gpa_ptr(ACPI_TABLES_BEGIN), 0, ACPI_TABLES_SIZE);
  memset(gpa_ptr(MB_BIOS_BEGIN), 0, MB_BIOS_SIZE);
  memset(gpa_ptr(VGA_ROM_BEGIN), 0, VGA_ROM_END - VGA_ROM_BEGIN + 1);
  memcpy(gpa_ptr(MB_BIOS_BEGIN), bios_rom, bios_rom_size);
  setup_e820();
  setup_vga_rom();
  setup_mptable();
  setup_acpi();

  struct real_intr_desc fake = {
      .offset = BIOS_OFFSET__bios_intfake,
      .segment = (uint16_t)(MB_BIOS_BEGIN >> 4),
  };
  for (int i = 0; i < REAL_INTR_VECTORS; i++)
    ivt_[i] = fake;

  install_irq(0x10, MB_BIOS_BEGIN + BIOS_OFFSET__bios_int10,
              bios_rom + BIOS_OFFSET__bios_int10,
              BIOS_OFFSET__bios_int10_end - BIOS_OFFSET__bios_int10);
  install_irq(0x15, MB_BIOS_BEGIN + BIOS_OFFSET__bios_int15,
              bios_rom + BIOS_OFFSET__bios_int15,
              BIOS_OFFSET__bios_int15_end - BIOS_OFFSET__bios_int15);

  memcpy(gpa_ptr(REAL_MODE_IVT_BEGIN), ivt_, sizeof(ivt_));
  return true;
}

void Vmm::install_irq(uint16_t vec, unsigned long addr, const void *code,
                      size_t size) {
  memcpy(gpa_ptr(addr), code, size);
  ivt_[vec] = {(uint16_t)(addr - MB_BIOS_BEGIN),
               (uint16_t)(MB_BIOS_BEGIN >> 4)};
}

void Vmm::setup_e820() {
  auto *e820 = (struct e820map *)gpa_ptr(E820_MAP_START);
  auto *m = e820->map;
  unsigned i = 0;
  m[i++] = {REAL_MODE_IVT_BEGIN, EBDA_START - REAL_MODE_IVT_BEGIN, E820_RAM};
  m[i++] = {EBDA_START, VGA_RAM_BEGIN - EBDA_START, E820_RESERVED};
  m[i++] = {ACPI_TABLES_BEGIN, ACPI_TABLES_SIZE + MB_BIOS_SIZE, E820_RESERVED};
  m[i++] = {BZ_KERNEL_START, low_ram_bytes_ - BZ_KERNEL_START, E820_RAM};
  if (high_ram_bytes_ > 0) {
    m[i++] = {HIGH_RAM_BASE, high_ram_bytes_, E820_RAM};
  }
  e820->nr_map = i;
}

void Vmm::setup_vga_rom() {
  char *p = (char *)gpa_ptr(VGA_ROM_OEM_STRING);
  memset(p, 0, VGA_ROM_OEM_STRING_SIZE);
  strncpy(p, "KVM VESA", VGA_ROM_OEM_STRING_SIZE);
  auto *mode = (uint16_t *)gpa_ptr(VGA_ROM_MODES);
  mode[0] = 0x0112;
  mode[1] = 0xffff;
}

void Vmm::setup_mptable() {
  struct __attribute__((packed)) MpFloatPtr {
    char sig[4];
    uint32_t physptr;
    uint8_t length;
    uint8_t spec;
    uint8_t checksum;
    uint8_t feature[5];
  };
  struct __attribute__((packed)) MpConfigHdr {
    char sig[4];
    uint16_t length;
    uint8_t spec;
    uint8_t checksum;
    char oem[8];
    char product[12];
    uint32_t oemptr;
    uint16_t oemsize;
    uint16_t entry_count;
    uint32_t lapic_addr;
    uint16_t ext_len;
    uint8_t ext_checksum;
    uint8_t reserved;
  };
  struct __attribute__((packed)) MpProcEntry {
    uint8_t type;
    uint8_t apicid;
    uint8_t apicver;
    uint8_t cpuflag;
    uint32_t cpufeature;
    uint32_t featureflag;
    uint32_t reserved[2];
  };
  struct __attribute__((packed)) MpBusEntry {
    uint8_t type;
    uint8_t busid;
    char bustype[6];
  };
  struct __attribute__((packed)) MpIoApicEntry {
    uint8_t type;
    uint8_t apicid;
    uint8_t apicver;
    uint8_t flags;
    uint32_t apicaddr;
  };
  struct __attribute__((packed)) MpIntSrcEntry {
    uint8_t type;
    uint8_t irqtype;
    uint16_t irqflag;
    uint8_t srcbus;
    uint8_t srcbusirq;
    uint8_t dstapic;
    uint8_t dstirq;
  };

  uint8_t *base = gpa_to_hva(MPTABLE_ADDR, 0x1000);
  if (!base)
    return;
  auto *mpf = (MpFloatPtr *)base;
  memset(mpf, 0, sizeof(*mpf));
  memcpy(mpf->sig, "_MP_", 4);
  mpf->physptr = (uint32_t)(MPTABLE_ADDR + sizeof(MpFloatPtr));
  mpf->length = 1; // 16 bytes
  mpf->spec = 4;   // MP 1.4
  mpf->checksum = table_checksum(mpf, sizeof(*mpf));

  auto *hdr = (MpConfigHdr *)(base + sizeof(MpFloatPtr));
  uint8_t *cur = (uint8_t *)(hdr + 1);
  uint16_t entries = 0;

  uint8_t ioapic_id = (uint8_t)(num_vcpus_ < 254 ? num_vcpus_ : 254);

  // Processors
  for (int i = 0; i < num_vcpus_; i++) {
    auto *cpu = (MpProcEntry *)cur;
    memset(cpu, 0, sizeof(*cpu));
    cpu->type = 0;
    cpu->apicid = (uint8_t)i;
    cpu->apicver = 0x14;
    cpu->cpuflag = (uint8_t)(0x01 | (i == 0 ? 0x02 : 0x00));
    cpu->cpufeature = 0x00000600;
    cpu->featureflag = 0x00000201;
    cur += sizeof(*cpu);
    entries++;
  }

  // ISA bus (bus 0)
  {
    auto *bus = (MpBusEntry *)cur;
    memset(bus, 0, sizeof(*bus));
    bus->type = 1;
    bus->busid = 0;
    memcpy(bus->bustype, "ISA   ", 6);
    cur += sizeof(*bus);
    entries++;
  }

  // I/O APIC
  {
    auto *ioa = (MpIoApicEntry *)cur;
    memset(ioa, 0, sizeof(*ioa));
    ioa->type = 2;
    ioa->apicid = ioapic_id;
    ioa->apicver = 0x11;
    ioa->flags = 0x01;
    ioa->apicaddr = 0xFEC00000U;
    cur += sizeof(*ioa);
    entries++;
  }

  // ISA interrupt assignments (IRQ 0 -> IOAPIC pin 2, skip cascade IRQ 2)
  for (int irq = 0; irq < 16; irq++) {
    if (irq == 2)
      continue;
    auto *src = (MpIntSrcEntry *)cur;
    memset(src, 0, sizeof(*src));
    src->type = 3;
    src->irqtype = 0; // INT
    src->irqflag = 0; // conforms to ISA
    src->srcbus = 0;
    src->srcbusirq = (uint8_t)irq;
    src->dstapic = ioapic_id;
    src->dstirq = (uint8_t)(irq == 0 ? 2 : irq);
    cur += sizeof(*src);
    entries++;
  }

  // Local APIC ExtINT (LINT0) and NMI (LINT1)
  {
    auto *l0 = (MpIntSrcEntry *)cur;
    memset(l0, 0, sizeof(*l0));
    l0->type = 4;
    l0->irqtype = 3; // ExtINT
    l0->dstapic = 0xFF;
    l0->dstirq = 0;
    cur += sizeof(*l0);
    entries++;

    auto *l1 = (MpIntSrcEntry *)cur;
    memset(l1, 0, sizeof(*l1));
    l1->type = 4;
    l1->irqtype = 1; // NMI
    l1->dstapic = 0xFF;
    l1->dstirq = 1;
    cur += sizeof(*l1);
    entries++;
  }

  memset(hdr, 0, sizeof(*hdr));
  memcpy(hdr->sig, "PCMP", 4);
  hdr->length = (uint16_t)(cur - (uint8_t *)hdr);
  hdr->spec = 4;
  memcpy(hdr->oem, "VMTAINER", 8);
  memcpy(hdr->product, "KVM         ", 12);
  hdr->entry_count = entries;
  hdr->lapic_addr = 0xFEE00000U;
  hdr->checksum = table_checksum(hdr, hdr->length);
}

void Vmm::setup_acpi() {
  struct __attribute__((packed)) AcpiSdtHdr {
    char sig[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_revision;
    char creator_id[4];
    uint32_t creator_revision;
  };
  struct __attribute__((packed)) AcpiRsdp {
    char sig[8];
    uint8_t checksum;
    char oem_id[6];
    uint8_t revision;
    uint32_t rsdt_addr;
    uint32_t length;
    uint64_t xsdt_addr;
    uint8_t ext_checksum;
    uint8_t reserved[3];
  };
  struct __attribute__((packed)) AcpiGas {
    uint8_t space_id;
    uint8_t bit_width;
    uint8_t bit_offset;
    uint8_t access_size;
    uint64_t address;
  };
  struct __attribute__((packed)) AcpiMadtHdr {
    AcpiSdtHdr hdr;
    uint32_t lapic_addr;
    uint32_t flags;
  };
  struct __attribute__((packed)) AcpiMadtLapic {
    uint8_t type;
    uint8_t length;
    uint8_t processor_id;
    uint8_t apic_id;
    uint32_t flags;
  };
  struct __attribute__((packed)) AcpiMadtIoApic {
    uint8_t type;
    uint8_t length;
    uint8_t ioapic_id;
    uint8_t reserved;
    uint32_t ioapic_addr;
    uint32_t gsi_base;
  };
  struct __attribute__((packed)) AcpiMadtIso {
    uint8_t type;
    uint8_t length;
    uint8_t bus;
    uint8_t source;
    uint32_t gsi;
    uint16_t flags;
  };
  struct __attribute__((packed)) AcpiMadtNmi {
    uint8_t type;
    uint8_t length;
    uint8_t acpi_processor_uid;
    uint16_t flags;
    uint8_t lint;
  };

  auto fill_hdr = [](AcpiSdtHdr *h, const char *sig, uint32_t len, uint8_t rev) {
    memset(h, 0, sizeof(*h));
    memcpy(h->sig, sig, 4);
    h->length = len;
    h->revision = rev;
    memcpy(h->oem_id, "VMTNR ", 6);
    memcpy(h->oem_table_id, "VMTAINER", 8);
    h->oem_revision = 1;
    memcpy(h->creator_id, "VMTN", 4);
    h->creator_revision = 1;
  };

  uint8_t *acpi_base = gpa_to_hva(ACPI_TABLES_BEGIN, ACPI_TABLES_SIZE);
  if (!acpi_base)
    return;

  uint64_t cur_gpa = ACPI_TABLES_BEGIN;
  auto alloc_tbl = [&](size_t sz) -> uint64_t {
    cur_gpa = (cur_gpa + 15ULL) & ~15ULL;
    uint64_t g = cur_gpa;
    cur_gpa += sz;
    return g;
  };
  auto acpi_ptr = [&](uint64_t gpa) -> uint8_t * {
    return acpi_base + (gpa - ACPI_TABLES_BEGIN);
  };

  // Reserve RSDP at ACPI_TABLES_BEGIN
  uint64_t rsdp_gpa = alloc_tbl(sizeof(AcpiRsdp));

  // DSDT: minimal AML defining \_S5_ = {0, 0, 0, 0}
  static const uint8_t s5_aml[] = {
      0x08, '_', 'S', '5', '_', 0x12, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00};
  uint32_t dsdt_len = (uint32_t)(sizeof(AcpiSdtHdr) + sizeof(s5_aml));
  uint64_t dsdt_gpa = alloc_tbl(dsdt_len);
  {
    uint8_t *p = acpi_ptr(dsdt_gpa);
    fill_hdr((AcpiSdtHdr *)p, "DSDT", dsdt_len, 2);
    memcpy(p + sizeof(AcpiSdtHdr), s5_aml, sizeof(s5_aml));
    ((AcpiSdtHdr *)p)->checksum = table_checksum(p, dsdt_len);
  }

  // FADT (ACPI 5.0, 276 bytes, HW_REDUCED_ACPI + RESET_REG_SUP)
  constexpr uint32_t FADT_LEN = 276;
  uint64_t fadt_gpa = alloc_tbl(FADT_LEN);
  {
    uint8_t *p = acpi_ptr(fadt_gpa);
    memset(p, 0, FADT_LEN);
    fill_hdr((AcpiSdtHdr *)p, "FACP", FADT_LEN, 5);
    uint32_t dsdt32 = (uint32_t)dsdt_gpa;
    memcpy(p + 40, &dsdt32, sizeof(dsdt32));
    uint32_t flags = (1U << 20) | (1U << 10); // HW_REDUCED_ACPI | RESET_REG_SUP
    memcpy(p + 112, &flags, sizeof(flags));
    AcpiGas reset_reg = {1 /* System I/O */, 8, 0, 1, RESET_PORT_CF9};
    memcpy(p + 116, &reset_reg, sizeof(reset_reg));
    p[128] = 0x06; // reset_value
    uint64_t dsdt64 = dsdt_gpa;
    memcpy(p + 140, &dsdt64, sizeof(dsdt64));
    ((AcpiSdtHdr *)p)->checksum = table_checksum(p, FADT_LEN);
  }

  // MADT (LAPICs + IOAPIC + ISO IRQ0->GSI2 + LAPIC NMI)
  uint32_t madt_len = (uint32_t)(sizeof(AcpiMadtHdr) +
                                 (size_t)num_vcpus_ * sizeof(AcpiMadtLapic) +
                                 sizeof(AcpiMadtIoApic) + sizeof(AcpiMadtIso) +
                                 sizeof(AcpiMadtNmi));
  uint64_t madt_gpa = alloc_tbl(madt_len);
  {
    uint8_t *p = acpi_ptr(madt_gpa);
    memset(p, 0, madt_len);
    auto *m = (AcpiMadtHdr *)p;
    fill_hdr(&m->hdr, "APIC", madt_len, 3);
    m->lapic_addr = 0xFEE00000U;
    m->flags = 1; // PCAT_COMPAT
    uint8_t *c = p + sizeof(AcpiMadtHdr);

    for (int i = 0; i < num_vcpus_; i++) {
      auto *la = (AcpiMadtLapic *)c;
      la->type = 0;
      la->length = sizeof(*la);
      la->processor_id = (uint8_t)i;
      la->apic_id = (uint8_t)i;
      la->flags = 1; // enabled
      c += sizeof(*la);
    }

    auto *ioa = (AcpiMadtIoApic *)c;
    ioa->type = 1;
    ioa->length = sizeof(*ioa);
    ioa->ioapic_id = (uint8_t)(num_vcpus_ < 254 ? num_vcpus_ : 254);
    ioa->ioapic_addr = 0xFEC00000U;
    ioa->gsi_base = 0;
    c += sizeof(*ioa);

    auto *iso = (AcpiMadtIso *)c;
    iso->type = 2;
    iso->length = sizeof(*iso);
    iso->bus = 0;
    iso->source = 0;
    iso->gsi = 2;
    iso->flags = 0;
    c += sizeof(*iso);

    auto *nmi = (AcpiMadtNmi *)c;
    nmi->type = 4;
    nmi->length = sizeof(*nmi);
    nmi->acpi_processor_uid = 0xFF;
    nmi->flags = 0;
    nmi->lint = 1;

    m->hdr.checksum = table_checksum(p, madt_len);
  }

  // RSDT (32-bit entries: FADT, MADT)
  uint32_t rsdt_len = (uint32_t)(sizeof(AcpiSdtHdr) + 2 * sizeof(uint32_t));
  uint64_t rsdt_gpa = alloc_tbl(rsdt_len);
  {
    uint8_t *p = acpi_ptr(rsdt_gpa);
    fill_hdr((AcpiSdtHdr *)p, "RSDT", rsdt_len, 1);
    uint32_t ents[2] = {(uint32_t)fadt_gpa, (uint32_t)madt_gpa};
    memcpy(p + sizeof(AcpiSdtHdr), ents, sizeof(ents));
    ((AcpiSdtHdr *)p)->checksum = table_checksum(p, rsdt_len);
  }

  // XSDT (64-bit entries: FADT, MADT)
  uint32_t xsdt_len = (uint32_t)(sizeof(AcpiSdtHdr) + 2 * sizeof(uint64_t));
  uint64_t xsdt_gpa = alloc_tbl(xsdt_len);
  {
    uint8_t *p = acpi_ptr(xsdt_gpa);
    fill_hdr((AcpiSdtHdr *)p, "XSDT", xsdt_len, 1);
    uint64_t ents[2] = {fadt_gpa, madt_gpa};
    memcpy(p + sizeof(AcpiSdtHdr), ents, sizeof(ents));
    ((AcpiSdtHdr *)p)->checksum = table_checksum(p, xsdt_len);
  }

  // RSDP
  auto *rsdp = (AcpiRsdp *)acpi_ptr(rsdp_gpa);
  memset(rsdp, 0, sizeof(*rsdp));
  memcpy(rsdp->sig, "RSD PTR ", 8);
  memcpy(rsdp->oem_id, "VMTNR ", 6);
  rsdp->revision = 2;
  rsdp->rsdt_addr = (uint32_t)rsdt_gpa;
  rsdp->length = sizeof(AcpiRsdp);
  rsdp->xsdt_addr = xsdt_gpa;
  rsdp->checksum = table_checksum(rsdp, 20);
  rsdp->ext_checksum = table_checksum(rsdp, sizeof(AcpiRsdp));
}

bool Vmm::load_vmlinux_elf(const void *buf, size_t len) {
  if (len < sizeof(Elf64_Ehdr)) {
    fprintf(stderr, "vmlinux ELF too small\n");
    return false;
  }
  Elf64_Ehdr ehdr;
  memcpy(&ehdr, buf, sizeof(ehdr));
  if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
      ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
      ehdr.e_machine != EM_X86_64) {
    fprintf(stderr, "unsupported ELF kernel (expected ELF64 x86_64)\n");
    return false;
  }
  if (ehdr.e_phnum == 0 || ehdr.e_phnum > 64 ||
      ehdr.e_phentsize != sizeof(Elf64_Phdr) ||
      ehdr.e_phoff > len ||
      (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr) > len - ehdr.e_phoff) {
    fprintf(stderr, "invalid vmlinux ELF program headers\n");
    return false;
  }

  for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
    Elf64_Phdr ph;
    memcpy(&ph, (const uint8_t *)buf + ehdr.e_phoff + i * sizeof(Elf64_Phdr),
           sizeof(ph));
    if (ph.p_type != PT_LOAD || ph.p_memsz == 0)
      continue;
    if (ph.p_filesz > ph.p_memsz || ph.p_offset > len ||
        ph.p_filesz > len - ph.p_offset) {
      fprintf(stderr, "invalid vmlinux PT_LOAD segment %u\n", i);
      return false;
    }
    uint64_t dst_gpa = ph.p_paddr;
    if (dst_gpa == 0 && ph.p_vaddr >= 0xffffffff80000000ULL)
      dst_gpa = ph.p_vaddr - 0xffffffff80000000ULL;
    uint8_t *dst = gpa_to_hva(dst_gpa, ph.p_memsz);
    if (!dst) {
      fprintf(stderr, "vmlinux segment %u (gpa=0x%llx sz=0x%llx) exceeds guest RAM\n",
              i, (unsigned long long)dst_gpa, (unsigned long long)ph.p_memsz);
      return false;
    }
    if (ph.p_filesz > 0)
      memcpy(dst, (const uint8_t *)buf + ph.p_offset, ph.p_filesz);
    if (ph.p_memsz > ph.p_filesz)
      memset(dst + ph.p_filesz, 0, ph.p_memsz - ph.p_filesz);
  }

  uint64_t entry = ehdr.e_entry;
  if (entry >= 0xffffffff80000000ULL)
    entry -= 0xffffffff80000000ULL;
  if (!gpa_to_hva(entry, 16)) {
    fprintf(stderr, "invalid vmlinux entry point 0x%llx\n",
            (unsigned long long)entry);
    return false;
  }

  // Write kernel command line
  uint8_t *cmd_dst = gpa_to_hva(BOOT_CMDLINE_OFFSET, 4096);
  if (!cmd_dst)
    return false;
  memset(cmd_dst, 0, 4096);
  strncpy((char *)cmd_dst, cmdline_, 4095);

  // Build Linux x86_64 zero page (struct boot_params) at ZERO_PAGE_GPA (0x7000)
  uint8_t *zp_mem = gpa_to_hva(ZERO_PAGE_GPA, 4096);
  if (!zp_mem)
    return false;
  memset(zp_mem, 0, 4096);
  auto *bp = (struct boot_params *)zp_mem;
  bp->hdr.header = 0x53726448; // "HdrS"
  bp->hdr.version = 0x020f;
  bp->hdr.type_of_loader = 0xff;
  bp->hdr.boot_flag = 0xaa55;
  bp->hdr.loadflags = LOADED_HIGH | CAN_USE_HEAP;
  bp->hdr.cmd_line_ptr = BOOT_CMDLINE_OFFSET;
  bp->hdr.cmdline_size = 4095;
  bp->hdr.kernel_alignment = 0x200000;

  unsigned ne = 0;
  bp->e820_table[ne++] = {REAL_MODE_IVT_BEGIN, EBDA_START - REAL_MODE_IVT_BEGIN, E820_RAM};
  bp->e820_table[ne++] = {EBDA_START, VGA_RAM_BEGIN - EBDA_START, E820_RESERVED};
  bp->e820_table[ne++] = {ACPI_TABLES_BEGIN, ACPI_TABLES_SIZE + MB_BIOS_SIZE, E820_RESERVED};
  bp->e820_table[ne++] = {BZ_KERNEL_START, low_ram_bytes_ - BZ_KERNEL_START, E820_RAM};
  if (high_ram_bytes_ > 0) {
    bp->e820_table[ne++] = {HIGH_RAM_BASE, high_ram_bytes_, E820_RAM};
  }
  bp->e820_entries = (uint8_t)ne;

  // Build 64-bit GDT at GDT_GPA (0x0500):
  // [0]=null, [1]=null, [2]=0x10 64-bit code, [3]=0x18 64-bit data
  uint64_t *gdt = (uint64_t *)gpa_to_hva(GDT_GPA, 32);
  if (!gdt)
    return false;
  gdt[0] = 0;
  gdt[1] = 0;
  gdt[2] = 0x00af9b000000ffffULL; // CS64 (selector 0x10)
  gdt[3] = 0x00cf93000000ffffULL; // DS   (selector 0x18)

  // Build 4 GiB identity-mapped 4-level page tables (2 MiB pages) at PML4_GPA (0x9000..0xEFFF)
  uint8_t *pt_base = gpa_to_hva(PML4_GPA, 6 * 4096);
  if (!pt_base)
    return false;
  memset(pt_base, 0, 6 * 4096);
  uint64_t *pml4 = (uint64_t *)(pt_base + 0 * 4096);
  uint64_t *pdpt = (uint64_t *)(pt_base + 1 * 4096);
  pml4[0] = (PML4_GPA + 4096ULL) | 0x3ULL; // Present | RW
  for (int g = 0; g < 4; g++) {
    uint64_t pd_gpa = PML4_GPA + (uint64_t)(2 + g) * 4096ULL;
    pdpt[g] = pd_gpa | 0x3ULL;
    uint64_t *pd = (uint64_t *)(pt_base + (size_t)(2 + g) * 4096);
    for (int e = 0; e < 512; e++) {
      uint64_t phys = ((uint64_t)g << 30) | ((uint64_t)e << 21);
      pd[e] = phys | 0x83ULL; // Present | RW | PS (2 MiB)
    }
  }

  is_elf_kernel_ = true;
  elf_entry_gpa_ = entry;
  printf("[VMM] loaded ELF64 vmlinux (entry=0x%llx)\n",
         (unsigned long long)elf_entry_gpa_);
  return true;
}

bool Vmm::load_bzimage(const char *path) {
  void *buf = nullptr;
  size_t len = 0;
  if (read_file(path, &buf, &len) < 0) {
    perror("read kernel");
    return false;
  }

  // Auto-detect uncompressed ELF64 vmlinux vs compressed bzImage
  if (len >= SELFMAG && memcmp(buf, ELFMAG, SELFMAG) == 0) {
    bool ok = load_vmlinux_elf(buf, len);
    free(buf);
    return ok;
  }

  if (len < sizeof(struct boot_params)) {
    fprintf(stderr, "bzImage too small\n");
    free(buf);
    return false;
  }

  struct boot_params bp;
  memcpy(&bp, buf, sizeof(bp));
  if (bp.hdr.header != 0x53726448) {
    fprintf(stderr, "not a bzImage\n");
    free(buf);
    return false;
  }

  uint16_t ss =
      bp.hdr.setup_sects ? bp.hdr.setup_sects : BZ_DEFAULT_SETUP_SECTS;
  size_t setup_sz = ((size_t)ss + 1) * 512ULL;
  if (setup_sz >= len || setup_sz > 0x10000ULL) {
    fprintf(stderr, "invalid bzImage setup size\n");
    free(buf);
    return false;
  }
  size_t kernel_sz = len - setup_sz;
  uint8_t *setup_dst = gpa_to_hva(BOOT_LOADER_SELECTOR * 16ULL, setup_sz);
  uint8_t *kern_dst = gpa_to_hva(BZ_KERNEL_START, kernel_sz);
  if (!setup_dst || !kern_dst) {
    fprintf(stderr, "bzImage exceeds guest low RAM\n");
    free(buf);
    return false;
  }
  memcpy(setup_dst, buf, setup_sz);
  memcpy(kern_dst, (uint8_t *)buf + setup_sz, kernel_sz);
  free(buf);

  // Patch boot params in guest memory
  size_t cm = bp.hdr.cmdline_size ? bp.hdr.cmdline_size : 1024;
  if (cm > 4096)
    cm = 4096;
  memset(gpa_ptr(BOOT_CMDLINE_OFFSET), 0, cm);
  strncpy((char *)gpa_ptr(BOOT_CMDLINE_OFFSET), cmdline_, cm - 1);

  auto *kb = (struct boot_params *)gpa_ptr(BOOT_LOADER_SELECTOR * 16ULL);
  kb->hdr.cmd_line_ptr = BOOT_CMDLINE_OFFSET;
  kb->hdr.type_of_loader = 0xff;
  kb->hdr.heap_end_ptr = 0xfe00;
  kb->hdr.loadflags &= ~KASLR_FLAG;
  kb->hdr.loadflags |= CAN_USE_HEAP;
  kb->hdr.vid_mode = 0;
  return true;
}

bool Vmm::load_initrd(const char *path) {
  if (!path || !path[0] || strcmp(path, "none") == 0)
    return true;
  void *buf = nullptr;
  size_t len = 0;
  if (read_file(path, &buf, &len) < 0) {
    perror("read initrd");
    return false;
  }

  uint64_t top = std::min<uint64_t>(low_ram_bytes_, 0x37000000ULL);
  if (len + 0x100000ULL > top) {
    fprintf(stderr, "initrd too large for low RAM\n");
    free(buf);
    return false;
  }
  uint64_t addr = (top - len) & ~0xfffffULL;
  memcpy(gpa_ptr(addr), buf, len);
  free(buf);

  uint64_t bp_gpa = is_elf_kernel_ ? ZERO_PAGE_GPA : (BOOT_LOADER_SELECTOR * 16ULL);
  auto *kb = (struct boot_params *)gpa_ptr(bp_gpa);
  kb->hdr.ramdisk_image = (uint32_t)addr;
  kb->hdr.ramdisk_size = (uint32_t)len;
  return true;
}

bool Vmm::setup_cpu() {
  int bsp_fd = vcpus_[0].fd;
  struct kvm_sregs sregs;
  ioctl(bsp_fd, KVM_GET_SREGS, &sregs);

  if (is_elf_kernel_) {
    // 64-bit direct long-mode entry (Linux x86_64 startup_64 protocol)
    sregs.cs = {};
    sregs.cs.base = 0;
    sregs.cs.limit = 0xffffffffU;
    sregs.cs.selector = 0x10;
    sregs.cs.type = 11; // Execute/Read, accessed
    sregs.cs.present = 1;
    sregs.cs.dpl = 0;
    sregs.cs.db = 0;
    sregs.cs.s = 1;
    sregs.cs.l = 1;
    sregs.cs.g = 1;

    struct kvm_segment data_seg = {};
    data_seg.base = 0;
    data_seg.limit = 0xffffffffU;
    data_seg.selector = 0x18;
    data_seg.type = 3; // Read/Write, accessed
    data_seg.present = 1;
    data_seg.dpl = 0;
    data_seg.db = 1;
    data_seg.s = 1;
    data_seg.l = 0;
    data_seg.g = 1;

    sregs.ds = sregs.es = sregs.fs = sregs.gs = sregs.ss = data_seg;
    sregs.gdt.base = GDT_GPA;
    sregs.gdt.limit = 31;
    sregs.idt.base = 0;
    sregs.idt.limit = 0;
    sregs.cr0 = 0x80050033ULL; // PE | MP | ET | NE | WP | AM | PG
    sregs.cr3 = PML4_GPA;
    sregs.cr4 = 0x20ULL;       // PAE
    sregs.efer = 0x500ULL;     // LME | LMA
  } else {
    sregs.cs.base = BOOT_LOADER_SELECTOR * 16ULL;
    sregs.cs.selector = BOOT_LOADER_SELECTOR;
    sregs.cs.limit = 0xffff;
    sregs.cs.type = 0xb;
    sregs.cs.present = 1;
    sregs.cs.dpl = sregs.cs.db = sregs.cs.l = sregs.cs.g = 0;
    sregs.cs.s = 1;

    sregs.ds = sregs.es = sregs.fs = sregs.gs = sregs.ss = sregs.cs;
    sregs.ds.type = sregs.es.type = sregs.fs.type = 0x3;
    sregs.gs.type = sregs.ss.type = 0x3;
    sregs.ds.db = sregs.es.db = sregs.fs.db = 1;
    sregs.gs.db = sregs.ss.db = 1;
    sregs.ss.base = sregs.ss.selector * 16ULL;
    sregs.idt.limit = sregs.gdt.limit = 0xffff;
    sregs.idt.base = sregs.gdt.base = 0;
    sregs.cr0 = 0x10;
    sregs.cr3 = sregs.cr4 = sregs.efer = 0;
  }

  if (ioctl(bsp_fd, KVM_SET_SREGS, &sregs) < 0) {
    perror("KVM_SET_SREGS");
    return false;
  }

  struct kvm_regs regs = {};
  if (is_elf_kernel_) {
    regs.rip = elf_entry_gpa_;
    regs.rsi = ZERO_PAGE_GPA;
    regs.rsp = 0x8ff0;
    regs.rflags = 0x2;
  } else {
    regs.rip = 0x0200;
    regs.rsp = BOOT_LOADER_SP;
    regs.rflags = 0x2;
  }
  if (ioctl(bsp_fd, KVM_SET_REGS, &regs) < 0) {
    perror("KVM_SET_REGS");
    return false;
  }

  for (int i = 0; i < num_vcpus_; i++) {
    if (ioctl(vcpus_[i].fd, KVM_SET_CPUID2, vcpus_[i].cpuid) < 0) {
      perror("KVM_SET_CPUID2");
      return false;
    }
    if (i > 0) {
      struct kvm_mp_state mp = {};
      mp.mp_state = KVM_MP_STATE_UNINITIALIZED;
      if (ioctl(vcpus_[i].fd, KVM_SET_MP_STATE, &mp) < 0) {
        perror("KVM_SET_MP_STATE (AP)");
        return false;
      }
    }
  }
  return true;
}
#elif defined(__aarch64__)
bool Vmm::setup_bios() {
  // No BIOS on ARM64; Device Tree (FDT) is generated in setup_cpu().
  return true;
}

bool Vmm::load_bzimage(const char *path) {
  void *buf = nullptr;
  size_t len = 0;
  if (read_file(path, &buf, &len) < 0) {
    perror("read kernel");
    return false;
  }
  if (len < 64) {
    fprintf(stderr, "arm64 kernel image too small\n");
    free(buf);
    return false;
  }

  struct Arm64ImageHdr {
    uint32_t code0;
    uint32_t code1;
    uint64_t text_offset;
    uint64_t image_size;
    uint64_t flags;
    uint64_t res2;
    uint64_t res3;
    uint64_t res4;
    uint32_t magic;
    uint32_t res5;
  };
  auto *hdr = (const Arm64ImageHdr *)buf;
  uint64_t text_offset = 0x80000ULL;
  if (hdr->magic == 0x644d5241U) { // "ARM\x64"
    if (hdr->text_offset != 0 || hdr->image_size != 0)
      text_offset = hdr->text_offset;
  }

  if (text_offset + len > ram_bytes_) {
    fprintf(stderr, "arm64 kernel exceeds guest RAM\n");
    free(buf);
    return false;
  }

  kernel_entry_gpa_ = RAM_BASE_GPA + text_offset;
  memcpy(gpa_ptr(kernel_entry_gpa_), buf, len);
  free(buf);
  return true;
}

bool Vmm::load_initrd(const char *path) {
  if (!path || !path[0] || strcmp(path, "none") == 0)
    return true;
  void *buf = nullptr;
  size_t len = 0;
  if (read_file(path, &buf, &len) < 0) {
    perror("read initrd");
    return false;
  }

  uint64_t top = RAM_BASE_GPA + ram_bytes_ - ARM64_FDT_MAX_SIZE;
  uint64_t addr = (top - len) & ~0xfffffULL;
  memcpy(gpa_ptr(addr), buf, len);
  free(buf);

  initrd_start_gpa_ = addr;
  initrd_end_gpa_ = addr + len;
  return true;
}

bool Vmm::setup_fdt() {
  fdt_gpa_ = (RAM_BASE_GPA + ram_bytes_ - ARM64_FDT_MAX_SIZE) & ~0xfffULL;
  void *fdt = gpa_ptr(fdt_gpa_);

  if (fdt_create(fdt, ARM64_FDT_MAX_SIZE) < 0)
    return false;
  if (fdt_finish_reservemap(fdt) < 0)
    return false;

  // Root node
  fdt_begin_node(fdt, "");
  fdt_property_string(fdt, "compatible", "linux,dummy-virt");
  fdt_property_u32(fdt, "#address-cells", 2);
  fdt_property_u32(fdt, "#size-cells", 2);
  fdt_property_u32(fdt, "interrupt-parent", 1);

  // /chosen
  fdt_begin_node(fdt, "chosen");
  fdt_property_string(fdt, "bootargs", cmdline_);
  fdt_property_string(fdt, "stdout-path", "/uart@9000000");
  if (initrd_end_gpa_ > initrd_start_gpa_) {
    fdt_property_u64(fdt, "linux,initrd-start", initrd_start_gpa_);
    fdt_property_u64(fdt, "linux,initrd-end", initrd_end_gpa_);
  }
  fdt_end_node(fdt);

  // /memory
  fdt_begin_node(fdt, "memory@40000000");
  fdt_property_string(fdt, "device_type", "memory");
  uint64_t mem_reg[2] = {cpu_to_fdt64(RAM_BASE_GPA), cpu_to_fdt64(ram_bytes_)};
  fdt_property(fdt, "reg", mem_reg, sizeof(mem_reg));
  fdt_end_node(fdt);

  // /cpus
  fdt_begin_node(fdt, "cpus");
  fdt_property_u32(fdt, "#address-cells", 1);
  fdt_property_u32(fdt, "#size-cells", 0);
  for (int i = 0; i < num_vcpus_; i++) {
    char cname[32];
    snprintf(cname, sizeof(cname), "cpu@%d", i);
    fdt_begin_node(fdt, cname);
    fdt_property_string(fdt, "device_type", "cpu");
    fdt_property_string(fdt, "compatible", "arm,arm-v8");
    fdt_property_string(fdt, "enable-method", "psci");
    fdt_property_u32(fdt, "reg", (uint32_t)i);
    fdt_end_node(fdt);
  }
  fdt_end_node(fdt);

  // /psci
  fdt_begin_node(fdt, "psci");
  fdt_property_string(fdt, "compatible", "arm,psci-0.2");
  fdt_property_string(fdt, "method", "hvc");
  fdt_end_node(fdt);

  // /intc (GICv3 or GICv2)
  fdt_begin_node(fdt, "intc@8000000");
  if (vgic_type_ == KVM_DEV_TYPE_ARM_VGIC_V3) {
    fdt_property_string(fdt, "compatible", "arm,gic-v3");
    uint64_t gic_reg[4] = {
        cpu_to_fdt64(ARM64_GIC_DIST_GPA), cpu_to_fdt64(ARM64_GIC_DIST_SIZE),
        cpu_to_fdt64(ARM64_GIC_REDIST_GPA),
        cpu_to_fdt64(ARM64_GIC_REDIST_SIZE * (uint64_t)num_vcpus_)};
    fdt_property(fdt, "reg", gic_reg, sizeof(gic_reg));
  } else {
    fdt_property_string(fdt, "compatible", "arm,cortex-a15-gic");
    uint64_t gic_reg[4] = {
        cpu_to_fdt64(ARM64_GIC_DIST_GPA), cpu_to_fdt64(ARM64_GIC_DIST_SIZE),
        cpu_to_fdt64(ARM64_GIC_CPU_GPA), cpu_to_fdt64(ARM64_GIC_CPU_SIZE)};
    fdt_property(fdt, "reg", gic_reg, sizeof(gic_reg));
  }
  fdt_property(fdt, "interrupt-controller", nullptr, 0);
  fdt_property_u32(fdt, "#interrupt-cells", 3);
  fdt_property_u32(fdt, "phandle", 1);
  fdt_end_node(fdt);

  // /timer (ARMv8 architected timer: PPIs 13, 14, 11, 10)
  fdt_begin_node(fdt, "timer");
  fdt_property_string(fdt, "compatible", "arm,armv8-timer");
  fdt_property(fdt, "always-on", nullptr, 0);
  uint32_t timer_irqs[12] = {
      cpu_to_fdt32(1), cpu_to_fdt32(13), cpu_to_fdt32(0x108),
      cpu_to_fdt32(1), cpu_to_fdt32(14), cpu_to_fdt32(0x108),
      cpu_to_fdt32(1), cpu_to_fdt32(11), cpu_to_fdt32(0x108),
      cpu_to_fdt32(1), cpu_to_fdt32(10), cpu_to_fdt32(0x108)};
  fdt_property(fdt, "interrupts", timer_irqs, sizeof(timer_irqs));
  fdt_end_node(fdt);

  // /apb-pclk (dummy clock for UART)
  fdt_begin_node(fdt, "apb-pclk");
  fdt_property_string(fdt, "compatible", "fixed-clock");
  fdt_property_u32(fdt, "#clock-cells", 0);
  fdt_property_u32(fdt, "clock-frequency", 1843200);
  fdt_property_u32(fdt, "phandle", 2);
  fdt_end_node(fdt);

  // /uart@9000000 (16550A MMIO UART)
  fdt_begin_node(fdt, "uart@9000000");
  fdt_property_string(fdt, "compatible", "ns16550a");
  uint64_t uart_reg[2] = {cpu_to_fdt64(ARM64_UART_MMIO_GPA),
                          cpu_to_fdt64(ARM64_UART_MMIO_SIZE)};
  fdt_property(fdt, "reg", uart_reg, sizeof(uart_reg));
  fdt_property_u32(fdt, "clock-frequency", 1843200);
  fdt_property_u32(fdt, "reg-shift", 0);
  fdt_property_u32(fdt, "reg-io-width", 1);
  uint32_t uart_irq[3] = {cpu_to_fdt32(0), cpu_to_fdt32(ARM64_UART_IRQ),
                          cpu_to_fdt32(1)};
  fdt_property(fdt, "interrupts", uart_irq, sizeof(uart_irq));
  fdt_end_node(fdt);

  fdt_end_node(fdt); // end root

  if (fdt_finish(fdt) < 0)
    return false;
  if (fdt_open_into(fdt, fdt, ARM64_FDT_MAX_SIZE) < 0)
    return false;
  if (fdt_pack(fdt) < 0)
    return false;

  return true;
}

bool Vmm::setup_cpu() {
  if (!setup_fdt()) {
    fprintf(stderr, "setup_fdt failed\n");
    return false;
  }

  auto set_core_reg = [&](uint64_t offset_u64, uint64_t val) -> bool {
    struct kvm_one_reg reg = {};
    reg.id = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM_CORE | offset_u64;
    reg.addr = (uint64_t)&val;
    if (ioctl(vcpus_[0].fd, KVM_SET_ONE_REG, &reg) < 0) {
      perror("KVM_SET_ONE_REG");
      return false;
    }
    return true;
  };

  uint64_t pstate = PSR_MODE_EL1h | PSR_F_BIT | PSR_I_BIT | PSR_A_BIT | PSR_D_BIT;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.pstate), pstate))
    return false;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.regs[0]), fdt_gpa_))
    return false;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.regs[1]), 0))
    return false;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.regs[2]), 0))
    return false;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.regs[3]), 0))
    return false;
  if (!set_core_reg(KVM_REG_ARM_CORE_REG(regs.pc), kernel_entry_gpa_))
    return false;

  return true;
}
#endif

// ---------------------------------------------------------------------------
// Serial (16550 UART)
// ---------------------------------------------------------------------------

void Vmm::serial_in(uint16_t port, uint8_t *data) {
  std::lock_guard<std::mutex> lk(serial_mtx_);
  bool dlab = uart_lcr_ & 0x80;
  switch (port) {
  case 0x3f8:
    *data = dlab ? uart_dll_ : 0;
    break;
  case 0x3f9:
    *data = dlab ? uart_dlh_ : uart_ier_;
    break;
  case 0x3fa:
    *data = (uart_ier_ & 2) ? 0x02 : 0x01;
    break;
  case 0x3fb:
    *data = uart_lcr_;
    break;
  case 0x3fc:
    *data = uart_mcr_;
    break;
  case 0x3fd:
    *data = uart_lsr_;
    break;
  case 0x3fe:
    *data = uart_msr_;
    break;
  case 0x3ff:
    *data = uart_scr_;
    break;
  default:
    *data = 0;
    break;
  }
}

void Vmm::serial_out(uint16_t port, uint8_t data) {
  std::lock_guard<std::mutex> lk(serial_mtx_);
  bool dlab = uart_lcr_ & 0x80;
  switch (port) {
  case 0x3f8:
    if (dlab) {
      uart_dll_ = data;
      break;
    }
    if (data == '\n') {
      if (timing_entrypoint_ && serial_line_buf_.rfind("VMTAINER:", 0) == 0) {
        printf("[+%6.2fms] %s\n", ms_since_start(), serial_line_buf_.c_str());
      } else {
        printf("%s\n", serial_line_buf_.c_str());
      }
      fflush(stdout);
      if (timing_entrypoint_ && !entrypoint_measured_) {
        if (serial_line_buf_.find("VMTAINER: running entrypoint") !=
            std::string::npos) {
          entrypoint_measured_ = true;
          struct timespec now;
          clock_gettime(CLOCK_MONOTONIC, &now);
          long us_total = (now.tv_sec - t_cmd_start_.tv_sec) * 1000000L +
                          (now.tv_nsec - t_cmd_start_.tv_nsec) / 1000L;
          long us_guest = (now.tv_sec - t_vcpu_start_.tv_sec) * 1000000L +
                          (now.tv_nsec - t_vcpu_start_.tv_nsec) / 1000L;
          long us_vmm = us_total > us_guest ? us_total - us_guest : 0;
          time_to_entrypoint_ms_ = us_total / 1000.0;

          printf(
              "\n[VMM] ====================================================\n");
          printf("[VMM] TIME TO START OF ENTRYPOINT EXECUTION: %.2fms\n",
                 us_total / 1000.0);
          printf("[VMM]   - VMM setup & snapshot restore:        %.2fms\n",
                 us_vmm / 1000.0);
          printf("[VMM]   - Guest mount & init to entrypoint:    %.2fms\n",
                 us_guest / 1000.0);
          printf(
              "[VMM] ====================================================\n\n");
          fflush(stdout);
        }
      }
      serial_line_buf_.clear();
    } else if (serial_line_buf_.size() < 1024) {
      serial_line_buf_ += (char)data;
    }
    {
      // Pulse IRQ 4 (COM1 UART 16550 transmit buffer empty)
      set_irq_line(4, 1);
      set_irq_line(4, 0);
    }
    break;
  case 0x3f9:
    if (dlab) {
      uart_dlh_ = data;
    } else {
      uint8_t prev = uart_ier_;
      uart_ier_ = data;
      if ((uart_ier_ & 0x02) && !(prev & 0x02)) {
        set_irq_line(4, 1);
        set_irq_line(4, 0);
      }
    }
    break;
  case 0x3fa:
    uart_fcr_ = data;
    break;
  case 0x3fb:
    uart_lcr_ = data;
    break;
  case 0x3fc:
    uart_mcr_ = data;
    break;
  case 0x3ff:
    uart_scr_ = data;
    break;
  default:
    break;
  }
}

// ---------------------------------------------------------------------------
// Multi-vCPU run loop
// ---------------------------------------------------------------------------

static void vcpu_sigusr1_handler(int) {
  // No-op: interrupts KVM_RUN with EINTR
}

struct VcpuThreadArg {
  Vmm *vmm;
  int vcpu_id;
};

void *Vmm::vcpu_thread_func(void *arg) {
  auto *a = (VcpuThreadArg *)arg;
  Vmm *vmm = a->vmm;
  int id = a->vcpu_id;
  delete a;
  vmm->vcpu_loop(id);
  return nullptr;
}

void Vmm::request_stop(int exit_code) {
  bool expected = false;
  if (vm_stop_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
    vm_exit_code_.store(exit_code, std::memory_order_release);
    pthread_t self = pthread_self();
    for (int i = 0; i < num_vcpus_; i++) {
      if (vcpus_[i].thread_started && !pthread_equal(vcpus_[i].thread, self)) {
        pthread_kill(vcpus_[i].thread, SIGUSR1);
      }
    }
  }
}

int Vmm::vcpu_loop(int vcpu_id) {
  int fd = vcpus_[vcpu_id].fd;
  struct kvm_run *run = vcpus_[vcpu_id].run;
  int consecutive_hlt_eintr = 0;

  while (!vm_stop_.load(std::memory_order_acquire)) {
    if (vcpu_id == 0)
      check_virtio_irqs();

    if (ioctl(fd, KVM_RUN, 0) < 0) {
      if (errno == EAGAIN)
        continue;
      if (errno == EINTR) {
        if (vm_stop_.load(std::memory_order_acquire))
          break;
#if defined(__x86_64__)
        if (vcpu_id == 0) {
          struct kvm_regs regs;
          ioctl(fd, KVM_GET_REGS, &regs);
          if (!(regs.rflags & 0x200)) {
            struct kvm_mp_state mp = {};
            if (ioctl(fd, KVM_GET_MP_STATE, &mp) == 0 &&
                mp.mp_state == KVM_MP_STATE_HALTED) {
              if (++consecutive_hlt_eintr >= 2) {
                request_stop(0);
                break;
              }
            } else {
              consecutive_hlt_eintr = 0;
            }
          } else {
            consecutive_hlt_eintr = 0;
          }
        }
#endif
        continue;
      }
      perror("KVM_RUN");
      request_stop(-1);
      return -1;
    }
    consecutive_hlt_eintr = 0;

    switch (run->exit_reason) {

    case KVM_EXIT_IO: {
      auto *p = (uint8_t *)run + run->io.data_offset;
      uint16_t port = run->io.port;

      if (run->io.direction == KVM_EXIT_IO_OUT) {
        if (port >= 0x3f8 && port <= 0x3ff && run->io.size == 1) {
          for (uint32_t i = 0; i < run->io.count; i++)
            serial_out(port, p[i]);
        } else if (port == SHUTDOWN_PORT && run->io.size >= 1 && p[0] == 0xfe) {
          request_stop(0);
          return 0;
        } else if (port == RESET_PORT_CF9 && run->io.size >= 1 &&
                   (p[0] & 0x06) == 0x06) {
          request_stop(0);
          return 0;
        } else if (port == ACPI_PM1A_PORT && run->io.size >= 2) {
          uint16_t val = 0;
          memcpy(&val, p, 2);
          if (val & 0x2000) {
            request_stop(0);
            return 0;
          }
        }
      } else {
        if (port >= 0x3f8 && port <= 0x3ff)
          serial_in(port, p);
        else
          memset(p, 0, run->io.size * run->io.count);
      }
      break;
    }

    case KVM_EXIT_MMIO: {
      uint64_t addr = run->mmio.phys_addr;
      uint32_t len = run->mmio.len;

      // Snapshot signal device
      if (run->mmio.is_write && addr == MMIO_SIGNAL_GPA) {
        uint32_t val = 0;
        memcpy(&val, run->mmio.data, len < 4 ? len : 4);
        if (val == MMIO_SIGNAL_MAGIC) {
          if (ignore_next_signal_) {
            ignore_next_signal_ = false;
          } else {
            request_stop(1);
            return 1;
          }
        }
        break;
      }

#if defined(__aarch64__)
      // ARM64 16550A MMIO UART region
      if (addr >= ARM64_UART_MMIO_GPA &&
          addr < ARM64_UART_MMIO_GPA + ARM64_UART_MMIO_SIZE) {
        uint16_t port = (uint16_t)(0x3f8 + (addr - ARM64_UART_MMIO_GPA));
        if (run->mmio.is_write) {
          if (port >= 0x3f8 && port <= 0x3ff)
            serial_out(port, run->mmio.data[0]);
        } else {
          memset(run->mmio.data, 0, len);
          if (port >= 0x3f8 && port <= 0x3ff)
            serial_in(port, run->mmio.data);
        }
        break;
      }
#endif

      // Virtio-fs MMIO region
      if (addr >= VIRTIO_MMIO_GPA &&
          addr < VIRTIO_MMIO_GPA + VIRTIO_MMIO_SIZE) {
        uint64_t off = addr - VIRTIO_MMIO_GPA;
        if (run->mmio.is_write)
          virtio_mmio_write(off, run->mmio.data, len);
        else
          virtio_mmio_read(off, run->mmio.data, len);
        break;
      }

      // Virtio-net MMIO region
      if (addr >= VIRTIO_NET_MMIO_GPA &&
          addr < VIRTIO_NET_MMIO_GPA + VIRTIO_NET_MMIO_SIZE) {
        uint64_t off = addr - VIRTIO_NET_MMIO_GPA;
        if (run->mmio.is_write)
          net_mmio_write(off, run->mmio.data, len);
        else
          net_mmio_read(off, run->mmio.data, len);
        break;
      }

      // Virtio-blk MMIO regions
      if (num_blk_devs_ > 0 && addr >= BLK_MMIO_BASE_GPA &&
          addr < BLK_MMIO_BASE_GPA + (uint64_t)num_blk_devs_ * BLK_MMIO_SIZE) {
        int idx = (int)((addr - BLK_MMIO_BASE_GPA) / BLK_MMIO_SIZE);
        uint64_t off = addr - (BLK_MMIO_BASE_GPA + (uint64_t)idx * BLK_MMIO_SIZE);
        if (run->mmio.is_write)
          blk_mmio_write(idx, off, run->mmio.data, len);
        else
          blk_mmio_read(idx, off, run->mmio.data, len);
        break;
      }

      // Unknown MMIO -- return 0xff for reads
      if (!run->mmio.is_write)
        memset(run->mmio.data, 0xff, len);
      break;
    }

#if defined(__x86_64__)
    case KVM_EXIT_HLT: {
      if (vcpu_id == 0) {
        struct kvm_regs hlt_regs;
        ioctl(fd, KVM_GET_REGS, &hlt_regs);
        if (!(hlt_regs.rflags & 0x200)) {
          request_stop(0);
          return 0;
        }
      }
      break;
    }
#endif
    case KVM_EXIT_SHUTDOWN:
    case KVM_EXIT_SYSTEM_EVENT:
      request_stop(0);
      return 0;

    case KVM_EXIT_FAIL_ENTRY:
      fprintf(stderr, "vCPU %d FAIL_ENTRY: 0x%llx\n", vcpu_id,
              (unsigned long long)
                  run->fail_entry.hardware_entry_failure_reason);
      request_stop(-1);
      return -1;

    case KVM_EXIT_INTERNAL_ERROR:
      fprintf(stderr, "vCPU %d INTERNAL_ERROR: suberror=%u ndata=%u\n", vcpu_id,
              run->internal.suberror, run->internal.ndata);
      for (uint32_t di = 0; di < run->internal.ndata; di++) {
        fprintf(stderr, "  data[%u] = 0x%llx\n", di,
                (unsigned long long)run->internal.data[di]);
      }
      request_stop(-1);
      return -1;

    default:
      break;
    }
  }
  return vm_exit_code_.load(std::memory_order_acquire);
}

int Vmm::run() {
  struct sigaction sa = {};
  sa.sa_handler = vcpu_sigusr1_handler;
  sa.sa_flags = 0; // No SA_RESTART so KVM_RUN returns EINTR
  sigaction(SIGUSR1, &sa, nullptr);

  vm_stop_.store(false, std::memory_order_release);
  vm_exit_code_.store(0, std::memory_order_release);

  vcpu_thread_ = pthread_self();
  vcpus_[0].thread = vcpu_thread_;
  vcpus_[0].thread_started = true;

  for (int i = 1; i < num_vcpus_; i++) {
    auto *arg = new VcpuThreadArg{this, i};
    if (pthread_create(&vcpus_[i].thread, nullptr, vcpu_thread_func, arg) == 0) {
      vcpus_[i].thread_started = true;
    } else {
      delete arg;
      perror("pthread_create vcpu");
      request_stop(-1);
      break;
    }
  }

  vcpu_loop(0);

  // Ensure all AP threads are woken and joined before returning
  request_stop(vm_exit_code_.load(std::memory_order_acquire));
  for (int i = 1; i < num_vcpus_; i++) {
    if (vcpus_[i].thread_started) {
      pthread_kill(vcpus_[i].thread, SIGUSR1);
      pthread_join(vcpus_[i].thread, nullptr);
      vcpus_[i].thread_started = false;
    }
  }
  vcpus_[0].thread_started = false;
  return vm_exit_code_.load(std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// Snapshot -- save (in-memory)
// ---------------------------------------------------------------------------

bool Vmm::save_snapshot(Snapshot &snap) {
  int vcpu_fd = vcpus_[0].fd;
  auto &h = snap.hdr;
  memset(&h, 0, sizeof(h));
  h.magic = SNAP_MAGIC;
  h.version = SNAP_VERSION;
  h.ram_mb = ram_mb_;

  // ioctl: KVM_GET_VCPU_EVENTS
  if (ioctl(vcpu_fd, KVM_GET_VCPU_EVENTS, &h.events) < 0) {
    perror("get events");
    return false;
  }
  // ioctl: KVM_GET_MP_STATE
  if (ioctl(vcpu_fd, KVM_GET_MP_STATE, &h.mp_state) < 0) {
    perror("get mp_state");
    return false;
  }

#if defined(__x86_64__)
  // vCPU registers
  if (ioctl(vcpu_fd, KVM_GET_REGS, &h.regs) < 0) {
    perror("get regs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_GET_SREGS, &h.sregs) < 0) {
    perror("get sregs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_GET_LAPIC, &h.lapic) < 0) {
    perror("get lapic");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_GET_XCRS, &h.xcrs) < 0) {
    perror("get xcrs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_GET_DEBUGREGS, &h.debugregs) < 0) {
    perror("get debugregs");
    return false;
  }

  // VM-global state
  // ioctl: KVM_GET_CLOCK
  // Description: Reads the current VM system clock (kvmclock monotonic nanoseconds base).
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Preserves time continuity across snapshot save/restore.
  if (ioctl(vm_fd_, KVM_GET_CLOCK, &h.clock) < 0) {
    perror("get clock");
    return false;
  }
  // ioctl: KVM_GET_PIT2
  // Description: Reads internal state of the in-kernel 8254 PIT (channels, counter, load time).
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Saves timer channels and periodic tick schedules.
  if (ioctl(vm_fd_, KVM_GET_PIT2, &h.pit) < 0) {
    perror("get pit");
    return false;
  }

  // ioctl: KVM_GET_IRQCHIP
  // Description: Reads in-kernel interrupt controller state (master PIC, slave PIC, IOAPIC).
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Caller sets chip_id (KVM_IRQCHIP_PIC_MASTER, PIC_SLAVE, IOAPIC).
  h.pic_master.chip_id = KVM_IRQCHIP_PIC_MASTER;
  h.pic_slave.chip_id = KVM_IRQCHIP_PIC_SLAVE;
  h.ioapic.chip_id = KVM_IRQCHIP_IOAPIC;
  if (ioctl(vm_fd_, KVM_GET_IRQCHIP, &h.pic_master) < 0) {
    perror("get pic0");
    return false;
  }
  if (ioctl(vm_fd_, KVM_GET_IRQCHIP, &h.pic_slave) < 0) {
    perror("get pic1");
    return false;
  }
  if (ioctl(vm_fd_, KVM_GET_IRQCHIP, &h.ioapic) < 0) {
    perror("get ioapic");
    return false;
  }

  int tsc = ioctl(vcpu_fd, KVM_GET_TSC_KHZ, 0);
  h.tsc_khz = (tsc > 0) ? (uint32_t)tsc : 0;
  h.cpuid_nent = cpuid_->nent;
  h.num_msrs = num_msrs_;
  h.xsave_size = XSAVE_SIZE;
#elif defined(__aarch64__)
  h.vgic_type = vgic_type_;
  if (vgic_fd_ >= 0 && vgic_type_ == KVM_DEV_TYPE_ARM_VGIC_V3) {
    struct kvm_device_attr save_attr = {};
    save_attr.group = KVM_DEV_ARM_VGIC_GRP_CTRL;
    save_attr.attr = KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES;
    ioctl(vgic_fd_, KVM_SET_DEVICE_ATTR, &save_attr);
  }

  struct kvm_reg_list dummy_list = {};
  dummy_list.n = 0;
  if (ioctl(vcpu_fd, KVM_GET_REG_LIST, &dummy_list) < 0 && errno != E2BIG) {
    perror("KVM_GET_REG_LIST count");
    return false;
  }
  size_t rlsz = sizeof(struct kvm_reg_list) + dummy_list.n * sizeof(uint64_t);
  auto *rlist = (struct kvm_reg_list *)calloc(1, rlsz);
  rlist->n = dummy_list.n;
  if (ioctl(vcpu_fd, KVM_GET_REG_LIST, rlist) < 0) {
    perror("KVM_GET_REG_LIST");
    free(rlist);
    return false;
  }

  snap.one_regs.clear();
  snap.one_regs.reserve(rlist->n);
  for (uint64_t i = 0; i < rlist->n; i++) {
    uint64_t reg_id = rlist->reg[i];
    uint64_t size_mask = reg_id & KVM_REG_SIZE_MASK;
    if (size_mask != KVM_REG_SIZE_U32 && size_mask != KVM_REG_SIZE_U64 &&
        size_mask != KVM_REG_SIZE_U128)
      continue;

    Arm64OneReg entry = {};
    entry.id = reg_id;
    struct kvm_one_reg oreg = {};
    oreg.id = reg_id;
    oreg.addr = (uint64_t)&entry.val[0];
    if (ioctl(vcpu_fd, KVM_GET_ONE_REG, &oreg) == 0) {
      snap.one_regs.push_back(entry);
    }
  }
  free(rlist);
  h.num_one_regs = (uint32_t)snap.one_regs.size();
#endif

  // Virtio device state
  h.vdev_status = vdev_status_;
  h.vdrv_features_lo = (uint32_t)(vdrv_features_ & 0xFFFFFFFF);
  h.vdrv_features_hi = (uint32_t)(vdrv_features_ >> 32);
  h.num_vqs = NUM_QUEUES;
  for (int i = 0; i < NUM_QUEUES; i++) {
    h.vq_state[i].num = vqs_[i].num;
    h.vq_state[i].ready = vqs_[i].ready;
    h.vq_state[i].desc = vqs_[i].desc;
    h.vq_state[i].driver = vqs_[i].driver;
    h.vq_state[i].device = vqs_[i].device;
  }

  // Virtio-net device state
  h.net_status = net_status_;
  h.net_drv_features_lo = (uint32_t)(net_drv_features_ & 0xFFFFFFFF);
  h.net_drv_features_hi = (uint32_t)(net_drv_features_ >> 32);
  h.net_num_vqs = NET_NUM_QUEUES;
  for (int i = 0; i < NET_NUM_QUEUES; i++) {
    h.net_vq_state[i].num = net_vqs_[i].num;
    h.net_vq_state[i].ready = net_vqs_[i].ready;
    h.net_vq_state[i].desc = net_vqs_[i].desc;
    h.net_vq_state[i].driver = net_vqs_[i].driver;
    h.net_vq_state[i].device = net_vqs_[i].device;
  }
  memcpy(h.net_mac, net_config_.mac, 6);

#if defined(__x86_64__)
  // XSAVE
  memset(snap.xsave, 0, XSAVE_SIZE);
  // ioctl: KVM_GET_XSAVE2 / KVM_GET_XSAVE
  // Description: Reads extended processor registers (FPU, MMX, SSE, AVX, AVX-512, PKRU).
  // Arch Support: x86 only.
  // Important Notes: vCPU ioctl. KVM_GET_XSAVE2 adapts to CPU feature size; falls back
  // to KVM_GET_XSAVE if unsupported on older host kernels.
#ifdef KVM_GET_XSAVE2
  if (ioctl(vcpu_fd, KVM_GET_XSAVE2, snap.xsave) < 0)
#endif
  {
    if (ioctl(vcpu_fd, KVM_GET_XSAVE, snap.xsave) < 0) {
      perror("get xsave");
      return false;
    }
  }

  // CPUID
  snap.cpuid.resize(cpuid_->nent);
  memcpy(snap.cpuid.data(), cpuid_->entries,
         cpuid_->nent * sizeof(kvm_cpuid_entry2));

  // MSRs
  size_t msz = sizeof(kvm_msrs) + num_msrs_ * sizeof(kvm_msr_entry);
  auto *msrs = (kvm_msrs *)calloc(1, msz);
  msrs->nmsrs = num_msrs_;
  for (uint32_t i = 0; i < num_msrs_; i++)
    msrs->entries[i].index = msr_list_[i];
  ioctl(vcpu_fd, KVM_GET_MSRS, msrs);
  snap.msrs.assign(msrs->entries, msrs->entries + num_msrs_);
  free(msrs);
#endif

  // Guest RAM -- mmap a private copy
  snap.ram_size = ram_bytes_;
  snap.ram = mmap(nullptr, ram_bytes_, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (snap.ram == MAP_FAILED) {
    perror("mmap snap ram");
    return false;
  }
  memcpy(snap.ram, ram_, ram_bytes_);

  return true;
}

// ---------------------------------------------------------------------------
// userfaultfd Demand-Paged Restore
// ---------------------------------------------------------------------------

bool Vmm::init_uffd() {
  uffd_ = syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
  if (uffd_ < 0) {
    DBG("init_uffd: userfaultfd syscall failed: %s", strerror(errno));
    return false;
  }

  struct uffdio_api api = {};
  api.api = UFFD_API;
  api.features = 0;
  // ioctl: UFFDIO_API
  // Description: Initiates userfaultfd API handshake and negotiates feature flags with the kernel.
  // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
  // Important Notes: userfaultfd ioctl. Must be called immediately after userfaultfd syscall.
  if (ioctl(uffd_, UFFDIO_API, &api) < 0) {
    DBG("init_uffd: UFFDIO_API failed: %s", strerror(errno));
    close(uffd_);
    uffd_ = -1;
    return false;
  }

  struct uffdio_register reg = {};
  reg.range.start = (uint64_t)ram_;
  reg.range.len = ram_bytes_;
  reg.mode = UFFDIO_REGISTER_MODE_MISSING;
  // ioctl: UFFDIO_REGISTER
  // Description: Registers a virtual memory address range to intercept page faults via userfaultfd.
  // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
  // Important Notes: userfaultfd ioctl. UFFDIO_REGISTER_MODE_MISSING traps reads/writes to unpopulated pages.
  if (ioctl(uffd_, UFFDIO_REGISTER, &reg) < 0) {
    DBG("init_uffd: UFFDIO_REGISTER failed: %s", strerror(errno));
    close(uffd_);
    uffd_ = -1;
    return false;
  }

  uffd_wakeup_fd_ = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  DBG("init_uffd: registered userfaultfd on [%p, %p) sz=%zuMB", ram_,
      (char *)ram_ + ram_bytes_, ram_bytes_ >> 20);
  return true;
}

void Vmm::start_uffd_thread() {
  if (uffd_ < 0 || uffd_running_.load())
    return;
  uffd_running_.store(true);
  pthread_create(&uffd_thread_, nullptr, uffd_worker_func, this);
}

void *Vmm::uffd_worker_func(void *arg) {
  auto *vmm = (Vmm *)arg;
  vmm->uffd_worker();
  return nullptr;
}

void Vmm::uffd_worker() {
  struct pollfd pfds[2];
  pfds[0].fd = uffd_;
  pfds[0].events = POLLIN;
  pfds[1].fd = uffd_wakeup_fd_;
  pfds[1].events = POLLIN;

  constexpr size_t PAGE = 4096;
  size_t total_faults = 0;

  while (uffd_running_.load(std::memory_order_relaxed)) {
    int pr = poll(pfds, 2, -1);
    if (pr <= 0) {
      if (pr < 0 && errno == EINTR)
        continue;
      break;
    }

    if (pfds[1].revents & POLLIN) {
      break;
    }

    if (!(pfds[0].revents & POLLIN))
      continue;

    struct uffd_msg msg;
    ssize_t n = read(uffd_, &msg, sizeof(msg));
    if (n <= 0) {
      if (n < 0 && (errno == EAGAIN || errno == EINTR))
        continue;
      break;
    }

    if (msg.event == UFFD_EVENT_PAGEFAULT) {
      uint64_t fault_addr = msg.arg.pagefault.address & ~(PAGE - 1);
      if (fault_addr < (uint64_t)ram_ ||
          fault_addr >= (uint64_t)ram_ + ram_bytes_) {
        fprintf(stderr, "[UFFD] fault out of bounds: 0x%lx\n",
                (unsigned long)fault_addr);
        continue;
      }

      uint64_t offset = fault_addr - (uint64_t)ram_;
      size_t page_idx = offset / PAGE;

      bool is_dirty = false;
      if (!snap_bitmap_buf_.empty() && page_idx < snap_total_pages_) {
        if (snap_bitmap_buf_[page_idx / 8] & (1 << (page_idx & 7))) {
          is_dirty = true;
        }
      }

      if (is_dirty && snap_ram_) {
        struct uffdio_copy copy = {};
        copy.src = (uint64_t)(snap_ram_ + offset);
        copy.dst = fault_addr;
        copy.len = PAGE;
        copy.mode = 0;
        copy.copy = 0;
        // ioctl: UFFDIO_COPY
        // Description: Resolves a missing page fault by copying 4KB from snapshot memory and resuming the vCPU.
        // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
        // Important Notes: userfaultfd ioctl. Atomic copy and mapping of a dirty page into guest RAM.
        while (ioctl(uffd_, UFFDIO_COPY, &copy) < 0) {
          if (errno == EAGAIN)
            continue;
          if (errno != EEXIST)
            perror("UFFDIO_COPY");
          break;
        }
        total_faults++;
        uffd_fault_count_.store(total_faults, std::memory_order_relaxed);
      } else {
        struct uffdio_zeropage zero = {};
        zero.range.start = fault_addr;
        zero.range.len = PAGE;
        zero.mode = 0;
        // ioctl: UFFDIO_ZEROPAGE
        // Description: Resolves a missing page fault on clean memory by mapping a kernel zero-page directly.
        // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
        // Important Notes: userfaultfd ioctl. Maps zero-filled pages without userspace memory copying.
        while (ioctl(uffd_, UFFDIO_ZEROPAGE, &zero) < 0) {
          if (errno == EAGAIN)
            continue;
          if (errno != EEXIST)
            perror("UFFDIO_ZEROPAGE");
          break;
        }
        total_faults++;
        uffd_fault_count_.store(total_faults, std::memory_order_relaxed);
      }
    }
  }

  uffd_fault_count_.store(total_faults, std::memory_order_relaxed);
  DBG("uffd_worker: finished, handled %zu page faults (%zu KB)", total_faults,
      total_faults * 4);
}

// ---------------------------------------------------------------------------
// Snapshot -- restore (from in-memory Snapshot)
// ---------------------------------------------------------------------------

bool Vmm::restore_snapshot(const Snapshot &snap) {
  const auto &h = snap.hdr;
  DBG("restore_snapshot: magic=0x%lx ver=%u ram_mb=%u bitmap=%u bytes", h.magic,
      h.version, h.ram_mb, h.bitmap_bytes);
  if (h.magic != SNAP_MAGIC || h.version != SNAP_VERSION ||
      h.ram_mb != ram_mb_) {
    fprintf(stderr, "bad snapshot\n");
    return false;
  }

  struct timespec ts0, ts1, ts2;
  clock_gettime(CLOCK_MONOTONIC, &ts0);

  // Restore guest RAM
  if (use_uffd_ && !midway_uffd_ && uffd_ >= 0) {
    if (!snap_ram_) {
      snap_ram_ = (const uint8_t *)snap.ram;
      snap_bitmap_buf_ = snap.dirty_bitmap;
      snap_total_pages_ = ram_bytes_ / 4096;
    }

    constexpr size_t PAGE = 4096;
    size_t total_pages = ram_bytes_ / PAGE;
    const uint8_t *src = snap_ram_;

    auto prefault_gpa = [&](uint64_t gpa) {
      uint8_t *hva = gpa_to_hva(gpa, 1);
      if (!hva)
        return;
      uint64_t fault_addr = ((uint64_t)hva) & ~(PAGE - 1);
      uint64_t offset = fault_addr - (uint64_t)ram_;
      size_t page_idx = offset / PAGE;
      bool is_dirty = false;
      if (!snap_bitmap_buf_.empty() && page_idx < total_pages) {
        if (snap_bitmap_buf_[page_idx / 8] & (1 << (page_idx & 7)))
          is_dirty = true;
      }
      if (is_dirty && src) {
        struct uffdio_copy copy = {};
        copy.src = (uint64_t)(src + offset);
        copy.dst = fault_addr;
        copy.len = PAGE;
        // ioctl: UFFDIO_COPY
        // Description: Pre-populates virtqueue ring pages from snapshot memory prior to vCPU resume.
        // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
        // Important Notes: userfaultfd ioctl. Prevents vhost-user deadlocks on descriptor rings.
        ioctl(uffd_, UFFDIO_COPY, &copy);
      } else {
        struct uffdio_zeropage zero = {};
        zero.range.start = fault_addr;
        zero.range.len = PAGE;
        // ioctl: UFFDIO_ZEROPAGE
        // Description: Pre-maps clean virtqueue ring pages with kernel zero-fill.
        // Arch Support: Linux generic (all architectures supporting CONFIG_USERFAULTFD).
        // Important Notes: userfaultfd ioctl. Maps unwritten ring pages before execution begins.
        ioctl(uffd_, UFFDIO_ZEROPAGE, &zero);
      }
    };

    // Pre-fault virtqueue rings for virtio-fs
    for (uint32_t i = 0; i < NUM_QUEUES && i < h.num_vqs; i++) {
      if (h.vq_state[i].num > 0) {
        prefault_gpa(h.vq_state[i].desc);
        prefault_gpa(h.vq_state[i].driver);
        prefault_gpa(h.vq_state[i].device);
      }
    }
    // Pre-fault virtqueue rings for virtio-net
    for (uint32_t i = 0; i < NET_NUM_QUEUES && i < h.net_num_vqs; i++) {
      if (h.net_vq_state[i].num > 0) {
        prefault_gpa(h.net_vq_state[i].desc);
        prefault_gpa(h.net_vq_state[i].driver);
        prefault_gpa(h.net_vq_state[i].device);
      }
    }

    start_uffd_thread();
    DBG("restore: uffd demand-paged restore active (rings pre-faulted)");
  } else {
    constexpr size_t PAGE = 4096;
    const uint8_t *src = (const uint8_t *)snap.ram;
    uint8_t *dst = (uint8_t *)ram_;
    size_t total_pages = ram_bytes_ / PAGE;

    if (!snap.dirty_bitmap.empty()) {
      constexpr size_t CHUNK_PAGES = 256; // 1MB per chunk
      size_t num_chunks = (total_pages + CHUNK_PAGES - 1) / CHUNK_PAGES;
      std::atomic<size_t> chunk_idx{0};

      struct SharedCopyContext {
        const uint8_t *src;
        uint8_t *dst;
        const uint8_t *bitmap;
        size_t total_pages;
        size_t num_chunks;
        std::atomic<size_t> *chunk_idx;
        std::atomic<size_t> total_dirty{0};
      } ctx;

      ctx.src = src;
      ctx.dst = dst;
      ctx.bitmap = snap.dirty_bitmap.data();
      ctx.total_pages = total_pages;
      ctx.num_chunks = num_chunks;
      ctx.chunk_idx = &chunk_idx;

      auto dynamic_copy_worker = [](void *arg) -> void * {
        auto *c = (SharedCopyContext *)arg;
        size_t local_dirty = 0;
        while (true) {
          size_t ch = c->chunk_idx->fetch_add(1, std::memory_order_relaxed);
          if (ch >= c->num_chunks)
            break;

          size_t pg_start = ch * CHUNK_PAGES;
          size_t pg_end = std::min(pg_start + CHUNK_PAGES, c->total_pages);
          size_t pg = pg_start;

          while (pg < pg_end) {
            if (!(c->bitmap[pg / 8] & (1 << (pg & 7)))) {
              pg++;
              continue;
            }
            size_t run_start = pg;
            while (pg < pg_end && (c->bitmap[pg / 8] & (1 << (pg & 7)))) {
              pg++;
            }
            size_t run_len = pg - run_start;
            local_dirty += run_len;
            memcpy(c->dst + run_start * 4096, c->src + run_start * 4096,
                   run_len * 4096);
          }
        }
        c->total_dirty.fetch_add(local_dirty, std::memory_order_relaxed);
        return nullptr;
      };

      int NUM_COPY_THREADS = copy_threads_ > 0 ? copy_threads_ : 4;
      if (NUM_COPY_THREADS > 8)
        NUM_COPY_THREADS = 8;
      std::vector<pthread_t> threads(NUM_COPY_THREADS - 1);

      for (int t = 0; t < NUM_COPY_THREADS - 1; t++) {
        pthread_create(&threads[t], nullptr, dynamic_copy_worker, &ctx);
      }
      // Main thread participates in copying
      dynamic_copy_worker(&ctx);

      for (int t = 0; t < NUM_COPY_THREADS - 1; t++) {
        pthread_join(threads[t], nullptr);
      }
      size_t dirty_count = ctx.total_dirty.load();

      DBG("restore: bitmap copy %zu/%zu pages (%zuKB) [%d threads, dynamic "
          "coalesced]",
          dirty_count, total_pages, dirty_count * 4, NUM_COPY_THREADS);
    } else {
      for (size_t off = 0; off < ram_bytes_; off += PAGE) {
        const uint64_t *p = (const uint64_t *)(src + off);
        uint64_t acc = 0;
        for (size_t w = 0; w < PAGE / sizeof(uint64_t); w += 8)
          acc |= p[w] | p[w + 1] | p[w + 2] | p[w + 3] | p[w + 4] | p[w + 5] |
                 p[w + 6] | p[w + 7];
        if (acc)
          memcpy(dst + off, src + off, PAGE);
      }
    }

    if (midway_uffd_) {
      if (!init_uffd()) {
        fprintf(stderr, "[VMM] midway uffd: init_uffd failed: %s\n",
                strerror(errno));
      } else {
        start_uffd_thread();
        DBG("restore: midway uffd active (snapshot copied upfront, remainder "
            "via uffd)");
      }
    }
  }

  clock_gettime(CLOCK_MONOTONIC, &ts1);

  int vcpu_fd = vcpus_[0].fd;
#if defined(__x86_64__)
  // Restore CPUID
  size_t csz = sizeof(kvm_cpuid2) + h.cpuid_nent * sizeof(kvm_cpuid_entry2);
  free(cpuid_);
  cpuid_ = (kvm_cpuid2 *)calloc(1, csz);
  cpuid_->nent = h.cpuid_nent;
  memcpy(cpuid_->entries, snap.cpuid.data(),
         h.cpuid_nent * sizeof(kvm_cpuid_entry2));

  if (h.tsc_khz > 0) {
    ioctl(vcpu_fd, KVM_SET_TSC_KHZ, (unsigned long)h.tsc_khz);
  }

  if (ioctl(vcpu_fd, KVM_SET_CPUID2, cpuid_) < 0) {
    perror("set cpuid");
    return false;
  }
#endif

  if (ioctl(vcpu_fd, KVM_SET_MP_STATE, &h.mp_state) < 0) {
    perror("set mp_state");
    return false;
  }

#if defined(__x86_64__)
  if (ioctl(vcpu_fd, KVM_SET_SREGS, &h.sregs) < 0) {
    perror("set sregs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_SET_REGS, &h.regs) < 0) {
    perror("set regs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_SET_XCRS, &h.xcrs) < 0) {
    perror("set xcrs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_SET_XSAVE, (void *)snap.xsave) < 0) {
    perror("set xsave");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_SET_DEBUGREGS, &h.debugregs) < 0) {
    perror("set debugregs");
    return false;
  }
  if (ioctl(vcpu_fd, KVM_SET_LAPIC, &h.lapic) < 0) {
    perror("set lapic");
    return false;
  }
#elif defined(__aarch64__)
  for (const auto &entry : snap.one_regs) {
    struct kvm_one_reg oreg = {};
    oreg.id = entry.id;
    oreg.addr = (uint64_t)&entry.val[0];
    ioctl(vcpu_fd, KVM_SET_ONE_REG, &oreg);
  }
#endif

  if (ioctl(vcpu_fd, KVM_SET_VCPU_EVENTS, &h.events) < 0) {
    perror("set events");
    return false;
  }

#if defined(__x86_64__)
  // MSRs
  size_t msz = sizeof(kvm_msrs) + h.num_msrs * sizeof(kvm_msr_entry);
  auto *msrs = (kvm_msrs *)calloc(1, msz);
  msrs->nmsrs = h.num_msrs;
  memcpy(msrs->entries, snap.msrs.data(), h.num_msrs * sizeof(kvm_msr_entry));
  ioctl(vcpu_fd, KVM_SET_MSRS, msrs);
  free(msrs);

  // IRQ chips
  // ioctl: KVM_SET_IRQCHIP
  // Description: Restores internal states of master PIC, slave PIC, and IOAPIC from snapshot.
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Restores interrupt redirection tables, masks, and request registers.
  if (ioctl(vm_fd_, KVM_SET_IRQCHIP, &h.pic_master) < 0) {
    perror("set pic0");
    return false;
  }
  if (ioctl(vm_fd_, KVM_SET_IRQCHIP, &h.pic_slave) < 0) {
    perror("set pic1");
    return false;
  }
  if (ioctl(vm_fd_, KVM_SET_IRQCHIP, &h.ioapic) < 0) {
    perror("set ioapic");
    return false;
  }
  // ioctl: KVM_SET_CLOCK
  // Description: Restores the guest monotonic system clock base to eliminate time jumps.
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Sets kvmclock nanoseconds base to the saved snapshot timestamp.
  if (ioctl(vm_fd_, KVM_SET_CLOCK, &h.clock) < 0) {
    perror("set clock");
    return false;
  }
  // ioctl: KVM_SET_PIT2
  // Description: Restores the in-kernel 8254 Programmable Interval Timer (PIT) state.
  // Arch Support: x86 only.
  // Important Notes: VM ioctl. Restores timer counter reload values, channels, and gating mode.
  if (ioctl(vm_fd_, KVM_SET_PIT2, &h.pit) < 0) {
    perror("set pit");
    return false;
  }
#endif

  // Restore virtio device state
  vdev_status_ = h.vdev_status;
  vdrv_features_ =
      (uint64_t)h.vdrv_features_lo | ((uint64_t)h.vdrv_features_hi << 32);
  for (uint32_t i = 0; i < NUM_QUEUES && i < h.num_vqs; i++) {
    vqs_[i].num = h.vq_state[i].num;
    vqs_[i].ready = h.vq_state[i].ready;
    vqs_[i].desc = h.vq_state[i].desc;
    vqs_[i].driver = h.vq_state[i].driver;
    vqs_[i].device = h.vq_state[i].device;
  }

  // Restore virtio-net device state
  net_status_ = h.net_status;
  net_drv_features_ =
      (uint64_t)h.net_drv_features_lo | ((uint64_t)h.net_drv_features_hi << 32);
  for (uint32_t i = 0; i < NET_NUM_QUEUES && i < h.net_num_vqs; i++) {
    net_vqs_[i].num = h.net_vq_state[i].num;
    net_vqs_[i].ready = h.net_vq_state[i].ready;
    net_vqs_[i].desc = h.net_vq_state[i].desc;
    net_vqs_[i].driver = h.net_vq_state[i].driver;
    net_vqs_[i].device = h.net_vq_state[i].device;
  }

  if (vu_sock_ >= 0 && vdev_status_ & 0x4) {
    virtio_active_ = false;
    vu_setup();
  }

  if (tap_fd_ >= 0 && net_status_ & 0x4) {
    net_active_ = true;
    vhost_net_setup();
  }

  // Ensure serial UART (16550) is ready to handle guest userspace console
  // writes
  uart_ier_ = 0x0f;
  uart_lsr_ = 0x60;
  uart_lcr_ = 0x03;
  uart_mcr_ = 0x0b;

  clock_gettime(CLOCK_MONOTONIC, &ts2);

  auto us_diff = [](struct timespec &a, struct timespec &b) -> long {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
  };
  DBG("restore_snapshot breakdown: ram_copy=%.2fms kvm_state=%.2fms "
      "total=%.2fms",
      us_diff(ts0, ts1) / 1000.0, us_diff(ts1, ts2) / 1000.0,
      us_diff(ts0, ts2) / 1000.0);

  ignore_next_signal_ = true;
  return true;
}

// ---------------------------------------------------------------------------
// Snapshot -- file I/O (for boot --snapshot)
// ---------------------------------------------------------------------------

bool Vmm::save_snapshot_file(const char *path) {
  Snapshot snap;
  if (!save_snapshot(snap))
    return false;

  constexpr size_t PAGE = 4096;
  size_t total_pages = ram_bytes_ / PAGE;
  size_t bm_bytes = (total_pages + 7) / 8;
  std::vector<uint8_t> bitmap(bm_bytes, 0);
  const uint8_t *ram = (const uint8_t *)snap.ram;
  size_t dirty_count = 0;
  for (size_t pg = 0; pg < total_pages; pg++) {
    const uint64_t *p = (const uint64_t *)(ram + pg * PAGE);
    uint64_t acc = 0;
    for (size_t w = 0; w < PAGE / sizeof(uint64_t); w += 8)
      acc |= p[w] | p[w + 1] | p[w + 2] | p[w + 3] | p[w + 4] | p[w + 5] |
             p[w + 6] | p[w + 7];
    if (acc) {
      bitmap[pg / 8] |= (1 << (pg & 7));
      dirty_count++;
    }
  }
  snap.hdr.bitmap_bytes = bm_bytes;

  printf("[VMM] snapshot: %zu/%zu pages dirty (%.0f%%)\n", dirty_count,
         total_pages, dirty_count * 100.0 / total_pages);

  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    perror("open snap");
    return false;
  }

  ssize_t nw;
  nw = write(fd, &snap.hdr, sizeof(snap.hdr));
  (void)nw;
#if defined(__x86_64__)
  nw = write(fd, snap.xsave, snap.hdr.xsave_size);
  (void)nw;
  nw = write(fd, snap.cpuid.data(),
             snap.cpuid.size() * sizeof(kvm_cpuid_entry2));
  (void)nw;
  nw = write(fd, snap.msrs.data(), snap.msrs.size() * sizeof(kvm_msr_entry));
  (void)nw;
#elif defined(__aarch64__)
  nw = write(fd, snap.one_regs.data(),
             snap.one_regs.size() * sizeof(Arm64OneReg));
  (void)nw;
#endif
  nw = write(fd, bitmap.data(), bm_bytes);
  (void)nw;

  size_t off = 0;
  while (off < ram_bytes_) {
    ssize_t n = write(fd, (uint8_t *)snap.ram + off, ram_bytes_ - off);
    if (n < 0) {
      perror("write");
      close(fd);
      munmap(snap.ram, ram_bytes_);
      return false;
    }
    off += n;
  }
  close(fd);
  munmap(snap.ram, ram_bytes_);
  snap.ram = nullptr;
  return true;
}

bool Vmm::restore_snapshot_file(const char *path) {
  struct timespec tf0, tf1, tf2, tf3;
  clock_gettime(CLOCK_MONOTONIC, &tf0);

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    perror("open snap");
    return false;
  }

  struct stat st;
  if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    perror("fstat snap");
    close(fd);
    return false;
  }
  void *map = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (map == MAP_FAILED) {
    perror("mmap snap");
    close(fd);
    return false;
  }

  madvise(map, st.st_size, MADV_WILLNEED);

  clock_gettime(CLOCK_MONOTONIC, &tf1);

  const uint8_t *p = (const uint8_t *)map;
  size_t remain = st.st_size;

  Snapshot snap;
  if (remain < sizeof(snap.hdr)) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  memcpy(&snap.hdr, p, sizeof(snap.hdr));
  p += sizeof(snap.hdr);
  remain -= sizeof(snap.hdr);

  if (snap.hdr.magic != SNAP_MAGIC || snap.hdr.version != SNAP_VERSION ||
      snap.hdr.ram_mb < 16 || snap.hdr.ram_mb != ram_mb_) {
    fprintf(stderr, "invalid snapshot header\n");
    munmap(map, st.st_size);
    close(fd);
    return false;
  }

#if defined(__x86_64__)
  if (snap.hdr.xsave_size > XSAVE_SIZE || remain < snap.hdr.xsave_size) {
    fprintf(stderr, "invalid snapshot xsave_size=%u\n", snap.hdr.xsave_size);
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  memcpy(snap.xsave, p, snap.hdr.xsave_size);
  p += snap.hdr.xsave_size;
  remain -= snap.hdr.xsave_size;

  if (snap.hdr.cpuid_nent > 1024) {
    fprintf(stderr, "invalid snapshot cpuid_nent=%u\n", snap.hdr.cpuid_nent);
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  size_t csz = (size_t)snap.hdr.cpuid_nent * sizeof(kvm_cpuid_entry2);
  if (remain < csz) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  snap.cpuid.resize(snap.hdr.cpuid_nent);
  memcpy(snap.cpuid.data(), p, csz);
  p += csz;
  remain -= csz;

  if (snap.hdr.num_msrs > MAX_MSRS) {
    fprintf(stderr, "invalid snapshot num_msrs=%u\n", snap.hdr.num_msrs);
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  size_t msz = (size_t)snap.hdr.num_msrs * sizeof(kvm_msr_entry);
  if (remain < msz) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  snap.msrs.resize(snap.hdr.num_msrs);
  memcpy(snap.msrs.data(), p, msz);
  p += msz;
  remain -= msz;
#elif defined(__aarch64__)
  if (snap.hdr.num_one_regs > 4096) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  size_t rsz = (size_t)snap.hdr.num_one_regs * sizeof(Arm64OneReg);
  if (remain < rsz) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  snap.one_regs.resize(snap.hdr.num_one_regs);
  memcpy(snap.one_regs.data(), p, rsz);
  p += rsz;
  remain -= rsz;
#endif

  size_t max_bm = ((size_t)snap.hdr.ram_mb * 256ULL + 7ULL) / 8ULL;
  if (snap.hdr.bitmap_bytes > 0) {
    if (snap.hdr.bitmap_bytes > max_bm || remain < snap.hdr.bitmap_bytes) {
      munmap(map, st.st_size);
      close(fd);
      return false;
    }
    snap.dirty_bitmap.resize(snap.hdr.bitmap_bytes);
    memcpy(snap.dirty_bitmap.data(), p, snap.hdr.bitmap_bytes);
    p += snap.hdr.bitmap_bytes;
    remain -= snap.hdr.bitmap_bytes;
  }

  snap.ram_size = snap.hdr.ram_mb * 1024ULL * 1024;
  if (remain < snap.ram_size) {
    munmap(map, st.st_size);
    close(fd);
    return false;
  }
  snap.ram = (void *)p;

  snap_mmap_base_ = map;
  snap_mmap_sz_ = st.st_size;
  snap_fd_ = fd;
  snap_ram_ = (const uint8_t *)p;
  snap_bitmap_buf_ = snap.dirty_bitmap;
  snap_total_pages_ = snap.ram_size / 4096;

  clock_gettime(CLOCK_MONOTONIC, &tf2);

  bool ok = restore_snapshot(snap);

  clock_gettime(CLOCK_MONOTONIC, &tf3);

  auto us_diff = [](struct timespec &a, struct timespec &b) -> long {
    return (b.tv_sec - a.tv_sec) * 1000000L + (b.tv_nsec - a.tv_nsec) / 1000L;
  };
  DBG("restore_file breakdown: mmap=%.2fms parse=%.2fms restore=%.2fms "
      "total=%.2fms",
      us_diff(tf0, tf1) / 1000.0, us_diff(tf1, tf2) / 1000.0,
      us_diff(tf2, tf3) / 1000.0, us_diff(tf0, tf3) / 1000.0);

  snap.ram = nullptr;
  snap.ram_size = 0;
  if ((!use_uffd_ && !midway_uffd_) || uffd_ < 0) {
    munmap(map, st.st_size);
    close(fd);
    snap_mmap_base_ = nullptr;
    snap_mmap_sz_ = 0;
    snap_fd_ = -1;
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Cleanup
// ---------------------------------------------------------------------------

void Vmm::cleanup() {
  net_thread_stop_ = true;
  if (net_wakeup_fd_ >= 0) {
    uint64_t one = 1;
    ssize_t nw = ::write(net_wakeup_fd_, &one, sizeof(one));
    (void)nw;
    if (net_thread_running_) {
      pthread_join(net_thread_, nullptr);
      net_thread_running_ = false;
    }
    close(net_wakeup_fd_);
    net_wakeup_fd_ = -1;
  }
  if (vhost_fd_ >= 0)
    close(vhost_fd_);
  if (tap_fd_ >= 0)
    close(tap_fd_);
  for (auto &q : net_vqs_) {
    if (q.kick_fd >= 0)
      close(q.kick_fd);
    if (q.call_fd >= 0)
      close(q.call_fd);
  }

  if (irq_thread_running_.load()) {
    irq_thread_running_.store(false);
    if (irq_wakeup_fd_ >= 0) {
      uint64_t one = 1;
      ssize_t nw = ::write(irq_wakeup_fd_, &one, sizeof(one));
      (void)nw;
    }
    pthread_join(irq_thread_, nullptr);
  }
  if (irq_wakeup_fd_ >= 0)
    close(irq_wakeup_fd_);

  if (uffd_running_.load()) {
    uffd_running_.store(false);
    if (uffd_wakeup_fd_ >= 0) {
      uint64_t one = 1;
      ssize_t nw = ::write(uffd_wakeup_fd_, &one, sizeof(one));
      (void)nw;
    }
    pthread_join(uffd_thread_, nullptr);
    uffd_thread_ = 0;
  }
  if (uffd_wakeup_fd_ >= 0) {
    close(uffd_wakeup_fd_);
    uffd_wakeup_fd_ = -1;
  }
  if (uffd_ >= 0) {
    close(uffd_);
    uffd_ = -1;
  }

  if (snap_mmap_base_ && snap_mmap_sz_ > 0) {
    munmap(snap_mmap_base_, snap_mmap_sz_);
    snap_mmap_base_ = nullptr;
    snap_mmap_sz_ = 0;
  }
  if (snap_fd_ >= 0) {
    close(snap_fd_);
    snap_fd_ = -1;
  }

  // Stop and destroy virtio-blk devices before tearing down RAM/VM
  for (int i = 0; i < num_blk_devs_; i++) {
    if (blk_devs_[i]) {
      blk_deactivate(blk_devs_[i]);
      for (int q = 0; q < MAX_BLK_QUEUES; q++)
        blk_devs_[i]->rings[q].destroy();
      if (blk_devs_[i]->qcow2)
        blk_devs_[i]->qcow2->close_image();
      if (blk_devs_[i]->fd >= 0)
        close(blk_devs_[i]->fd);
      delete blk_devs_[i];
      blk_devs_[i] = nullptr;
    }
  }
  num_blk_devs_ = 0;

  for (auto &vc : vcpus_) {
    if (vc.run) {
      munmap(vc.run, run_mmap_sz_);
      vc.run = nullptr;
    }
    if (vc.fd >= 0) {
      close(vc.fd);
      vc.fd = -1;
    }
#if defined(__x86_64__)
    if (vc.cpuid) {
      free(vc.cpuid);
      vc.cpuid = nullptr;
    }
#endif
  }
  vcpus_.clear();
#if defined(__aarch64__)
  if (vgic_fd_ >= 0)
    close(vgic_fd_);
#endif
  if (vm_fd_ >= 0)
    close(vm_fd_);
  if (kvm_fd_ >= 0)
    close(kvm_fd_);
  if (ram_ && ram_ != MAP_FAILED)
    munmap(ram_, ram_bytes_);
  if (ram_memfd_ >= 0)
    close(ram_memfd_);
  if (vu_sock_ >= 0)
    close(vu_sock_);
  if (vu_backend_sock_ >= 0)
    close(vu_backend_sock_);
  for (auto &q : vqs_) {
    if (q.kick_fd >= 0)
      close(q.kick_fd);
    if (q.call_fd >= 0)
      close(q.call_fd);
  }
#if defined(__x86_64__)
  free(cpuid_);
#endif

  if (virtiofsd_pid_ > 0) {
    kill(virtiofsd_pid_, SIGTERM);
    waitpid(virtiofsd_pid_, nullptr, 0);
  }

  vm_fd_ = kvm_fd_ = -1;
#if defined(__aarch64__)
  vgic_fd_ = -1;
#endif
  ram_ = nullptr;
  ram_memfd_ = -1;
  tap_fd_ = -1;
  vhost_fd_ = -1;
  vu_sock_ = vu_backend_sock_ = -1;
#if defined(__x86_64__)
  cpuid_ = nullptr;
#endif
  virtiofsd_pid_ = -1;
}

// ---------------------------------------------------------------------------
// main helpers
// ---------------------------------------------------------------------------

static void usage(const char *prog) {
  fprintf(
      stderr,
      "Usage:\n"
      "  %s boot   <bzImage|vmlinux> <initrd|none> [--cpus <N>] [--ram <mb>] [--thp] [--hugetlb]\n"
      "            [--core-scheduling] [--jail] [--uid <u32>] [--gid <u32>]\n"
      "            [--seccomp] [--landlock] [--disk <path>[,ro][,direct][,qcow2|raw]]... [--disk-queues <Q>]\n"
      "            [--disk-queue-size <S>] [--no-io-uring] [--tap <tap>] [--mac <mac>]\n"
      "            [--share <dir>] [--cmdline <extra>] [--snapshot <path>]\n"
      "  %s restore <snapshot> [--share <dir>] --config <json-file>\n"
      "  %s clone   <snapshot> <count> [--share <dir>] --config <json-file>\n"
      "\n"
      "Config JSON format:\n"
      "  {\n"
      "    \"rootfs\": \"/path/to/shared/dir\",\n"
      "    \"entrypoint\": \"/bin/sh\",\n"
      "    \"hostname\": \"myvm\",\n"
      "    \"env\": { \"KEY\": \"VAL\" },\n"
      "    \"net\": {\n"
      "      \"tap\": \"tap0\",\n"
      "      \"ip\": \"10.0.0.2/24\",\n"
      "      \"gateway\": \"10.0.0.1\",\n"
      "      \"mac\": \"52:54:00:12:34:56\"\n"
      "    }\n"
      "  }\n",
      prog, prog, prog);
}

static const char *find_arg(int argc, char **argv, const char *flag) {
  for (int i = 1; i < argc - 1; i++)
    if (strcmp(argv[i], flag) == 0)
      return argv[i + 1];
  return nullptr;
}

static bool has_flag(int argc, char **argv, const char *flag) {
  for (int i = 1; i < argc; i++)
    if (strcmp(argv[i], flag) == 0)
      return true;
  return false;
}

static const char *skip_ws(const char *p) {
  while (*p && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
    p++;
  return p;
}

static const char *parse_string(const char *p, char *out, size_t maxlen) {
  p = skip_ws(p);
  if (*p != '"')
    return nullptr;
  p++;
  size_t i = 0;
  while (*p && *p != '"' && i < maxlen - 1) {
    if (*p == '\\' && *(p + 1)) {
      p++;
    }
    out[i++] = *p++;
  }
  out[i] = '\0';
  if (*p == '"')
    p++;
  return p;
}

static bool parse_mac(const char *s, uint8_t mac[6]) {
  unsigned int m[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4],
             &m[5]) != 6)
    return false;
  for (int i = 0; i < 6; i++)
    mac[i] = (uint8_t)m[i];
  return true;
}

static bool parse_config(const char *path, VmConfig &cfg) {
  FILE *f = fopen(path, "r");
  if (!f) {
    perror("open config");
    return false;
  }
  char buf[8192];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  buf[n] = '\0';
  fclose(f);

  auto find_val = [&](const char *key, char *out, size_t maxlen) -> bool {
    char needle[128];
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    const char *p = strstr(buf, needle);
    if (!p)
      return false;
    p += strlen(needle);
    p = skip_ws(p);
    if (*p != ':')
      return false;
    p = skip_ws(p + 1);
    parse_string(p, out, maxlen);
    return out[0] != '\0';
  };

  find_val("rootfs", cfg.rootfs, sizeof(cfg.rootfs));
  find_val("entrypoint", cfg.entrypoint, sizeof(cfg.entrypoint));
  find_val("hostname", cfg.hostname, sizeof(cfg.hostname));

  const char *net = strstr(buf, "\"net\"");
  if (net) {
    const char *p = net + 5;
    p = skip_ws(p);
    if (*p == ':')
      p = skip_ws(p + 1);
    if (*p == '{') {
      cfg.has_net = true;
      char mac_str[32] = {};
      const char *end = strchr(p, '}');
      if (!end)
        end = buf + n;
      size_t block_len = end - p + 1;
      char net_block[2048];
      if (block_len < sizeof(net_block)) {
        memcpy(net_block, p, block_len);
        net_block[block_len] = '\0';
        auto find_net_val = [&](const char *key, char *out, size_t maxlen) {
          char needle2[128];
          snprintf(needle2, sizeof(needle2), "\"%s\"", key);
          const char *pp = strstr(net_block, needle2);
          if (!pp)
            return;
          pp += strlen(needle2);
          pp = skip_ws(pp);
          if (*pp == ':')
            pp = skip_ws(pp + 1);
          parse_string(pp, out, maxlen);
        };
        find_net_val("tap", cfg.tap, sizeof(cfg.tap));
        find_net_val("ip", cfg.ip, sizeof(cfg.ip));
        find_net_val("gateway", cfg.gateway, sizeof(cfg.gateway));
        find_net_val("mac", mac_str, sizeof(mac_str));
        if (mac_str[0])
          parse_mac(mac_str, cfg.mac);
      }
    }
  }

  const char *env = strstr(buf, "\"env\"");
  if (env) {
    const char *p = env + 5;
    p = skip_ws(p);
    if (*p == ':')
      p = skip_ws(p + 1);
    if (*p == '{') {
      p++;
      while (*p && *p != '}' && cfg.num_env < 32) {
        p = skip_ws(p);
        if (*p == '"') {
          char key[64] = {}, val[256] = {};
          p = parse_string(p, key, sizeof(key));
          if (!p)
            break;
          p = skip_ws(p);
          if (*p == ':')
            p = skip_ws(p + 1);
          p = parse_string(p, val, sizeof(val));
          if (!p)
            break;
          snprintf(cfg.env[cfg.num_env].key, sizeof(cfg.env[0].key), "%s", key);
          snprintf(cfg.env[cfg.num_env].val, sizeof(cfg.env[0].val), "%s", val);
          cfg.num_env++;
          p = skip_ws(p);
          if (*p == ',')
            p++;
        } else {
          p++;
        }
      }
    }
  }

  return true;
}

static bool is_safe_config_val(const char *s) {
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '\n' || *p == '\r' || *p == '"' || *p < 0x20)
      return false;
  }
  return true;
}

static bool is_safe_env_key(const char *s) {
  if (!s || !s[0])
    return false;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
          (*p >= '0' && *p <= '9') || *p == '_'))
      return false;
  }
  return true;
}

static void write_config_to_share(const char *share_dir, const VmConfig &cfg) {
  if (!share_dir)
    return;

  // Open share directory with O_NOFOLLOW|O_DIRECTORY and write via openat(O_NOFOLLOW)
  // to prevent guest-planted symlinks from overwriting arbitrary host files.
  int dir_fd = open(share_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir_fd < 0) {
    perror("open share_dir");
    return;
  }

  if (cfg.entrypoint[0] && is_safe_config_val(cfg.entrypoint)) {
    unlinkat(dir_fd, ".entrypoint", 0);
    int fd = openat(dir_fd, ".entrypoint",
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd >= 0) {
      ssize_t nw;
      nw = ::write(fd, cfg.entrypoint, strlen(cfg.entrypoint));
      (void)nw;
      nw = ::write(fd, "\n", 1);
      (void)nw;
      close(fd);
    }
  }

  unlinkat(dir_fd, ".vmconfig", 0);
  int cfg_fd = openat(dir_fd, ".vmconfig",
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
  close(dir_fd);
  if (cfg_fd < 0)
    return;
  FILE *f = fdopen(cfg_fd, "w");
  if (!f) {
    close(cfg_fd);
    return;
  }
  if (cfg.hostname[0] && is_safe_config_val(cfg.hostname))
    fprintf(f, "HOSTNAME=%s\n", cfg.hostname);
  if (cfg.ip[0] && is_safe_config_val(cfg.ip))
    fprintf(f, "NET_IP=%s\n", cfg.ip);
  if (cfg.gateway[0] && is_safe_config_val(cfg.gateway))
    fprintf(f, "NET_GW=%s\n", cfg.gateway);
  if (cfg.has_net)
    fprintf(f, "NET_MAC=%02x:%02x:%02x:%02x:%02x:%02x\n", cfg.mac[0],
            cfg.mac[1], cfg.mac[2], cfg.mac[3], cfg.mac[4], cfg.mac[5]);
  for (int i = 0; i < cfg.num_env; i++) {
    if (is_safe_env_key(cfg.env[i].key) && is_safe_config_val(cfg.env[i].val)) {
      fprintf(f, "export %s=\"%s\"\n", cfg.env[i].key, cfg.env[i].val);
      fprintf(f, "ENV_%s=\"%s\"\n", cfg.env[i].key, cfg.env[i].val);
    }
  }
  fclose(f);
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char **argv) {
  setbuf(stdout, nullptr);
  setbuf(stderr, nullptr);
  signal(SIGPIPE, SIG_IGN);

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--debug") == 0) {
      g_debug = true;
      break;
    }
  }

  if (argc < 2) {
    usage(argv[0]);
    return 1;
  }
  const char *cmd = argv[1];

  // ── boot ──
  if (strcmp(cmd, "boot") == 0) {
    if (argc < 4) {
      usage(argv[0]);
      return 1;
    }
    const char *kernel = argv[2];
    const char *initrd = argv[3];
    const char *share_dir = find_arg(argc, argv, "--share");
    const char *snap_path = find_arg(argc, argv, "--snapshot");
    const char *ram_str = find_arg(argc, argv, "--ram");
    const char *cpus_str = find_arg(argc, argv, "--cpus");
    const char *dq_str = find_arg(argc, argv, "--disk-queues");
    const char *dqsz_str = find_arg(argc, argv, "--disk-queue-size");
    const char *tap_name = find_arg(argc, argv, "--tap");
    const char *mac_str = find_arg(argc, argv, "--mac");
    const char *extra_cmdline = find_arg(argc, argv, "--cmdline");
    const char *override_cmdline = find_arg(argc, argv, "--cmdline-override");

    struct DiskArg {
      std::string path;
      bool readonly = false;
      bool direct_io = false;
      DiskFormat format = DiskFormat::AUTO;
    };
    std::vector<DiskArg> disks;
    for (int i = 1; i < argc - 1; i++) {
      if (strcmp(argv[i], "--disk") == 0) {
        std::string spec = argv[i + 1];
        DiskArg da;
        size_t pos = 0;
        bool first = true;
        while (pos <= spec.size()) {
          size_t comma = spec.find(',', pos);
          std::string tok = (comma == std::string::npos)
                                ? spec.substr(pos)
                                : spec.substr(pos, comma - pos);
          if (first) {
            da.path = tok;
            first = false;
          } else if (tok == "ro" || tok == "readonly=on" || tok == "readonly=true") {
            da.readonly = true;
          } else if (tok == "rw" || tok == "readonly=off") {
            da.readonly = false;
          } else if (tok == "direct" || tok == "direct=on" || tok == "direct=true") {
            da.direct_io = true;
          } else if (tok == "buffered" || tok == "direct=off") {
            da.direct_io = false;
          } else if (tok == "qcow2" || tok == "format=qcow2" || tok == "image_type=qcow2") {
            da.format = DiskFormat::QCOW2;
          } else if (tok == "raw" || tok == "format=raw" || tok == "image_type=raw") {
            da.format = DiskFormat::RAW;
          } else if (tok == "format=auto") {
            da.format = DiskFormat::AUTO;
          }
          if (comma == std::string::npos)
            break;
          pos = comma + 1;
        }
        if (!da.path.empty())
          disks.push_back(da);
      }
    }

    size_t ram_mb = ram_str ? (size_t)strtoull(ram_str, nullptr, 10) : 64;
    int num_vcpus = cpus_str ? atoi(cpus_str) : 1;
    if (num_vcpus < 1)
      num_vcpus = 1;
    if (num_vcpus > MAX_VCPUS)
      num_vcpus = MAX_VCPUS;

    int disk_queues = 1;
    if (dq_str) {
      if (strcmp(dq_str, "vcpus") == 0 || strcmp(dq_str, "auto") == 0)
        disk_queues = num_vcpus;
      else
        disk_queues = atoi(dq_str);
    }
    if (disk_queues < 1)
      disk_queues = 1;
    if (disk_queues > MAX_BLK_QUEUES)
      disk_queues = MAX_BLK_QUEUES;

    uint32_t disk_queue_size = dqsz_str ? (uint32_t)atoi(dqsz_str) : 256;

    Vmm vmm(ram_mb, num_vcpus);
    if (has_flag(argc, argv, "--hugetlb"))
      vmm.set_hugetlb(true);
    if (has_flag(argc, argv, "--thp")) {
      vmm.set_thp(true);
      if (!share_dir)
        vmm.set_anon_ram(true);
    }
    if (has_flag(argc, argv, "--core-scheduling") ||
        has_flag(argc, argv, "--core-scheduling=vm")) {
      vmm.set_core_scheduling(true);
    }
    if (has_flag(argc, argv, "--no-io-uring")) {
      vmm.set_io_uring(false);
    }
    bool opt_jail = has_flag(argc, argv, "--jail");
    bool opt_seccomp = opt_jail || has_flag(argc, argv, "--seccomp");
    bool opt_landlock = opt_jail || has_flag(argc, argv, "--landlock");
    const char *uid_str = find_arg(argc, argv, "--uid");
    const char *gid_str = find_arg(argc, argv, "--gid");
    uid_t jail_uid = uid_str ? (uid_t)strtoul(uid_str, nullptr, 10) : 65534;
    gid_t jail_gid = gid_str ? (gid_t)strtoul(gid_str, nullptr, 10) : 65534;
    if (opt_jail || opt_seccomp || opt_landlock) {
      vmm.set_jail(opt_jail, jail_uid, jail_gid, opt_seccomp, opt_landlock);
    }
    // Optimization: skip manual zeroing -- memfd memory is kernel-zeroed on
    // fault
    if (!vmm.init(false))
      return 1;

    if (override_cmdline)
      vmm.set_cmdline(override_cmdline);

    if (share_dir) {
      if (!vmm.start_virtiofsd(share_dir))
        return 1;
    }

    // Preserve legacy virtio-fs/net MMIO slots when not in raw-disk-only mode
    bool attach_fs = (share_dir != nullptr) || (snap_path != nullptr) || disks.empty();
    if (attach_fs)
      vmm.setup_virtio_fs(true);

    bool attach_net = (tap_name != nullptr) || (snap_path != nullptr) || disks.empty();
    if (attach_net) {
      uint8_t boot_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
      if (mac_str)
        parse_mac(mac_str, boot_mac);
      vmm.setup_virtio_net(boot_mac, true);
      if (tap_name) {
        if (!vmm.connect_tap(tap_name))
          return 1;
      }
    }

    for (const auto &d : disks) {
      if (!vmm.add_virtio_blk(d.path.c_str(), d.readonly, d.direct_io,
                              disk_queues, disk_queue_size, true, d.format))
        return 1;
    }

    // If booting directly from a raw/loop root disk without initrd, default root=/dev/vda
    bool no_initrd = (!initrd || !initrd[0] || strcmp(initrd, "none") == 0);
    if (no_initrd && !disks.empty()) {
      bool has_root = (extra_cmdline && strstr(extra_cmdline, "root=") != nullptr) ||
                      (override_cmdline && strstr(override_cmdline, "root=") != nullptr);
      if (!has_root)
        vmm.append_cmdline("root=/dev/vda rw");
    }
    if (extra_cmdline)
      vmm.append_cmdline(extra_cmdline);

    if (!vmm.setup_bios() || !vmm.load_bzimage(kernel) ||
        !vmm.load_initrd(initrd) || !vmm.setup_cpu())
      return 1;

    // Apply VMM jail (privilege drop + NO_NEW_PRIVS + Landlock + seccomp) right before guest execution
    if (!vmm.apply_jail())
      return 1;

    printf("[VMM] booting (%d vCPU, %zu MiB RAM, %zu disk%s)...\n",
           vmm.num_vcpus(), ram_mb, disks.size(),
           disks.size() == 1 ? "" : "s");
    int rc = vmm.run();

    if (rc == 1 && snap_path) {
      printf("[VMM] guest signalled snapshot\n");
      if (!vmm.save_snapshot_file(snap_path))
        return 1;
      printf("[VMM] snapshot saved to %s\n", snap_path);
      printf("[VMM] continuing...\n");
      rc = vmm.run();
    } else if (rc == 1) {
      printf("[VMM] guest signalled snapshot (no --snapshot path, ignoring)\n");
      rc = vmm.run();
    }
    return (rc >= 0) ? 0 : 1;
  }

  // ── restore ──
  if (strcmp(cmd, "restore") == 0) {
    if (argc < 3) {
      usage(argv[0]);
      return 1;
    }
    const char *snap_path = argv[2];
    const char *share_dir = find_arg(argc, argv, "--share");
    const char *config_path = find_arg(argc, argv, "--config");
    const char *ct_str = find_arg(argc, argv, "--copy-threads");
    const char *entrypoint = find_arg(argc, argv, "--entrypoint");

    VmConfig cfg = {};
    if (config_path) {
      if (!parse_config(config_path, cfg))
        return 1;
    } else if (entrypoint) {
      strncpy(cfg.entrypoint, entrypoint, sizeof(cfg.entrypoint) - 1);
    }

    if (!share_dir && cfg.rootfs[0])
      share_dir = cfg.rootfs;

    write_config_to_share(share_dir, cfg);

    auto us_since = [](struct timespec &base) -> long {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      return (now.tv_sec - base.tv_sec) * 1000000L +
             (now.tv_nsec - base.tv_nsec) / 1000L;
    };
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    // Read snapshot header to support arbitrary memory SKUs
    size_t snap_ram_mb = 64;
    {
      int sfd = open(snap_path, O_RDONLY);
      if (sfd >= 0) {
        SnapshotHeader hdr;
        if (::read(sfd, &hdr, sizeof(hdr)) == sizeof(hdr) &&
            hdr.magic == SNAP_MAGIC) {
          snap_ram_mb = hdr.ram_mb;
        }
        close(sfd);
      }
    }

    Vmm vmm(snap_ram_mb);
    vmm.set_cmd_start(t0);
    if (ct_str)
      vmm.set_copy_threads(atoi(ct_str));
    if (has_flag(argc, argv, "--hugetlb"))
      vmm.set_hugetlb(true);
    if (has_flag(argc, argv, "--midway-uffd")) {
      vmm.set_midway_uffd(true);
      vmm.set_uffd(false);
    } else if (has_flag(argc, argv, "--no-uffd")) {
      vmm.set_uffd(false);
      vmm.set_midway_uffd(false);
    } else {
      vmm.set_uffd(true);
      vmm.set_midway_uffd(false);
    }
    if (!vmm.init(false))
      return 1;
    long us_init = us_since(t0);

    long us_virtiofsd = 0;
    if (share_dir) {
      if (!vmm.start_virtiofsd(share_dir))
        return 1;
      vmm.setup_virtio_fs();
      us_virtiofsd = us_since(t0) - us_init;
    }

    uint8_t restore_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    if (cfg.has_net && cfg.mac[0])
      memcpy(restore_mac, cfg.mac, 6);
    vmm.setup_virtio_net(restore_mac, false);

    if (cfg.has_net && cfg.tap[0]) {
      if (!vmm.connect_tap(cfg.tap))
        return 1;
    }
    long us_setup = us_since(t0);

    if (!vmm.restore_snapshot_file(snap_path))
      return 1;
    long us_snap = us_since(t0) - us_setup;

    if (vmm.timing_entrypoint())
      printf("[+%6.2fms] ", vmm.ms_since_start());
    printf("[VMM] restored in %.1fms  kvm_init=%.1fms virtiofsd=%.1fms "
           "tap=%.1fms snap=%.1fms (uffd=%d midway=%d)\n",
           us_since(t0) / 1000.0, us_init / 1000.0, us_virtiofsd / 1000.0,
           (us_setup - us_init - us_virtiofsd) / 1000.0, us_snap / 1000.0,
           vmm.use_uffd() ? 1 : 0, vmm.midway_uffd() ? 1 : 0);

    struct timespec t_run;
    clock_gettime(CLOCK_MONOTONIC, &t_run);
    vmm.set_vcpu_start(t_run);
    int rc = vmm.run();
    if (vmm.use_uffd() || vmm.midway_uffd()) {
      printf("[VMM] uffd page faults handled: %zu\n", vmm.uffd_fault_count());
    }
    return (rc >= 0) ? 0 : 1;
  }

  // ── clone ──
  if (strcmp(cmd, "clone") == 0) {
    if (argc < 4) {
      usage(argv[0]);
      return 1;
    }
    const char *snap_path = argv[2];
    int count = atoi(argv[3]);
    const char *share_dir = find_arg(argc, argv, "--share");
    const char *config_path = find_arg(argc, argv, "--config");
    const char *entrypoint = find_arg(argc, argv, "--entrypoint");

    VmConfig cfg = {};
    if (config_path) {
      if (!parse_config(config_path, cfg))
        return 1;
    } else if (entrypoint) {
      strncpy(cfg.entrypoint, entrypoint, sizeof(cfg.entrypoint) - 1);
    }

    if (!share_dir && cfg.rootfs[0])
      share_dir = cfg.rootfs;

    write_config_to_share(share_dir, cfg);

    Snapshot golden;
    {
      auto read_exact = [](int fd, void *dst, size_t len) -> bool {
        size_t rd = 0;
        while (rd < len) {
          ssize_t n = ::read(fd, (uint8_t *)dst + rd, len - rd);
          if (n < 0) {
            if (errno == EINTR)
              continue;
            return false;
          }
          if (n == 0)
            return false;
          rd += (size_t)n;
        }
        return true;
      };

      int fd = open(snap_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) {
        perror("open snap");
        return 1;
      }
      if (!read_exact(fd, &golden.hdr, sizeof(golden.hdr))) {
        perror("read hdr");
        close(fd);
        return 1;
      }
      if (golden.hdr.magic != SNAP_MAGIC ||
          golden.hdr.version != SNAP_VERSION || golden.hdr.ram_mb < 16 ||
          golden.hdr.ram_mb > (1U << 20)) {
        fprintf(stderr, "invalid snapshot header\n");
        close(fd);
        return 1;
      }
#if defined(__x86_64__)
      if (golden.hdr.xsave_size > XSAVE_SIZE || golden.hdr.cpuid_nent > 1024 ||
          golden.hdr.num_msrs > MAX_MSRS) {
        fprintf(stderr, "invalid snapshot metadata bounds\n");
        close(fd);
        return 1;
      }
      if (!read_exact(fd, golden.xsave, golden.hdr.xsave_size)) {
        close(fd);
        return 1;
      }
      golden.cpuid.resize(golden.hdr.cpuid_nent);
      if (!read_exact(fd, golden.cpuid.data(),
                      (size_t)golden.hdr.cpuid_nent *
                          sizeof(kvm_cpuid_entry2))) {
        close(fd);
        return 1;
      }
      golden.msrs.resize(golden.hdr.num_msrs);
      if (!read_exact(fd, golden.msrs.data(),
                      (size_t)golden.hdr.num_msrs * sizeof(kvm_msr_entry))) {
        close(fd);
        return 1;
      }
#elif defined(__aarch64__)
      if (golden.hdr.num_one_regs > 4096) {
        close(fd);
        return 1;
      }
      golden.one_regs.resize(golden.hdr.num_one_regs);
      if (!read_exact(fd, golden.one_regs.data(),
                      (size_t)golden.hdr.num_one_regs * sizeof(Arm64OneReg))) {
        close(fd);
        return 1;
      }
#endif
      size_t max_bm = ((size_t)golden.hdr.ram_mb * 256ULL + 7ULL) / 8ULL;
      if (golden.hdr.bitmap_bytes > 0) {
        if (golden.hdr.bitmap_bytes > max_bm) {
          close(fd);
          return 1;
        }
        golden.dirty_bitmap.resize(golden.hdr.bitmap_bytes);
        if (!read_exact(fd, golden.dirty_bitmap.data(),
                        golden.hdr.bitmap_bytes)) {
          close(fd);
          return 1;
        }
      }
      golden.ram_size = (size_t)golden.hdr.ram_mb * 1024ULL * 1024ULL;
      golden.ram = mmap(nullptr, golden.ram_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (golden.ram == MAP_FAILED ||
          !read_exact(fd, golden.ram, golden.ram_size)) {
        fprintf(stderr, "failed to read snapshot RAM\n");
        if (golden.ram != MAP_FAILED)
          munmap(golden.ram, golden.ram_size);
        close(fd);
        return 1;
      }
      close(fd);
    }

    printf("[VMM] cloning %d instances from %s\n", count, snap_path);

    for (int i = 0; i < count; i++) {
      pid_t pid = fork();
      if (pid < 0) {
        perror("fork");
        return 1;
      }
      if (pid == 0) {
        Vmm vmm(golden.hdr.ram_mb);
        if (!vmm.init(false))
          _exit(1);

        if (share_dir) {
          if (!vmm.start_virtiofsd(share_dir))
            _exit(1);
          vmm.setup_virtio_fs();
        }

        uint8_t clone_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
        if (cfg.has_net) {
          memcpy(clone_mac, cfg.mac, 6);
          clone_mac[5] = (uint8_t)(cfg.mac[5] + i);

          char clone_tap[IFNAMSIZ];
          snprintf(clone_tap, sizeof(clone_tap), "tap%d", i);

          if (share_dir) {
            VmConfig clone_cfg = cfg;
            snprintf(clone_cfg.tap, sizeof(clone_cfg.tap), "%s", clone_tap);
            memcpy(clone_cfg.mac, clone_mac, 6);
            unsigned a, b, c, d, prefix;
            if (sscanf(cfg.ip, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &prefix) ==
                5) {
              snprintf(clone_cfg.ip, sizeof(clone_cfg.ip), "%u.%u.%u.%u/%u", a,
                       b, c, d + i, prefix);
            }
            write_config_to_share(share_dir, clone_cfg);
          }

          if (!vmm.connect_tap(clone_tap)) {
            fprintf(stderr, "[VMM clone %d] TAP setup failed\n", i);
          }
        }

        vmm.setup_virtio_net(clone_mac, false);

        if (!vmm.restore_snapshot(golden))
          _exit(1);

        printf("[VMM clone %d] running\n", i);
        int rc = vmm.run();
        printf("[VMM clone %d] exited (%d)\n", i, rc);
        _exit((rc >= 0) ? 0 : 1);
      }
    }

    for (int i = 0; i < count; i++) {
      int status;
      wait(&status);
    }
    munmap(golden.ram, golden.ram_size);
    printf("[VMM] all clones finished\n");
    return 0;
  }

  usage(argv[0]);
  return 1;
}
