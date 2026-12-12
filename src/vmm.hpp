/*
 * Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 * Unauthorized copying, reproduction, distribution, or modification of this
 * file, via any medium, is strictly prohibited.
 * All rights reserved.
 */

#pragma once

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <linux/fs.h>
#include <linux/if_tun.h>
#include <algorithm>
#include <linux/limits.h>
#include <linux/kvm.h>
#include <linux/io_uring.h>
#include <linux/userfaultfd.h>
#include <sys/syscall.h>

#if defined(__x86_64__)
#include <asm/bootparam.h>
#include <elf.h>
#include "boot.hpp"
#include "bios_offsets.h"
#include "bios_rom.h"
#elif defined(__aarch64__)
#include <asm/ptrace.h>
extern "C" {
#include <libfdt.h>
}
#endif

#include "virtio.hpp"
#include "qcow2.hpp"

// ---------------------------------------------------------------------------
// Debug logging (enabled with --debug flag)
// ---------------------------------------------------------------------------

extern bool g_debug;

#define DBG(fmt, ...) do { \
    if (g_debug) fprintf(stderr, "[DBG] " fmt "\n", ##__VA_ARGS__); \
} while (0)

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

// MMIO device for guest -> VMM snapshot signalling.
static constexpr uint64_t MMIO_SIGNAL_GPA   = 0xd0000000ULL;
static constexpr uint32_t MMIO_SIGNAL_MAGIC = 0x48594C54U; // "HYLT"

#if defined(__aarch64__)
static constexpr uint64_t RAM_BASE_GPA          = 0x40000000ULL;
static constexpr uint64_t ARM64_GIC_DIST_GPA    = 0x08000000ULL;
static constexpr uint64_t ARM64_GIC_DIST_SIZE   = 0x00010000ULL;
static constexpr uint64_t ARM64_GIC_CPU_GPA     = 0x08010000ULL;
static constexpr uint64_t ARM64_GIC_CPU_SIZE    = 0x00010000ULL;
static constexpr uint64_t ARM64_GIC_REDIST_GPA  = 0x080a0000ULL;
static constexpr uint64_t ARM64_GIC_REDIST_SIZE = 0x00020000ULL;
static constexpr uint64_t ARM64_UART_MMIO_GPA   = 0x09000000ULL;
static constexpr uint64_t ARM64_UART_MMIO_SIZE  = 0x00001000ULL;
static constexpr uint32_t ARM64_UART_IRQ        = 4;
static constexpr uint64_t ARM64_FDT_MAX_SIZE    = 0x00010000ULL;

struct Arm64OneReg {
    uint64_t id;
    uint64_t val[2]; // up to 128-bit (core/sysregs use val[0], SIMD/FP use val[0..1])
};
#else
static constexpr uint64_t RAM_BASE_GPA          = 0x0ULL;
#endif

#define SNAP_MAGIC   0x48594C54534E4150ULL
#define SNAP_VERSION 7
#define MAX_MSRS     256
#define XSAVE_SIZE   8192
static constexpr int MAX_VCPUS = 64;

// ---------------------------------------------------------------------------
// Snapshot header -- all KVM state for one vCPU + VM
// ---------------------------------------------------------------------------

struct SnapshotHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t ram_mb;

#if defined(__x86_64__)
    struct kvm_regs         regs;
    struct kvm_sregs        sregs;
    struct kvm_lapic_state  lapic;
    struct kvm_vcpu_events  events;
    struct kvm_xcrs         xcrs;
    struct kvm_mp_state     mp_state;
    struct kvm_debugregs    debugregs;

    struct kvm_clock_data   clock;
    struct kvm_pit_state2   pit;
    struct kvm_irqchip      pic_master;
    struct kvm_irqchip      pic_slave;
    struct kvm_irqchip      ioapic;

    uint32_t tsc_khz;
    uint32_t cpuid_nent;
    uint32_t num_msrs;
    uint32_t xsave_size;
#elif defined(__aarch64__)
    struct kvm_vcpu_events  events;
    struct kvm_mp_state     mp_state;
    uint32_t num_one_regs;
    uint32_t vgic_type;
#endif

    // Virtio device state for virtiofs
    uint32_t vdev_status;
    uint32_t vdrv_features_lo;
    uint32_t vdrv_features_hi;
    uint32_t num_vqs;
    struct {
        uint32_t num;
        uint32_t ready;
        uint64_t desc;
        uint64_t driver;
        uint64_t device;
    } vq_state[2]; // hiprio + request queue

    // Virtio-net device state
    uint32_t net_status;
    uint32_t net_drv_features_lo;
    uint32_t net_drv_features_hi;
    uint32_t net_num_vqs;
    struct {
        uint32_t num;
        uint32_t ready;
        uint64_t desc;
        uint64_t driver;
        uint64_t device;
    } net_vq_state[2]; // RX + TX
    uint8_t  net_mac[6];
    uint8_t  net_pad[2]; // alignment

    // Dirty page bitmap: 1 bit per 4K page (bitmap_bytes = ram_mb * 256 / 8)
    uint32_t bitmap_bytes;  // 0 if no bitmap
    uint32_t bitmap_pad;

    // Followed in memory / on disk by:
    //   [x86_64]  xsave_buf[xsave_size], kvm_cpuid_entry2[cpuid_nent], kvm_msr_entry[num_msrs]
    //   [aarch64] Arm64OneReg[num_one_regs]
    //   dirty_bitmap[bitmap_bytes]   (if bitmap_bytes > 0)
    //   guest_ram[ram_mb * 1M]
};

// ---------------------------------------------------------------------------
// In-memory snapshot blob
// ---------------------------------------------------------------------------

struct Snapshot {
    SnapshotHeader          hdr;
#if defined(__x86_64__)
    uint8_t                 xsave[XSAVE_SIZE] __attribute__((aligned(64)));
    std::vector<kvm_cpuid_entry2> cpuid;
    std::vector<kvm_msr_entry>    msrs;
#elif defined(__aarch64__)
    std::vector<Arm64OneReg>      one_regs;
#endif
    void                   *ram      = nullptr;  // mmap'd RAM copy
    size_t                  ram_size = 0;
    std::vector<uint8_t>    dirty_bitmap;          // 1 bit per 4K page
};

// ---------------------------------------------------------------------------
// Minimal JSON config parser struct
// ---------------------------------------------------------------------------

struct VmConfig {
    char rootfs[PATH_MAX] = {};
    char entrypoint[256]  = {};
    char hostname[64]     = {};
    char tap[IFNAMSIZ]    = {};
    char ip[32]           = {};
    char gateway[32]      = {};
    uint8_t mac[6]        = {};
    bool has_net          = false;
    // env vars: up to 32
    struct { char key[64]; char val[256]; } env[32];
    int num_env = 0;
};

// ---------------------------------------------------------------------------
// Per-vCPU state and Virtio-blk device state
// ---------------------------------------------------------------------------

struct VcpuState {
    int id = 0;
    int fd = -1;
    struct kvm_run *run = nullptr;
    pthread_t thread = 0;
    bool thread_started = false;
#if defined(__x86_64__)
    struct kvm_cpuid2 *cpuid = nullptr;
#endif
};

struct IoUringQueue {
    int ring_fd = -1;
    void *sq_ring = nullptr;
    size_t sq_ring_sz = 0;
    void *cq_ring = nullptr;
    size_t cq_ring_sz = 0;
    bool single_mmap = false;
    struct io_uring_sqe *sqes = nullptr;
    size_t sqes_sz = 0;

    uint32_t *sq_head = nullptr;
    uint32_t *sq_tail = nullptr;
    uint32_t *sq_ring_mask = nullptr;
    uint32_t *sq_ring_entries = nullptr;
    uint32_t *sq_array = nullptr;
    uint32_t sq_local_tail = 0;

    uint32_t *cq_head = nullptr;
    uint32_t *cq_tail = nullptr;
    uint32_t *cq_ring_mask = nullptr;
    struct io_uring_cqe *cqes = nullptr;

    bool init(uint32_t entries, bool require_restricted);
    void destroy();
    bool active() const { return ring_fd >= 0 && sqes != nullptr; }
    uint32_t sq_space() const;
    struct io_uring_sqe *get_sqe();
    int submit_and_wait(uint32_t to_submit, uint32_t min_complete);
    uint32_t cq_ready() const;
    struct io_uring_cqe *peek_cqe() const;
    void cqe_seen();
};

enum class DiskFormat : uint8_t {
    AUTO  = 0,
    RAW   = 1,
    QCOW2 = 2,
};

struct VirtioBlkDev {
    int index = 0;
    int fd = -1;
    std::unique_ptr<Qcow2Image> qcow2;
    bool readonly = false;
    bool direct_io = false;
    bool use_io_uring = false;
    uint64_t size_bytes = 0;
    uint32_t logical_bs = 512;
    uint64_t mmio_gpa = 0;
    uint32_t irq = 0;
    int num_queues = 1;
    uint32_t queue_size_max = 256;

    Virtqueue vqs[MAX_BLK_QUEUES];
    IoUringQueue rings[MAX_BLK_QUEUES];
    bool ioeventfd_bound[MAX_BLK_QUEUES] = {};
    pthread_t workers[MAX_BLK_QUEUES] = {};
    bool worker_running[MAX_BLK_QUEUES] = {};
    int stop_fd = -1;
    std::atomic<bool> stop{false};

    uint32_t dev_features_sel = 0;
    uint32_t drv_features_sel = 0;
    uint64_t dev_features = 0;
    uint64_t drv_features = 0;
    uint32_t status = 0;
    uint32_t queue_sel = 0;
    uint32_t irq_status = 0;
    VirtioBlkConfig config = {};
    char disk_id[20] = {};
    bool active = false;

    std::mutex mtx;
    std::mutex irq_mtx;
};

// ---------------------------------------------------------------------------
// VMM class
// ---------------------------------------------------------------------------

void *net_thread_func(void *arg);
void *blk_worker_func(void *arg);

class Vmm {
public:
    explicit Vmm(size_t ram_mb, int num_vcpus = 1)
        : ram_bytes_(ram_mb << 20), ram_mb_(ram_mb),
          num_vcpus_(num_vcpus < 1 ? 1 : (num_vcpus > MAX_VCPUS ? MAX_VCPUS : num_vcpus)) {}
    ~Vmm() { cleanup(); }

    // Setup
    bool init(bool zero_ram = true);
    bool setup_bios();
    bool load_bzimage(const char *path);
    bool load_initrd(const char *path);
    bool setup_cpu();
    void set_shared_dir(const char *dir) { shared_dir_ = dir; }
    void append_cmdline(const char *extra);
    void set_cmdline(const char *cmd);
    int  num_vcpus() const { return num_vcpus_; }

    // Virtio-fs
    bool start_virtiofsd(const char *shared_dir);
    bool setup_virtio_fs(bool add_cmdline = false);

    // Virtio-net
    bool setup_virtio_net(const uint8_t mac[6], bool add_cmdline = true);
    bool connect_tap(const char *tap_name);

    // Virtio-blk (raw image, qcow2 w/ backing chain, /dev/loop*, /dev/mapper/*)
    bool add_virtio_blk(const char *path, bool readonly = false,
                        bool direct_io = false, int num_queues = 1,
                        uint32_t queue_size = 256, bool add_cmdline = true,
                        DiskFormat format = DiskFormat::AUTO);

    // Run
    int run();  // 0 = halt, 1 = snapshot signal, -1 = error

    // Snapshots (in-memory)
    bool save_snapshot(Snapshot &snap);
    bool restore_snapshot(const Snapshot &snap);
    bool save_snapshot_file(const char *path);
    bool restore_snapshot_file(const char *path);

    // Guest physical -> host virtual address translation (handles >3 GiB hole)
    uint8_t *gpa_to_hva(uint64_t gpa, size_t len = 1) const;

    friend void *net_thread_func(void *arg);
    friend void *blk_worker_func(void *arg);

    void set_copy_threads(int n) { copy_threads_ = n > 0 ? n : 1; }
    void set_hugetlb(bool v) { use_hugetlb_ = v; }
    void set_thp(bool v) { use_thp_ = v; }
    void set_anon_ram(bool v) { use_anon_ram_ = v; }
    void set_core_scheduling(bool v) { use_core_scheduling_ = v; }
    void set_io_uring(bool v) { use_io_uring_ = v; }
    bool enable_core_scheduling();
    void set_jail(bool enable, uid_t uid = 65534, gid_t gid = 65534,
                  bool enable_seccomp = true, bool enable_landlock = true) {
        use_jail_ = enable;
        jail_uid_ = uid;
        jail_gid_ = gid;
        use_seccomp_ = enable_seccomp;
        use_landlock_ = enable_landlock;
        if (enable) use_core_scheduling_ = true;
    }
    bool apply_jail();
    void set_uffd(bool v) { use_uffd_ = v; }
    bool use_uffd() const { return use_uffd_; }
    void set_midway_uffd(bool v) { midway_uffd_ = v; }
    bool midway_uffd() const { return midway_uffd_; }
    size_t uffd_fault_count() const { return uffd_fault_count_.load(); }
    void set_cmd_start(const struct timespec &ts) { t_cmd_start_ = ts; timing_entrypoint_ = true; }
    void set_vcpu_start(const struct timespec &ts) { t_vcpu_start_ = ts; }
    bool timing_entrypoint() const { return timing_entrypoint_; }
    double time_to_entrypoint_ms() const { return time_to_entrypoint_ms_; }
    double ms_since_start() const {
        if (t_cmd_start_.tv_sec == 0) return 0.0;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        return (now.tv_sec - t_cmd_start_.tv_sec) * 1000.0 +
               (now.tv_nsec - t_cmd_start_.tv_nsec) / 1000000.0;
    }

private:
    void cleanup();
    bool set_memslot(uint32_t slot, uint64_t gpa, void *hva, size_t len);
    int  read_file(const char *path, void **buf, size_t *len);
    uint8_t *gpa_ptr(uint64_t gpa) const { return gpa_to_hva(gpa, 1); }
    void set_irq_line(uint32_t irq_num, int level);
    int  vcpu_loop(int vcpu_id);
    void request_stop(int exit_code);
    static void *vcpu_thread_func(void *arg);

#if defined(__x86_64__)
    bool query_msr_list();
    struct kvm_cpuid2 *build_vcpu_cpuid(int vcpu_id) const;

    // BIOS / MP / ACPI / ELF64 helpers
    bool load_vmlinux_elf(const void *buf, size_t len);
    void setup_e820();
    void setup_vga_rom();
    void setup_mptable();
    void setup_acpi();
    void install_irq(uint16_t vec, unsigned long addr,
                     const void *code, size_t size);
#elif defined(__aarch64__)
    bool setup_vgic();
    bool setup_fdt();
#endif

    // Serial
    void serial_in(uint16_t port, uint8_t *data);
    void serial_out(uint16_t port, uint8_t data);

    // Virtio MMIO (virtiofs)
    void virtio_mmio_read(uint64_t off, uint8_t *data, uint32_t len);
    void virtio_mmio_write(uint64_t off, const uint8_t *data, uint32_t len);
    void virtio_kick(uint32_t qidx);
    void check_virtio_irqs();
    void start_irq_thread();
    static void *irq_thread_func(void *arg);

    // Virtio MMIO (net)
    void net_mmio_read(uint64_t off, uint8_t *data, uint32_t len);
    void net_mmio_write(uint64_t off, const uint8_t *data, uint32_t len);
    bool vhost_net_setup();  // wire up vhost-net kernel backend
    int  open_tap(const char *name);

    // Virtio MMIO (blk)
    void blk_mmio_read(int idx, uint64_t off, uint8_t *data, uint32_t len);
    void blk_mmio_write(int idx, uint64_t off, const uint8_t *data, uint32_t len);
    bool blk_activate(VirtioBlkDev *dev);
    void blk_deactivate(VirtioBlkDev *dev);
    static void blk_worker_io_uring(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                                    VringDesc *desc, VringAvail *avail,
                                    VringUsed *used);
    static void blk_worker_qcow2_io_uring(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                                          VringDesc *desc, VringAvail *avail,
                                          VringUsed *used);
    static void blk_worker_qcow2_sync(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                                      VringDesc *desc, VringAvail *avail,
                                      VringUsed *used);

    // Vhost-user
    bool vu_connect(const char *sock_path);
    bool vu_early_init();
    bool vu_setup();
    bool vu_send(uint32_t req, const void *payload, uint32_t sz,
                 const int *fds = nullptr, int nfds = 0);
    bool vu_recv(VhostUserMsg &msg);
    bool vu_transact(uint32_t req, const void *payload, uint32_t sz,
                     VhostUserMsg &reply,
                     const int *fds = nullptr, int nfds = 0);

    // KVM / VM state
    int kvm_fd_ = -1, vm_fd_ = -1;
    void *ram_ = nullptr;
    size_t ram_bytes_, ram_mb_;
    size_t low_ram_bytes_ = 0;
    size_t high_ram_bytes_ = 0;
    int num_vcpus_ = 1;
    std::vector<VcpuState> vcpus_;
    size_t run_mmap_sz_ = 0;
    std::atomic<bool> vm_stop_{false};
    std::atomic<int>  vm_exit_code_{0};
    std::mutex serial_mtx_;
    std::mutex virtiofs_mtx_;
    std::mutex net_mtx_;

#if defined(__x86_64__)
    struct kvm_cpuid2 *cpuid_ = nullptr;
    uint32_t msr_list_[MAX_MSRS];
    uint32_t num_msrs_ = 0;

    // Command line -- extended when virtio-mmio device is added
    char cmdline_[2048] = "console=ttyS0,115200n8 earlyprintk=serial,0x3f8,115200"
                          " nokaslr tsc=reliable clocksource=tsc lpj=3392000 pci=off acpi=off";

    // BIOS / IVT / ELF64 direct boot state
    struct real_intr_desc ivt_[REAL_INTR_VECTORS];
    bool is_elf_kernel_ = false;
    uint64_t elf_entry_gpa_ = 0;
    static constexpr uint64_t ZERO_PAGE_GPA = 0x7000ULL;
    static constexpr uint64_t GDT_GPA       = 0x0500ULL;
    static constexpr uint64_t PML4_GPA      = 0x9000ULL;
#elif defined(__aarch64__)
    int vgic_fd_ = -1;
    uint32_t vgic_type_ = 0;
    uint64_t kernel_entry_gpa_ = 0;
    uint64_t initrd_start_gpa_ = 0;
    uint64_t initrd_end_gpa_ = 0;
    uint64_t fdt_gpa_ = 0;

    // Command line -- extended when virtio-mmio device is added
    char cmdline_[2048] = "console=ttyS0,115200n8 earlycon=uart8250,mmio,0x09000000"
                          " nokaslr pci=off";
#endif

    // Serial (16550) state
    uint8_t uart_ier_ = 0, uart_lcr_ = 0x03, uart_mcr_ = 0;
    uint8_t uart_lsr_ = 0x60, uart_msr_ = 0xb0, uart_scr_ = 0;
    uint8_t uart_dll_ = 0x01, uart_dlh_ = 0, uart_fcr_ = 0;

    // Virtio-fs device state
    static constexpr int NUM_QUEUES = 2; // hiprio + request
    Virtqueue  vqs_[NUM_QUEUES];
    uint32_t   vdev_features_sel_ = 0;
    uint32_t   vdrv_features_sel_ = 0;
    uint64_t   vdrv_features_     = 0;
    uint32_t   vdev_status_       = 0;
    uint32_t   vqueue_sel_        = 0;
    uint32_t   virq_status_       = 0;
    uint32_t   shm_sel_           = 0;
    VirtioFsConfig  fs_config_    = {};
    bool       virtio_active_     = false;

    // Virtio-net device state
    static constexpr int NET_NUM_QUEUES = 2; // RX + TX
    Virtqueue  net_vqs_[NET_NUM_QUEUES];
    uint32_t   net_features_sel_ = 0;
    uint32_t   net_drv_features_sel_ = 0;
    uint64_t   net_drv_features_ = 0;
    uint32_t   net_status_       = 0;
    uint32_t   net_queue_sel_    = 0;
    uint32_t   net_irq_status_   = 0;
    VirtioNetConfig net_config_  = {};
    bool       net_active_       = false;
    int        tap_fd_           = -1;
    int        vhost_fd_         = -1;  // /dev/vhost-net fd (unused in userspace mode)
    int        net_wakeup_fd_    = -1;  // wakeup eventfd for net thread
    pthread_t  net_thread_       = 0;
    bool       net_thread_running_ = false;
    volatile bool net_thread_stop_ = false;

    // Virtio-blk devices
    VirtioBlkDev *blk_devs_[MAX_BLK_DEVS] = {};
    int num_blk_devs_ = 0;

    // IRQ thread: monitors call_fds and interrupts KVM_RUN
    pthread_t  irq_thread_       = 0;
    pthread_t  vcpu_thread_      = 0;
    std::atomic<bool> irq_thread_running_{false};
    int        irq_wakeup_fd_    = -1; // eventfd to wake up the irq thread

    // Vhost-user connection
    int vu_sock_   = -1;
    int vu_backend_sock_ = -1;
    uint64_t vu_features_ = 0;
    uint64_t vu_proto_features_ = 0;

    // virtiofsd process
    pid_t virtiofsd_pid_ = -1;
    const char *shared_dir_ = nullptr;

    // Snapshot signal state
    bool ignore_next_signal_ = false;

    // Guest RAM backing fd (memfd) for sharing with virtiofsd
    int ram_memfd_ = -1;
    bool use_hugetlb_ = false;
    bool use_thp_ = false;
    bool use_anon_ram_ = false;
    bool use_io_uring_ = true;
    bool use_core_scheduling_ = false;
    uint64_t core_sched_cookie_ = 0;
    bool use_jail_ = false;
    bool use_seccomp_ = false;
    bool use_landlock_ = false;
    uid_t jail_uid_ = 65534;
    gid_t jail_gid_ = 65534;

    // Number of threads for parallel snapshot restore memcpy (default 2)
    int copy_threads_ = 2;

    // Entrypoint timing measurement
    struct timespec t_cmd_start_ = {};
    struct timespec t_vcpu_start_ = {};
    bool timing_entrypoint_ = false;
    bool entrypoint_measured_ = false;
    std::string serial_line_buf_;
    double time_to_entrypoint_ms_ = 0.0;

    // userfaultfd (demand-paged lazy restore)
    bool init_uffd();
    void start_uffd_thread();
    static void *uffd_worker_func(void *arg);
    void uffd_worker();

    int uffd_ = -1;
    pthread_t uffd_thread_ = 0;
    std::atomic<bool> uffd_running_{false};
    int uffd_wakeup_fd_ = -1;
    bool use_uffd_ = false;
    bool midway_uffd_ = false;
    std::atomic<size_t> uffd_fault_count_{0};

    // Resident snapshot references for userfaultfd worker
    void *snap_mmap_base_ = nullptr;
    size_t snap_mmap_sz_ = 0;
    int snap_fd_ = -1;
    const uint8_t *snap_ram_ = nullptr;
    std::vector<uint8_t> snap_bitmap_buf_;
    size_t snap_total_pages_ = 0;
};
