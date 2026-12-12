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
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

// ---------------------------------------------------------------------------
// Native QCOW2 v2/v3 block image engine for vmtainer:
//   - Parent backing file chain (qcow2 or raw, up to MAX_BACKING_DEPTH)
//   - Thread-safe shared L2 LRU cache (shared_mutex for parallel multiqueue)
//   - Batch cluster allocator with free-pool refill (64 clusters / batch)
//   - Striped per-cluster CoW locks (parallel CoW across distinct clusters)
//   - 4 KiB-aligned metadata & CoW buffers (full O_DIRECT compatibility)
//   - Direct physical extent translation for zero-copy async io_uring I/O
// ---------------------------------------------------------------------------

enum class Qcow2ExtentKind : uint8_t {
    DATA = 0, // Read/write directly from/to (fd, host_offset)
    ZERO = 1, // Unallocated / zero-flag cluster (reads return zeros)
};

struct Qcow2Extent {
    Qcow2ExtentKind kind = Qcow2ExtentKind::ZERO;
    int      fd          = -1;
    uint64_t host_offset = 0;
    uint64_t guest_off   = 0; // relative byte offset into the requested transfer
    uint64_t length      = 0;
};

class Qcow2Image {
public:
    static constexpr uint32_t QCOW2_MAGIC       = 0x514649fbU; // "QFI\xfb"
    static constexpr int      MAX_BACKING_DEPTH = 16;
    static constexpr uint32_t REFILL_BATCH_CLUSTERS = 64;      // 4 MiB @ 64K clusters
    static constexpr size_t   L2_CACHE_MAX_ENTRIES  = 1024;    // 64 MiB @ 64K -> covers 512 GiB
    static constexpr size_t   RC_CACHE_MAX_ENTRIES  = 128;     // covers 256 GiB of host file
    static constexpr size_t   COW_LOCK_STRIPES      = 256;

    Qcow2Image() = default;
    ~Qcow2Image();

    Qcow2Image(const Qcow2Image &) = delete;
    Qcow2Image &operator=(const Qcow2Image &) = delete;

    // Peek magic bytes of an already-opened fd to detect QCOW2 format
    static bool probe_fd(int fd);

    // Open a qcow2 image (and its entire parent backing chain) BEFORE jail/seccomp.
    // Takes ownership of no external fds; opens its own fds with O_CLOEXEC.
    bool open_image(const char *path, bool readonly, bool direct_io, int depth = 0);

    // Flush all dirty L2 tables, refcount blocks, and L1 table + fdatasync
    bool flush();

    void close_image();

    uint64_t virtual_size() const { return virtual_size_; }
    uint32_t cluster_size() const { return cluster_size_; }
    uint32_t version() const { return version_; }
    int      backing_depth() const;
    bool     readonly() const { return readonly_; }
    bool     direct_io() const { return direct_io_; }
    int      overlay_fd() const { return fd_; }

    // Translate a guest read [guest_offset, guest_offset + len) into 1..N physical
    // extents (pointing to overlay fd, a parent fd in the backing chain, or ZERO).
    // Safe for concurrent multiqueue callers (takes shared locks on L2 cache).
    bool map_read(uint64_t guest_offset, uint64_t len,
                  std::vector<Qcow2Extent> &out);

    // Translate a guest write [guest_offset, guest_offset + len) into 1..N writable
    // overlay extents. Allocates clusters from the batch-refilled pool and performs
    // copy-on-write from the backing chain for any partial unallocated clusters
    // (skipping parent reads for full-cluster aligned writes!).
    // Safe for concurrent multiqueue callers.
    bool map_write(uint64_t guest_offset, uint64_t len,
                   std::vector<Qcow2Extent> &out);

private:
    struct AlignedBlock {
        uint64_t host_offset = 0;
        uint8_t *data        = nullptr; // 4096-aligned, cluster_size_ bytes
        bool     dirty       = false;
    };

    // Backing file may be another Qcow2Image or a raw file fd
    struct BackingFile {
        std::unique_ptr<Qcow2Image> qcow2;
        int      raw_fd   = -1;
        uint64_t raw_size = 0;
        ~BackingFile();
    };

    // Internal helpers
    bool read_exact(int fd, void *buf, size_t len, uint64_t off) const;
    bool write_exact(int fd, const void *buf, size_t len, uint64_t off) const;
    uint8_t *alloc_aligned_cluster() const;

    // L2 cache accessors
    bool load_l2_locked(uint64_t l2_offset, std::shared_ptr<AlignedBlock> &out);
    bool get_l2_table(uint64_t l2_offset, std::shared_ptr<AlignedBlock> &out);
    bool get_or_create_l2_table(uint32_t l1_idx, std::shared_ptr<AlignedBlock> &out);
    bool lookup_cluster_ro(uint64_t guest_cluster, int &out_fd,
                           uint64_t &out_host_off, Qcow2ExtentKind &out_kind);

    // Read a single full cluster from backing chain into a 4096-aligned buffer
    // Returns false on I/O error; sets all_zero=true if unallocated/zero in parent.
    bool read_cluster_from_backing(uint64_t guest_cluster, uint8_t *dst_buf,
                                   bool &all_zero);

    // Cluster allocator with batch refill & refcount management (holds alloc_mtx_)
    bool refill_free_pool_locked();
    bool alloc_clusters_locked(uint32_t count, uint64_t &out_first_host_off);
    bool set_refcount_range_locked(uint64_t first_cluster_idx, uint32_t count,
                                   uint64_t val);
    bool get_or_create_rc_block_locked(uint64_t rt_idx,
                                       std::shared_ptr<AlignedBlock> &out);
    bool flush_dirty_metadata_if_needed();
    bool flush_all_metadata_locked();

    // Header & geometry
    int      fd_              = -1;
    bool     readonly_        = false;
    bool     direct_io_       = false;
    uint32_t version_         = 0;
    uint32_t cluster_bits_    = 0;
    uint32_t cluster_size_    = 0;
    uint64_t cluster_mask_    = 0;
    uint32_t l2_bits_         = 0;
    uint32_t l2_entries_      = 0;
    uint64_t virtual_size_    = 0;
    uint32_t refcount_order_  = 4;
    uint32_t refcount_bits_   = 16;
    uint64_t rc_entries_per_block_ = 0;

    uint64_t l1_table_offset_ = 0;
    uint32_t l1_size_         = 0;
    uint64_t rc_table_offset_ = 0;
    uint32_t rc_table_clusters_ = 0;
    uint32_t rc_table_entries_  = 0;
    uint64_t incompat_features_ = 0;

    std::string image_path_;
    std::unique_ptr<BackingFile> backing_;

    // In-memory L1 table (host-endian uint64_t entries)
    mutable std::shared_mutex l1_mtx_;
    std::vector<uint64_t> l1_table_;
    bool l1_dirty_ = false;

    // Shared LRU L2 table cache (key = host L2 table byte offset)
    mutable std::shared_mutex l2_mtx_;
    std::unordered_map<uint64_t, std::shared_ptr<AlignedBlock>> l2_map_;
    std::list<uint64_t> l2_lru_;
    std::unordered_map<uint64_t, std::list<uint64_t>::iterator> l2_lru_pos_;
    std::atomic<uint32_t> l2_dirty_count_{0};

    // Allocator + Refcount table + Refcount block cache (protected by alloc_mtx_)
    std::mutex alloc_mtx_;
    std::vector<uint64_t> rc_table_;
    bool rc_table_dirty_ = false;
    std::unordered_map<uint64_t, std::shared_ptr<AlignedBlock>> rc_map_;
    std::list<uint64_t> rc_lru_;
    std::unordered_map<uint64_t, std::list<uint64_t>::iterator> rc_lru_pos_;

    uint64_t file_alloc_end_  = 0; // next free host byte offset (cluster-aligned)
    uint64_t pool_next_off_   = 0; // batch-refilled cluster pool start
    uint32_t pool_remaining_  = 0; // clusters remaining in pre-allocated batch pool
    uint32_t rc_dirty_count_  = 0;

    // Striped locks for parallel per-cluster CoW allocation
    std::mutex cow_locks_[COW_LOCK_STRIPES];
};
