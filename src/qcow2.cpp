/*
 * Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 * Unauthorized copying, reproduction, distribution, or modification of this
 * file, via any medium, is strictly prohibited.
 * All rights reserved.
 */

#include "qcow2.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <endian.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr uint64_t QCOW_OFLAG_COPIED     = (1ULL << 63);
constexpr uint64_t QCOW_OFLAG_COMPRESSED = (1ULL << 62);
constexpr uint64_t QCOW_OFLAG_ZERO       = (1ULL << 0);
constexpr uint64_t L1E_OFFSET_MASK       = 0x00fffffffffffe00ULL;
constexpr uint64_t L2E_OFFSET_MASK       = 0x00fffffffffffe00ULL;
constexpr uint64_t REFTABLE_OFFSET_MASK  = 0xfffffffffffffe00ULL;

constexpr uint64_t QCOW2_INCOMPAT_DIRTY_BIT      = (1ULL << 0);
constexpr uint64_t QCOW2_INCOMPAT_CORRUPT_BIT    = (1ULL << 1);
constexpr uint64_t QCOW2_INCOMPAT_DATA_FILE_BIT  = (1ULL << 2);
constexpr uint64_t QCOW2_INCOMPAT_COMPRESSION_BIT = (1ULL << 3);
constexpr uint64_t QCOW2_INCOMPAT_EXTL2_BIT      = (1ULL << 4);

constexpr uint32_t QCOW2_EXT_MAGIC_END           = 0x00000000U;
constexpr uint32_t QCOW2_EXT_MAGIC_BACKING_FMT   = 0xE2792ACAU;

constexpr uint32_t MAX_L1_ENTRIES      = 1U << 23; // 64 MiB L1 -> supports >32 TiB @ 64K
constexpr uint32_t MAX_REFTABLE_CLUSTS = 1024U;    // 64 MiB reftable

inline uint16_t rd_be16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return be16toh(v);
}

inline uint32_t rd_be32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return be32toh(v);
}

inline uint64_t rd_be64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return be64toh(v);
}

inline void wr_be64(uint8_t *p, uint64_t v) {
    uint64_t be = htobe64(v);
    memcpy(p, &be, sizeof(be));
}

inline uint64_t align_up_u64(uint64_t val, uint64_t align) {
    uint64_t rem = val % align;
    return rem ? (val + (align - rem)) : val;
}

std::string resolve_relative_path(const std::string &base_file,
                                  const std::string &rel) {
    if (rel.empty() || rel[0] == '/') return rel;
    size_t slash = base_file.find_last_of('/');
    if (slash == std::string::npos) return rel;
    return base_file.substr(0, slash + 1) + rel;
}

} // namespace

// ---------------------------------------------------------------------------
// BackingFile / Qcow2Image lifetime
// ---------------------------------------------------------------------------

Qcow2Image::BackingFile::~BackingFile() {
    if (qcow2) qcow2->close_image();
    if (raw_fd >= 0) {
        close(raw_fd);
        raw_fd = -1;
    }
}

Qcow2Image::~Qcow2Image() {
    close_image();
}

int Qcow2Image::backing_depth() const {
    if (!backing_) return 0;
    if (backing_->qcow2) return 1 + backing_->qcow2->backing_depth();
    if (backing_->raw_fd >= 0) return 1;
    return 0;
}

bool Qcow2Image::probe_fd(int fd) {
    if (fd < 0) return false;
    // Use 4096-aligned bounce buffer in case fd was opened with O_DIRECT
    void *buf = nullptr;
    if (posix_memalign(&buf, 4096, 4096) != 0) return false;
    ssize_t n = pread(fd, buf, 4096, 0);
    bool is_q2 = false;
    if (n >= 8) {
        uint32_t magic = rd_be32((const uint8_t *)buf);
        uint32_t ver   = rd_be32((const uint8_t *)buf + 4);
        is_q2 = (magic == QCOW2_MAGIC && (ver == 2 || ver == 3));
    }
    free(buf);
    return is_q2;
}

uint8_t *Qcow2Image::alloc_aligned_cluster() const {
    void *ptr = nullptr;
    size_t align = std::max<size_t>(4096, 4096);
    size_t sz = std::max<size_t>(cluster_size_, 4096);
    if (posix_memalign(&ptr, align, sz) != 0) return nullptr;
    memset(ptr, 0, sz);
    return (uint8_t *)ptr;
}

bool Qcow2Image::read_exact(int fd, void *buf, size_t len, uint64_t off) const {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (uint8_t *)buf + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            // Short read past EOF (sparse unallocated tail) -> zero-fill remainder
            memset((uint8_t *)buf + done, 0, len - done);
            return true;
        }
        done += (size_t)n;
    }
    return true;
}

bool Qcow2Image::write_exact(int fd, const void *buf, size_t len, uint64_t off) const {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, (const uint8_t *)buf + done, len - done, (off_t)(off + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Open & parse QCOW2 header, L1 table, refcount table, and backing chain
// ---------------------------------------------------------------------------

bool Qcow2Image::open_image(const char *path, bool readonly, bool direct_io, int depth) {
    close_image();
    if (!path || !path[0]) return false;
    if (depth > MAX_BACKING_DEPTH) {
        fprintf(stderr, "[qcow2] backing file chain exceeds max depth (%d)\n",
                MAX_BACKING_DEPTH);
        return false;
    }

    int flags = (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    if (direct_io) flags |= O_DIRECT;

    int fd = open(path, flags);
    if (fd < 0 && direct_io && (errno == EINVAL || errno == EOPNOTSUPP)) {
        direct_io = false;
        flags &= ~O_DIRECT;
        fd = open(path, flags);
    }
    if (fd < 0) {
        fprintf(stderr, "[qcow2] open(%s): %s\n", path, strerror(errno));
        return false;
    }

    struct stat st = {};
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 72) {
        fprintf(stderr, "[qcow2] invalid regular file: %s\n", path);
        close(fd);
        return false;
    }

    // Read first 4 KiB (aligned for O_DIRECT) to parse header & extensions
    void *hdr_raw = nullptr;
    if (posix_memalign(&hdr_raw, 4096, 4096) != 0) {
        close(fd);
        return false;
    }
    memset(hdr_raw, 0, 4096);
    if (!read_exact(fd, hdr_raw, 4096, 0)) {
        free(hdr_raw);
        close(fd);
        return false;
    }

    const auto *h = (const uint8_t *)hdr_raw;
    uint32_t magic = rd_be32(h + 0);
    uint32_t ver   = rd_be32(h + 4);
    if (magic != QCOW2_MAGIC || (ver != 2 && ver != 3)) {
        fprintf(stderr, "[qcow2] %s: invalid magic=0x%x version=%u\n", path, magic, ver);
        free(hdr_raw);
        close(fd);
        return false;
    }

    uint64_t backing_off  = rd_be64(h + 8);
    uint32_t backing_sz   = rd_be32(h + 16);
    uint32_t cbits        = rd_be32(h + 20);
    uint64_t vsize        = rd_be64(h + 24);
    uint32_t crypt_method = rd_be32(h + 32);
    uint32_t l1_sz        = rd_be32(h + 36);
    uint64_t l1_off       = rd_be64(h + 40);
    uint64_t rt_off       = rd_be64(h + 48);
    uint32_t rt_clusters  = rd_be32(h + 56);

    if (cbits < 9 || cbits > 21) {
        fprintf(stderr, "[qcow2] %s: invalid cluster_bits=%u\n", path, cbits);
        free(hdr_raw);
        close(fd);
        return false;
    }
    if (crypt_method != 0) {
        fprintf(stderr, "[qcow2] %s: encrypted qcow2 images are not supported\n", path);
        free(hdr_raw);
        close(fd);
        return false;
    }

    uint32_t csize = 1U << cbits;
    uint64_t cmask = (uint64_t)csize - 1ULL;
    uint32_t rc_order = 4; // v2 default: 16-bit refcounts
    uint32_t hdr_len  = 72;
    uint64_t incompat = 0;

    if (ver == 3) {
        incompat = rd_be64(h + 72);
        rc_order = rd_be32(h + 96);
        hdr_len  = rd_be32(h + 100);
        if (hdr_len < 104 || hdr_len > csize) {
            fprintf(stderr, "[qcow2] %s: invalid v3 header_length=%u\n", path, hdr_len);
            free(hdr_raw);
            close(fd);
            return false;
        }
        if (rc_order > 6) {
            fprintf(stderr, "[qcow2] %s: invalid refcount_order=%u\n", path, rc_order);
            free(hdr_raw);
            close(fd);
            return false;
        }
        // Reject corrupt, external data file, extended L2, or unknown incompat bits
        uint64_t unsupported = incompat & ~QCOW2_INCOMPAT_DIRTY_BIT;
        if (unsupported != 0) {
            fprintf(stderr, "[qcow2] %s: unsupported incompatible_features=0x%llx\n",
                    path, (unsigned long long)incompat);
            free(hdr_raw);
            close(fd);
            return false;
        }
    }

    // Validate L1 and refcount table bounds (overflow-safe, prevents B-4/B-5/B-6 DoS)
    uint32_t l2_bits = cbits - 3; // 8 bytes per L2 entry
    uint32_t l2_ents = 1U << l2_bits;
    uint64_t bytes_per_l1 = (uint64_t)l2_ents << cbits;
    uint64_t req_l1 = (vsize == 0) ? 0 : ((vsize - 1ULL) / bytes_per_l1 + 1ULL);

    if (l1_sz > MAX_L1_ENTRIES || (vsize > 0 && l1_sz < req_l1) ||
        (l1_off & cmask) != 0 || (l1_sz > 0 && l1_off == 0)) {
        fprintf(stderr, "[qcow2] %s: invalid L1 table (off=0x%llx sz=%u req=%llu)\n",
                path, (unsigned long long)l1_off, l1_sz, (unsigned long long)req_l1);
        free(hdr_raw);
        close(fd);
        return false;
    }
    if (rt_clusters == 0 || rt_clusters > MAX_REFTABLE_CLUSTS ||
        (rt_off & cmask) != 0 || rt_off == 0) {
        fprintf(stderr, "[qcow2] %s: invalid refcount table (off=0x%llx clusters=%u)\n",
                path, (unsigned long long)rt_off, rt_clusters);
        free(hdr_raw);
        close(fd);
        return false;
    }

    // Parse backing filename and optional backing_fmt extension from cluster 0
    std::string backing_name;
    std::string backing_fmt;
    if (backing_off != 0 && backing_sz > 0) {
        if (backing_sz > 4096 || backing_off > csize || backing_sz > csize - backing_off) {
            fprintf(stderr, "[qcow2] %s: invalid backing file range\n", path);
            free(hdr_raw);
            close(fd);
            return false;
        }
        // Read full header cluster if needed
        uint8_t *c0 = nullptr;
        if (posix_memalign((void **)&c0, 4096, std::max<size_t>(csize, 4096)) != 0) {
            free(hdr_raw);
            close(fd);
            return false;
        }
        if (!read_exact(fd, c0, std::max<size_t>(csize, 4096), 0)) {
            free(c0);
            free(hdr_raw);
            close(fd);
            return false;
        }
        backing_name.assign((const char *)(c0 + backing_off), backing_sz);
        // Walk header extensions
        uint64_t ext_pos = align_up_u64(hdr_len, 8);
        uint64_t ext_limit = std::min<uint64_t>(backing_off, csize);
        while (ext_pos + 8 <= ext_limit) {
            uint32_t ext_type = rd_be32(c0 + ext_pos);
            uint32_t ext_len  = rd_be32(c0 + ext_pos + 4);
            ext_pos += 8;
            if (ext_type == QCOW2_EXT_MAGIC_END) break;
            if (ext_len > ext_limit - ext_pos) break;
            if (ext_type == QCOW2_EXT_MAGIC_BACKING_FMT && ext_len <= 64) {
                backing_fmt.assign((const char *)(c0 + ext_pos), ext_len);
            }
            ext_pos = align_up_u64(ext_pos + ext_len, 8);
        }
        free(c0);
    }
    free(hdr_raw);

    fd_                 = fd;
    readonly_           = readonly;
    direct_io_          = direct_io;
    version_            = ver;
    cluster_bits_       = cbits;
    cluster_size_       = csize;
    cluster_mask_       = cmask;
    l2_bits_            = l2_bits;
    l2_entries_         = l2_ents;
    virtual_size_       = vsize;
    refcount_order_     = rc_order;
    refcount_bits_      = 1U << rc_order;
    rc_entries_per_block_ = ((uint64_t)csize * 8ULL) / refcount_bits_;
    l1_table_offset_    = l1_off;
    l1_size_            = l1_sz;
    rc_table_offset_    = rt_off;
    rc_table_clusters_  = rt_clusters;
    rc_table_entries_   = (uint32_t)(((uint64_t)rt_clusters * csize) / 8ULL);
    incompat_features_  = incompat;
    image_path_         = path;

    // Load L1 table (aligned read for O_DIRECT)
    l1_table_.assign(l1_size_, 0);
    if (l1_size_ > 0) {
        size_t l1_bytes = (size_t)l1_size_ * 8ULL;
        size_t l1_read_sz = (size_t)align_up_u64(l1_bytes, std::max<uint64_t>(4096, csize));
        void *l1_buf = nullptr;
        if (posix_memalign(&l1_buf, 4096, l1_read_sz) != 0 ||
            !read_exact(fd_, l1_buf, l1_read_sz, l1_table_offset_)) {
            free(l1_buf);
            close_image();
            return false;
        }
        for (uint32_t i = 0; i < l1_size_; i++) {
            l1_table_[i] = rd_be64((const uint8_t *)l1_buf + (size_t)i * 8);
        }
        free(l1_buf);
    }

    // Load refcount table (only needed for writable images, safe to load for all)
    rc_table_.assign(rc_table_entries_, 0);
    {
        size_t rt_bytes = (size_t)rc_table_clusters_ * csize;
        void *rt_buf = nullptr;
        if (posix_memalign(&rt_buf, 4096, std::max<size_t>(rt_bytes, 4096)) != 0 ||
            !read_exact(fd_, rt_buf, rt_bytes, rc_table_offset_)) {
            free(rt_buf);
            close_image();
            return false;
        }
        for (uint32_t i = 0; i < rc_table_entries_; i++) {
            rc_table_[i] = rd_be64((const uint8_t *)rt_buf + (size_t)i * 8);
        }
        free(rt_buf);
    }

    // Compute safe next-alloc cluster offset at end of all existing metadata & file size
    uint64_t max_end = align_up_u64((uint64_t)st.st_size, csize);
    max_end = std::max(max_end, l1_table_offset_ + align_up_u64((uint64_t)l1_size_ * 8ULL, csize));
    max_end = std::max(max_end, rc_table_offset_ + (uint64_t)rc_table_clusters_ * csize);
    for (uint64_t rbe : rc_table_) {
        uint64_t off = rbe & REFTABLE_OFFSET_MASK;
        if (off != 0) max_end = std::max(max_end, off + csize);
    }
    for (uint64_t l1e : l1_table_) {
        uint64_t off = l1e & L1E_OFFSET_MASK;
        if (off != 0) max_end = std::max(max_end, off + csize);
    }
    file_alloc_end_ = std::max<uint64_t>(max_end, csize);
    pool_next_off_  = file_alloc_end_;
    pool_remaining_ = 0;

    // Open parent backing file (if any) BEFORE jail/seccomp
    if (!backing_name.empty()) {
        std::string resolved = resolve_relative_path(image_path_, backing_name);
        auto bf = std::make_unique<BackingFile>();

        bool force_raw   = (backing_fmt == "raw");
        bool force_qcow2 = (backing_fmt == "qcow2");
        bool open_as_qcow2 = force_qcow2;

        if (!force_raw && !force_qcow2) {
            int pfd = open(resolved.c_str(), O_RDONLY | O_CLOEXEC);
            if (pfd < 0) {
                fprintf(stderr, "[qcow2] open backing %s: %s\n",
                        resolved.c_str(), strerror(errno));
                close_image();
                return false;
            }
            open_as_qcow2 = probe_fd(pfd);
            close(pfd);
        }

        if (open_as_qcow2) {
            bf->qcow2 = std::make_unique<Qcow2Image>();
            if (!bf->qcow2->open_image(resolved.c_str(), true /* readonly */,
                                       direct_io_, depth + 1)) {
                close_image();
                return false;
            }
        } else {
            int rflags = O_RDONLY | O_CLOEXEC;
            if (direct_io_) rflags |= O_DIRECT;
            int rfd = open(resolved.c_str(), rflags);
            if (rfd < 0 && direct_io_ && (errno == EINVAL || errno == EOPNOTSUPP)) {
                rfd = open(resolved.c_str(), O_RDONLY | O_CLOEXEC);
            }
            if (rfd < 0) {
                fprintf(stderr, "[qcow2] open raw backing %s: %s\n",
                        resolved.c_str(), strerror(errno));
                close_image();
                return false;
            }
            struct stat rst = {};
            if (fstat(rfd, &rst) < 0) {
                close(rfd);
                close_image();
                return false;
            }
            bf->raw_fd = rfd;
            bf->raw_size = (uint64_t)rst.st_size;
        }
        backing_ = std::move(bf);
    }

    return true;
}

void Qcow2Image::close_image() {
    if (fd_ >= 0 && !readonly_) {
        flush();
    }
    backing_.reset();

    {
        std::unique_lock<std::shared_mutex> lk(l2_mtx_);
        for (auto &kv : l2_map_) {
            free(kv.second->data);
            kv.second->data = nullptr;
        }
        l2_map_.clear();
        l2_lru_.clear();
        l2_lru_pos_.clear();
        l2_dirty_count_.store(0, std::memory_order_relaxed);
    }
    {
        std::lock_guard<std::mutex> lk(alloc_mtx_);
        for (auto &kv : rc_map_) {
            free(kv.second->data);
            kv.second->data = nullptr;
        }
        rc_map_.clear();
        rc_lru_.clear();
        rc_lru_pos_.clear();
        rc_table_.clear();
        rc_table_dirty_ = false;
        rc_dirty_count_ = 0;
        pool_remaining_ = 0;
    }
    {
        std::unique_lock<std::shared_mutex> lk(l1_mtx_);
        l1_table_.clear();
        l1_dirty_ = false;
    }

    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
}

// ---------------------------------------------------------------------------
// L2 table cache (shared_mutex for lock-free-like concurrent reads)
// ---------------------------------------------------------------------------

bool Qcow2Image::load_l2_locked(uint64_t l2_offset, std::shared_ptr<AlignedBlock> &out) {
    auto it = l2_map_.find(l2_offset);
    if (it != l2_map_.end()) {
        out = it->second;
        return true;
    }

    // Evict LRU entry if cache is full
    if (l2_map_.size() >= L2_CACHE_MAX_ENTRIES && !l2_lru_.empty()) {
        uint64_t victim_off = l2_lru_.back();
        l2_lru_.pop_back();
        l2_lru_pos_.erase(victim_off);
        auto vit = l2_map_.find(victim_off);
        if (vit != l2_map_.end()) {
            auto blk = vit->second;
            if (blk->dirty && !readonly_) {
                if (!write_exact(fd_, blk->data, cluster_size_, blk->host_offset))
                    return false;
                blk->dirty = false;
            }
            free(blk->data);
            blk->data = nullptr;
            l2_map_.erase(vit);
        }
    }

    uint8_t *buf = alloc_aligned_cluster();
    if (!buf) return false;
    if (!read_exact(fd_, buf, cluster_size_, l2_offset)) {
        free(buf);
        return false;
    }

    auto blk = std::make_shared<AlignedBlock>();
    blk->host_offset = l2_offset;
    blk->data        = buf;
    blk->dirty       = false;

    l2_lru_.push_front(l2_offset);
    l2_lru_pos_[l2_offset] = l2_lru_.begin();
    l2_map_[l2_offset] = blk;
    out = blk;
    return true;
}

bool Qcow2Image::get_l2_table(uint64_t l2_offset, std::shared_ptr<AlignedBlock> &out) {
    // Fast path: concurrent shared read lock across all multiqueue workers
    {
        std::shared_lock<std::shared_mutex> rlk(l2_mtx_);
        auto it = l2_map_.find(l2_offset);
        if (it != l2_map_.end()) {
            out = it->second;
            return true;
        }
    }
    // Slow path: exclusive load on cache miss
    std::unique_lock<std::shared_mutex> wlk(l2_mtx_);
    return load_l2_locked(l2_offset, out);
}

bool Qcow2Image::get_or_create_l2_table(uint32_t l1_idx, std::shared_ptr<AlignedBlock> &out) {
    if (l1_idx >= l1_size_) return false;

    // Fast path: check L1 under shared lock
    uint64_t l2_off = 0;
    {
        std::shared_lock<std::shared_mutex> rlk(l1_mtx_);
        l2_off = l1_table_[l1_idx] & L1E_OFFSET_MASK;
    }
    if (l2_off != 0) {
        return get_l2_table(l2_off, out);
    }

    // Slow path: allocate a brand-new zeroed L2 table cluster
    std::unique_lock<std::shared_mutex> l1_wlk(l1_mtx_);
    l2_off = l1_table_[l1_idx] & L1E_OFFSET_MASK;
    if (l2_off != 0) {
        l1_wlk.unlock();
        return get_l2_table(l2_off, out);
    }

    uint64_t new_l2_off = 0;
    {
        std::lock_guard<std::mutex> alk(alloc_mtx_);
        if (!alloc_clusters_locked(1, new_l2_off)) return false;
    }

    uint8_t *buf = alloc_aligned_cluster(); // zero-initialized
    if (!buf) return false;
    // Write zeroed L2 cluster to disk right away so O_DIRECT / crash safety holds
    if (!write_exact(fd_, buf, cluster_size_, new_l2_off)) {
        free(buf);
        return false;
    }

    auto blk = std::make_shared<AlignedBlock>();
    blk->host_offset = new_l2_off;
    blk->data        = buf;
    blk->dirty       = false;

    {
        std::unique_lock<std::shared_mutex> l2_wlk(l2_mtx_);
        if (l2_map_.size() >= L2_CACHE_MAX_ENTRIES && !l2_lru_.empty()) {
            uint64_t victim_off = l2_lru_.back();
            l2_lru_.pop_back();
            l2_lru_pos_.erase(victim_off);
            auto vit = l2_map_.find(victim_off);
            if (vit != l2_map_.end()) {
                auto vblk = vit->second;
                if (vblk->dirty && !readonly_) {
                    write_exact(fd_, vblk->data, cluster_size_, vblk->host_offset);
                    vblk->dirty = false;
                }
                free(vblk->data);
                vblk->data = nullptr;
                l2_map_.erase(vit);
            }
        }
        l2_lru_.push_front(new_l2_off);
        l2_lru_pos_[new_l2_off] = l2_lru_.begin();
        l2_map_[new_l2_off] = blk;
    }

    l1_table_[l1_idx] = new_l2_off | QCOW_OFLAG_COPIED;
    l1_dirty_ = true;
    out = blk;
    return true;
}

// ---------------------------------------------------------------------------
// Refcount block cache + batch cluster allocator with free-pool refill
// ---------------------------------------------------------------------------

bool Qcow2Image::get_or_create_rc_block_locked(uint64_t rt_idx,
                                               std::shared_ptr<AlignedBlock> &out) {
    if (rt_idx >= rc_table_.size()) {
        fprintf(stderr, "[qcow2] refcount table capacity exceeded (rt_idx=%llu max=%zu)\n",
                (unsigned long long)rt_idx, rc_table_.size());
        return false;
    }

    uint64_t rb_off = rc_table_[rt_idx] & REFTABLE_OFFSET_MASK;
    if (rb_off != 0) {
        auto it = rc_map_.find(rb_off);
        if (it != rc_map_.end()) {
            out = it->second;
            return true;
        }
        // Evict LRU refcount block if full
        if (rc_map_.size() >= RC_CACHE_MAX_ENTRIES && !rc_lru_.empty()) {
            uint64_t voff = rc_lru_.back();
            rc_lru_.pop_back();
            rc_lru_pos_.erase(voff);
            auto vit = rc_map_.find(voff);
            if (vit != rc_map_.end()) {
                if (vit->second->dirty) {
                    if (!write_exact(fd_, vit->second->data, cluster_size_, voff))
                        return false;
                    vit->second->dirty = false;
                }
                free(vit->second->data);
                vit->second->data = nullptr;
                rc_map_.erase(vit);
            }
        }
        uint8_t *buf = alloc_aligned_cluster();
        if (!buf) return false;
        if (!read_exact(fd_, buf, cluster_size_, rb_off)) {
            free(buf);
            return false;
        }
        auto blk = std::make_shared<AlignedBlock>();
        blk->host_offset = rb_off;
        blk->data        = buf;
        blk->dirty       = false;
        rc_lru_.push_front(rb_off);
        rc_lru_pos_[rb_off] = rc_lru_.begin();
        rc_map_[rb_off] = blk;
        out = blk;
        return true;
    }

    // Allocate a new refcount block cluster directly at file_alloc_end_ (or from pool)
    if (pool_remaining_ == 0) {
        if (!refill_free_pool_locked()) return false;
    }
    uint64_t new_rb_off = pool_next_off_;
    pool_next_off_ += cluster_size_;
    pool_remaining_--;

    uint8_t *buf = alloc_aligned_cluster(); // zeroed
    if (!buf) return false;

    auto blk = std::make_shared<AlignedBlock>();
    blk->host_offset = new_rb_off;
    blk->data        = buf;
    blk->dirty       = true;
    rc_dirty_count_++;

    rc_lru_.push_front(new_rb_off);
    rc_lru_pos_[new_rb_off] = rc_lru_.begin();
    rc_map_[new_rb_off] = blk;

    rc_table_[rt_idx] = new_rb_off;
    rc_table_dirty_ = true;

    // Set refcount = 1 for the newly created refcount block itself!
    uint64_t rb_cluster_idx = new_rb_off >> cluster_bits_;
    if (!set_refcount_range_locked(rb_cluster_idx, 1, 1)) return false;

    out = blk;
    return true;
}

bool Qcow2Image::set_refcount_range_locked(uint64_t first_cluster_idx, uint32_t count,
                                           uint64_t val) {
    for (uint32_t i = 0; i < count; i++) {
        uint64_t cidx = first_cluster_idx + i;
        uint64_t rt_idx = cidx / rc_entries_per_block_;
        uint64_t rb_idx = cidx % rc_entries_per_block_;

        std::shared_ptr<AlignedBlock> rblk;
        if (!get_or_create_rc_block_locked(rt_idx, rblk)) return false;

        switch (refcount_bits_) {
        case 1: {
            uint8_t &b = rblk->data[rb_idx >> 3];
            uint8_t mask = (uint8_t)(1U << (rb_idx & 7));
            if (val & 1) b |= mask;
            else b &= ~mask;
            break;
        }
        case 2: {
            uint8_t &b = rblk->data[rb_idx >> 2];
            uint8_t sh = (uint8_t)((rb_idx & 3) * 2);
            b = (uint8_t)((b & ~(3U << sh)) | ((val & 3U) << sh));
            break;
        }
        case 4: {
            uint8_t &b = rblk->data[rb_idx >> 1];
            uint8_t sh = (uint8_t)((rb_idx & 1) * 4);
            b = (uint8_t)((b & ~(0xFU << sh)) | ((val & 0xFU) << sh));
            break;
        }
        case 8:
            rblk->data[rb_idx] = (uint8_t)val;
            break;
        case 16: {
            uint16_t be = htobe16((uint16_t)val);
            memcpy(rblk->data + rb_idx * 2, &be, 2);
            break;
        }
        case 32: {
            uint32_t be = htobe32((uint32_t)val);
            memcpy(rblk->data + rb_idx * 4, &be, 4);
            break;
        }
        case 64: {
            uint64_t be = htobe64(val);
            memcpy(rblk->data + rb_idx * 8, &be, 8);
            break;
        }
        default:
            return false;
        }

        if (!rblk->dirty) {
            rblk->dirty = true;
            rc_dirty_count_++;
        }
    }
    return true;
}

bool Qcow2Image::refill_free_pool_locked() {
    uint64_t batch_bytes = (uint64_t)REFILL_BATCH_CLUSTERS * cluster_size_;
    if (file_alloc_end_ > UINT64_MAX - batch_bytes) return false;
    uint64_t new_end = file_alloc_end_ + batch_bytes;

    // Single fallocate pre-allocates 64 contiguous unwritten (zero-reading) clusters
    // (4 MiB @ 64K) in one syscall, avoiding ext4/XFS fragmentation and O_DIRECT
    // per-write block allocation contention across multiqueue workers.
    if (fallocate(fd_, 0, (off_t)file_alloc_end_, (off_t)batch_bytes) < 0) {
        if (ftruncate(fd_, (off_t)new_end) < 0) {
            perror("[qcow2] fallocate/ftruncate refill");
            return false;
        }
    }

    pool_next_off_  = file_alloc_end_;
    pool_remaining_ = REFILL_BATCH_CLUSTERS;
    file_alloc_end_ = new_end;
    return true;
}

bool Qcow2Image::alloc_clusters_locked(uint32_t count, uint64_t &out_first_host_off) {
    if (count == 0) return false;
    if (pool_remaining_ < count) {
        if (!refill_free_pool_locked()) return false;
        if (pool_remaining_ < count) return false;
    }
    uint64_t off = pool_next_off_;
    pool_next_off_  += (uint64_t)count * cluster_size_;
    pool_remaining_ -= count;

    uint64_t first_cidx = off >> cluster_bits_;
    if (!set_refcount_range_locked(first_cidx, count, 1)) return false;

    out_first_host_off = off;
    return true;
}

// ---------------------------------------------------------------------------
// Metadata flush (crash-ordered: refcount blocks -> reftable -> L2 -> L1 -> fdatasync)
// ---------------------------------------------------------------------------

bool Qcow2Image::flush() {
    if (fd_ < 0 || readonly_) return true;

    // 1. Flush dirty refcount blocks and refcount table FIRST
    {
        std::lock_guard<std::mutex> alk(alloc_mtx_);
        for (auto &kv : rc_map_) {
            if (kv.second->dirty) {
                if (!write_exact(fd_, kv.second->data, cluster_size_, kv.first))
                    return false;
                kv.second->dirty = false;
            }
        }
        rc_dirty_count_ = 0;

        if (rc_table_dirty_) {
            size_t rt_bytes = (size_t)rc_table_clusters_ * cluster_size_;
            void *rt_buf = nullptr;
            if (posix_memalign(&rt_buf, 4096, std::max<size_t>(rt_bytes, 4096)) != 0)
                return false;
            memset(rt_buf, 0, std::max<size_t>(rt_bytes, 4096));
            for (uint32_t i = 0; i < rc_table_entries_; i++) {
                wr_be64((uint8_t *)rt_buf + (size_t)i * 8, rc_table_[i]);
            }
            bool ok = write_exact(fd_, rt_buf, rt_bytes, rc_table_offset_);
            free(rt_buf);
            if (!ok) return false;
            rc_table_dirty_ = false;
        }
    }

    // 2. Flush all dirty L2 tables
    {
        std::unique_lock<std::shared_mutex> l2_wlk(l2_mtx_);
        for (auto &kv : l2_map_) {
            if (kv.second->dirty) {
                if (!write_exact(fd_, kv.second->data, cluster_size_, kv.first))
                    return false;
                kv.second->dirty = false;
            }
        }
        l2_dirty_count_.store(0, std::memory_order_relaxed);
    }

    // 3. Flush L1 table if dirty (aligned to cluster_size for O_DIRECT)
    {
        std::unique_lock<std::shared_mutex> l1_wlk(l1_mtx_);
        if (l1_dirty_ && l1_size_ > 0) {
            size_t l1_bytes = (size_t)l1_size_ * 8ULL;
            size_t l1_wr_sz = (size_t)align_up_u64(l1_bytes, std::max<uint64_t>(4096, cluster_size_));
            void *l1_buf = nullptr;
            if (posix_memalign(&l1_buf, 4096, l1_wr_sz) != 0) return false;
            memset(l1_buf, 0, l1_wr_sz);
            for (uint32_t i = 0; i < l1_size_; i++) {
                wr_be64((uint8_t *)l1_buf + (size_t)i * 8, l1_table_[i]);
            }
            bool ok = write_exact(fd_, l1_buf, l1_wr_sz, l1_table_offset_);
            free(l1_buf);
            if (!ok) return false;
            l1_dirty_ = false;
        }
    }

    return (fdatasync(fd_) == 0);
}

// ---------------------------------------------------------------------------
// Read-only cluster lookup across overlay + parent backing chain
// ---------------------------------------------------------------------------

bool Qcow2Image::lookup_cluster_ro(uint64_t guest_cluster, int &out_fd,
                                   uint64_t &out_host_off, Qcow2ExtentKind &out_kind) {
    uint64_t l1_idx = guest_cluster >> l2_bits_;
    uint64_t l2_idx = guest_cluster & ((1ULL << l2_bits_) - 1ULL);

    uint64_t l2_off = 0;
    {
        std::shared_lock<std::shared_mutex> rlk(l1_mtx_);
        if (l1_idx < l1_size_) {
            l2_off = l1_table_[l1_idx] & L1E_OFFSET_MASK;
        }
    }

    if (l2_off != 0) {
        std::shared_ptr<AlignedBlock> l2;
        if (!get_l2_table(l2_off, l2)) return false;

        uint64_t raw_be = __atomic_load_n((const uint64_t *)(l2->data + l2_idx * 8),
                                          __ATOMIC_ACQUIRE);
        uint64_t l2e = be64toh(raw_be);

        if (l2e & QCOW_OFLAG_COMPRESSED) {
            fprintf(stderr, "[qcow2] compressed clusters are not supported\n");
            return false;
        }
        if (version_ >= 3 && (l2e & QCOW_OFLAG_ZERO)) {
            out_kind = Qcow2ExtentKind::ZERO;
            out_fd = -1;
            out_host_off = 0;
            return true;
        }
        uint64_t coff = l2e & L2E_OFFSET_MASK;
        if (coff != 0) {
            out_kind = Qcow2ExtentKind::DATA;
            out_fd = fd_;
            out_host_off = coff;
            return true;
        }
    }

    // Unallocated in this layer -> fall through to parent backing file
    if (backing_) {
        uint64_t guest_off = guest_cluster << cluster_bits_;
        if (backing_->qcow2) {
            if (guest_off >= backing_->qcow2->virtual_size()) {
                out_kind = Qcow2ExtentKind::ZERO;
                out_fd = -1;
                out_host_off = 0;
                return true;
            }
            // Note: parent may have a different cluster size; handle same-cluster fast path
            if (backing_->qcow2->cluster_size() == cluster_size_) {
                return backing_->qcow2->lookup_cluster_ro(guest_cluster, out_fd,
                                                          out_host_off, out_kind);
            }
            // Different cluster sizes handled in map_read() / read_cluster_from_backing()
        } else if (backing_->raw_fd >= 0) {
            if (guest_off < backing_->raw_size) {
                out_kind = Qcow2ExtentKind::DATA;
                out_fd = backing_->raw_fd;
                out_host_off = guest_off;
                return true;
            }
        }
    }

    out_kind = Qcow2ExtentKind::ZERO;
    out_fd = -1;
    out_host_off = 0;
    return true;
}

bool Qcow2Image::read_cluster_from_backing(uint64_t guest_cluster, uint8_t *dst_buf,
                                           bool &all_zero) {
    all_zero = true;
    if (!backing_) return true;

    uint64_t guest_off = guest_cluster << cluster_bits_;
    if (backing_->qcow2) {
        if (guest_off >= backing_->qcow2->virtual_size()) return true;
        uint64_t to_read = std::min<uint64_t>(cluster_size_,
                                              backing_->qcow2->virtual_size() - guest_off);
        std::vector<Qcow2Extent> exts;
        if (!backing_->qcow2->map_read(guest_off, to_read, exts)) return false;
        bool any_data = false;
        for (const auto &e : exts) {
            if (e.kind == Qcow2ExtentKind::DATA) {
                any_data = true;
                break;
            }
        }
        if (!any_data) return true;
        all_zero = false;
        memset(dst_buf, 0, cluster_size_);
        for (const auto &e : exts) {
            if (e.kind == Qcow2ExtentKind::DATA) {
                if (!read_exact(e.fd, dst_buf + e.guest_off, (size_t)e.length, e.host_offset))
                    return false;
            }
        }
        return true;
    }

    if (backing_->raw_fd >= 0) {
        if (guest_off >= backing_->raw_size) return true;
        uint64_t to_read = std::min<uint64_t>(cluster_size_, backing_->raw_size - guest_off);
        all_zero = false;
        memset(dst_buf, 0, cluster_size_);
        return read_exact(backing_->raw_fd, dst_buf, (size_t)to_read, guest_off);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Public extent mapping for async io_uring multiqueue READ / WRITE
// ---------------------------------------------------------------------------

bool Qcow2Image::map_read(uint64_t guest_offset, uint64_t len,
                          std::vector<Qcow2Extent> &out) {
    out.clear();
    if (len == 0) return true;
    if (guest_offset > virtual_size_ || len > virtual_size_ - guest_offset)
        return false;

    uint64_t rel = 0;
    while (rel < len) {
        uint64_t cur_off = guest_offset + rel;
        uint64_t g_cluster = cur_off >> cluster_bits_;
        uint64_t in_off    = cur_off & cluster_mask_;
        uint64_t chunk     = std::min<uint64_t>(len - rel, cluster_size_ - in_off);

        // Handle mismatched parent cluster size cleanly via recursive map_read
        bool delegated = false;
        if (backing_ && backing_->qcow2 &&
            backing_->qcow2->cluster_size() != cluster_size_) {
            // Check overlay first
            uint64_t l1_idx = g_cluster >> l2_bits_;
            uint64_t l2_idx = g_cluster & ((1ULL << l2_bits_) - 1ULL);
            uint64_t l2_off = 0;
            {
                std::shared_lock<std::shared_mutex> rlk(l1_mtx_);
                if (l1_idx < l1_size_) l2_off = l1_table_[l1_idx] & L1E_OFFSET_MASK;
            }
            bool in_overlay = false;
            if (l2_off != 0) {
                std::shared_ptr<AlignedBlock> l2;
                if (!get_l2_table(l2_off, l2)) return false;
                uint64_t raw_be = __atomic_load_n((const uint64_t *)(l2->data + l2_idx * 8),
                                                  __ATOMIC_ACQUIRE);
                uint64_t l2e = be64toh(raw_be);
                if (l2e & QCOW_OFLAG_COMPRESSED) return false;
                if ((version_ >= 3 && (l2e & QCOW_OFLAG_ZERO)) || (l2e & L2E_OFFSET_MASK) != 0)
                    in_overlay = true;
            }
            if (!in_overlay) {
                delegated = true;
                uint64_t p_vsz = backing_->qcow2->virtual_size();
                if (cur_off >= p_vsz) {
                    out.push_back(Qcow2Extent{Qcow2ExtentKind::ZERO, -1, 0, rel, chunk});
                } else {
                    uint64_t p_len = std::min<uint64_t>(chunk, p_vsz - cur_off);
                    std::vector<Qcow2Extent> sub;
                    if (!backing_->qcow2->map_read(cur_off, p_len, sub)) return false;
                    for (auto &se : sub) {
                        se.guest_off += rel;
                        out.push_back(se);
                    }
                    if (p_len < chunk) {
                        out.push_back(Qcow2Extent{Qcow2ExtentKind::ZERO, -1, 0, rel + p_len, chunk - p_len});
                    }
                }
            }
        }

        if (!delegated) {
            int efd = -1;
            uint64_t eoff = 0;
            Qcow2ExtentKind ekind = Qcow2ExtentKind::ZERO;
            if (!lookup_cluster_ro(g_cluster, efd, eoff, ekind)) return false;

            uint64_t host_off = (ekind == Qcow2ExtentKind::DATA) ? (eoff + in_off) : 0;

            // Coalesce adjacent contiguous extents on the same fd into a single io_uring SQE!
            if (!out.empty() && out.back().kind == ekind && out.back().fd == efd &&
                (ekind == Qcow2ExtentKind::ZERO ||
                 out.back().host_offset + out.back().length == host_off)) {
                out.back().length += chunk;
            } else {
                out.push_back(Qcow2Extent{ekind, efd, host_off, rel, chunk});
            }
        }

        rel += chunk;
    }

    return true;
}

bool Qcow2Image::map_write(uint64_t guest_offset, uint64_t len,
                           std::vector<Qcow2Extent> &out) {
    out.clear();
    if (readonly_) return false;
    if (len == 0) return true;
    if (guest_offset > virtual_size_ || len > virtual_size_ - guest_offset)
        return false;

    uint64_t rel = 0;
    while (rel < len) {
        uint64_t cur_off   = guest_offset + rel;
        uint64_t g_cluster = cur_off >> cluster_bits_;
        uint64_t in_off    = cur_off & cluster_mask_;
        uint64_t chunk     = std::min<uint64_t>(len - rel, cluster_size_ - in_off);
        uint32_t l1_idx    = (uint32_t)(g_cluster >> l2_bits_);
        uint64_t l2_idx    = g_cluster & ((1ULL << l2_bits_) - 1ULL);

        uint64_t host_cluster_off = 0;

        // Fast path: check if cluster is already allocated & COPIED in overlay
        uint64_t l2_off = 0;
        {
            std::shared_lock<std::shared_mutex> rlk(l1_mtx_);
            if (l1_idx < l1_size_) l2_off = l1_table_[l1_idx] & L1E_OFFSET_MASK;
        }
        if (l2_off != 0) {
            std::shared_ptr<AlignedBlock> l2;
            if (!get_l2_table(l2_off, l2)) return false;
            uint64_t raw_be = __atomic_load_n((const uint64_t *)(l2->data + l2_idx * 8),
                                              __ATOMIC_ACQUIRE);
            uint64_t l2e = be64toh(raw_be);
            if ((l2e & QCOW_OFLAG_COPIED) &&
                !(l2e & QCOW_OFLAG_COMPRESSED) &&
                !(version_ >= 3 && (l2e & QCOW_OFLAG_ZERO))) {
                host_cluster_off = l2e & L2E_OFFSET_MASK;
            }
        }

        // Slow path: allocate cluster from batch-refilled pool + CoW if partial cluster
        if (host_cluster_off == 0) {
            std::lock_guard<std::mutex> clk(cow_locks_[g_cluster % COW_LOCK_STRIPES]);

            std::shared_ptr<AlignedBlock> l2;
            if (!get_or_create_l2_table(l1_idx, l2)) return false;

            uint64_t raw_be = __atomic_load_n((const uint64_t *)(l2->data + l2_idx * 8),
                                              __ATOMIC_ACQUIRE);
            uint64_t l2e = be64toh(raw_be);
            if ((l2e & QCOW_OFLAG_COPIED) &&
                !(l2e & QCOW_OFLAG_COMPRESSED) &&
                !(version_ >= 3 && (l2e & QCOW_OFLAG_ZERO)) &&
                (l2e & L2E_OFFSET_MASK) != 0) {
                host_cluster_off = l2e & L2E_OFFSET_MASK;
            } else {
                uint64_t new_host_off = 0;
                {
                    std::lock_guard<std::mutex> alk(alloc_mtx_);
                    if (!alloc_clusters_locked(1, new_host_off)) return false;
                }

                // Partial-cluster write -> CoW-initialize cluster ONLY if non-zero source data exists!
                // Full-cluster write (in_off == 0 && chunk == cluster_size_) skips parent read.
                // Brand-new fallocate/ftruncate clusters already read back as zeros on Linux,
                // so unallocated/zero-parent partial writes avoid 16x zero-fill write amplification.
                bool full_cluster = (in_off == 0 && chunk == cluster_size_);
                if (!full_cluster) {
                    bool is_zero_flag = (version_ >= 3 && (l2e & QCOW_OFLAG_ZERO) != 0);
                    bool has_shared_old = (!is_zero_flag && (l2e & L2E_OFFSET_MASK) != 0 &&
                                           !(l2e & QCOW_OFLAG_COMPRESSED));
                    if (has_shared_old || (!is_zero_flag && backing_)) {
                        uint8_t *scratch = alloc_aligned_cluster();
                        if (!scratch) return false;
                        bool need_write = false;
                        if (has_shared_old) {
                            if (!read_exact(fd_, scratch, cluster_size_, l2e & L2E_OFFSET_MASK)) {
                                free(scratch);
                                return false;
                            }
                            need_write = true;
                        } else {
                            bool all_zero = true;
                            if (!read_cluster_from_backing(g_cluster, scratch, all_zero)) {
                                free(scratch);
                                return false;
                            }
                            need_write = !all_zero;
                        }
                        if (need_write) {
                            if (!write_exact(fd_, scratch, cluster_size_, new_host_off)) {
                                free(scratch);
                                return false;
                            }
                        }
                        free(scratch);
                    }
                }

                // Publish new COPIED L2 entry atomically so concurrent readers/writers see it
                uint64_t new_l2e_be = htobe64(new_host_off | QCOW_OFLAG_COPIED);
                __atomic_store_n((uint64_t *)(l2->data + l2_idx * 8),
                                 new_l2e_be, __ATOMIC_RELEASE);
                if (!l2->dirty) {
                    l2->dirty = true;
                    l2_dirty_count_.fetch_add(1, std::memory_order_relaxed);
                }
                host_cluster_off = new_host_off;
            }
        }

        uint64_t target_off = host_cluster_off + in_off;
        if (!out.empty() && out.back().kind == Qcow2ExtentKind::DATA &&
            out.back().fd == fd_ &&
            out.back().host_offset + out.back().length == target_off) {
            out.back().length += chunk;
        } else {
            out.push_back(Qcow2Extent{Qcow2ExtentKind::DATA, fd_, target_off, rel, chunk});
        }

        rel += chunk;
    }

    return true;
}
