/*
 * Copyright (c) 2026 Samir Das <samiruor@gmail.com>. All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 * Unauthorized copying, reproduction, distribution, or modification of this
 * file, via any medium, is strictly prohibited.
 * All rights reserved.
 */

#include "vmm.hpp"
#include <sys/syscall.h>

// ---------------------------------------------------------------------------
// Virtio MMIO transport (virtiofs)
// ---------------------------------------------------------------------------

void Vmm::virtio_mmio_read(uint64_t off, uint8_t *data, uint32_t len) {
    std::lock_guard<std::mutex> lk(virtiofs_mtx_);
    uint32_t val = 0;
    if (off != VIRTIO_MMIO_INTERRUPT_STATUS) // skip noisy irq status polls
        DBG("virtiofs mmio read: off=0x%lx len=%u", off, len);

    switch (off) {
    case VIRTIO_MMIO_MAGIC_VALUE:  val = 0x74726976; break; // "virt"
    case VIRTIO_MMIO_VERSION:      val = 2;          break; // modern
    case VIRTIO_MMIO_DEVICE_ID:    val = VIRTIO_DEV_FS; break;
    case VIRTIO_MMIO_VENDOR_ID:    val = VIRTIO_VENDOR_ID; break;

    case VIRTIO_MMIO_DEVICE_FEATURES:
        if (vdev_features_sel_ == 0)
            val = (uint32_t)(vu_features_ & 0xFFFFFFFF);
        else if (vdev_features_sel_ == 1)
            val = (uint32_t)(vu_features_ >> 32);
        break;

    case VIRTIO_MMIO_QUEUE_NUM_MAX:
        val = 1024;
        break;

    case VIRTIO_MMIO_QUEUE_READY:
        if (vqueue_sel_ < NUM_QUEUES)
            val = vqs_[vqueue_sel_].ready;
        break;

    case VIRTIO_MMIO_INTERRUPT_STATUS:
        val = virq_status_;
        break;

    case VIRTIO_MMIO_STATUS:
        val = vdev_status_;
        break;

    case VIRTIO_MMIO_CONFIG_GEN:
        val = 0;
        break;

    case VIRTIO_MMIO_SHM_LEN_LOW:
    case VIRTIO_MMIO_SHM_LEN_HIGH:
    case VIRTIO_MMIO_SHM_BASE_LOW:
    case VIRTIO_MMIO_SHM_BASE_HIGH:
        // DAX window not supported -- return -1 per spec
        val = 0xFFFFFFFF;
        break;

    default:
        // Config space reads (bounds-checked to avoid OOB host read)
        if (off >= VIRTIO_MMIO_CONFIG && off < VIRTIO_MMIO_CONFIG + sizeof(fs_config_)) {
            uint32_t cfg_off = (uint32_t)(off - VIRTIO_MMIO_CONFIG);
            uint32_t avail = (uint32_t)(sizeof(fs_config_) - cfg_off);
            uint32_t copy_len = std::min(len, std::min(avail, 4U));
            memset(data, 0, len);
            memcpy(data, (const uint8_t *)&fs_config_ + cfg_off, copy_len);
            return;
        }
        break;
    }

    memset(data, 0, len);
    memcpy(data, &val, (len < 4) ? len : 4);
}

void Vmm::virtio_mmio_write(uint64_t off, const uint8_t *data, uint32_t len) {
    std::lock_guard<std::mutex> lk(virtiofs_mtx_);
    uint32_t val = 0;
    memcpy(&val, data, (len < 4) ? len : 4);

    switch (off) {
    case VIRTIO_MMIO_DEVICE_FEATURES_SEL:
        vdev_features_sel_ = val;
        break;

    case VIRTIO_MMIO_DRIVER_FEATURES_SEL:
        vdrv_features_sel_ = val;
        break;

    case VIRTIO_MMIO_DRIVER_FEATURES:
        if (vdrv_features_sel_ == 0)
            vdrv_features_ = (vdrv_features_ & 0xFFFFFFFF00000000ULL) | val;
        else if (vdrv_features_sel_ == 1)
            vdrv_features_ = (vdrv_features_ & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;

    case VIRTIO_MMIO_QUEUE_SEL:
        vqueue_sel_ = val;
        break;

    case VIRTIO_MMIO_QUEUE_NUM:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].num = val;
        break;

    case VIRTIO_MMIO_QUEUE_READY:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].ready = val;
        break;

    case VIRTIO_MMIO_QUEUE_NOTIFY:
        virtio_kick(val);
        break;

    case VIRTIO_MMIO_INTERRUPT_ACK:
        virq_status_ &= ~val;
        if (virq_status_ == 0) {
            // Lower the IRQ line when all interrupts are acknowledged
            set_irq_line(VIRTIO_MMIO_IRQ, 0);
        }
        break;

    case VIRTIO_MMIO_STATUS: {
        uint32_t old = vdev_status_;
        vdev_status_ = val;
        DBG("virtiofs STATUS: 0x%x -> 0x%x", old, val);
        if (val == 0) {
            // Device reset
            for (auto &q : vqs_) { q = {}; }
            vdrv_features_ = 0;
            virq_status_ = 0;
        }
        // DRIVER_OK (bit 2) -- queues are fully configured, wire up vhost-user
        if ((val & 0x4) && !(old & 0x4)) {
            vu_setup();
        }
        break;
    }

    case VIRTIO_MMIO_QUEUE_DESC_LOW:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].desc = (vqs_[vqueue_sel_].desc & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DESC_HIGH:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].desc = (vqs_[vqueue_sel_].desc & 0xFFFFFFFFULL)
                                   | ((uint64_t)val << 32);
        break;

    case VIRTIO_MMIO_QUEUE_DRIVER_LOW:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].driver = (vqs_[vqueue_sel_].driver & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DRIVER_HIGH:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].driver = (vqs_[vqueue_sel_].driver & 0xFFFFFFFFULL)
                                     | ((uint64_t)val << 32);
        break;

    case VIRTIO_MMIO_QUEUE_DEVICE_LOW:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].device = (vqs_[vqueue_sel_].device & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DEVICE_HIGH:
        if (vqueue_sel_ < NUM_QUEUES)
            vqs_[vqueue_sel_].device = (vqs_[vqueue_sel_].device & 0xFFFFFFFFULL)
                                     | ((uint64_t)val << 32);
        break;

    case VIRTIO_MMIO_SHM_SEL:
        shm_sel_ = val;
        break;

    default:
        break;
    }
}

void Vmm::virtio_kick(uint32_t qidx) {
    if (qidx >= NUM_QUEUES) return;
    auto &q = vqs_[qidx];

    // Signal virtiofsd via the kick eventfd
    if (q.kick_fd >= 0) {
        uint64_t one = 1;
        ssize_t nw = ::write(q.kick_fd, &one, sizeof(one));
        (void)nw;
    }
}

// Check if virtiofsd has signaled any call_fd, and if so,
// set virq_status and inject an interrupt.
void Vmm::check_virtio_irqs() {
    if (!virtio_active_) return;
    bool need_irq = false;
    for (int i = 0; i < NUM_QUEUES; i++) {
        if (vqs_[i].call_fd >= 0) {
            uint64_t v;
            if (::read(vqs_[i].call_fd, &v, 8) > 0)
                need_irq = true;
        }
    }
    if (need_irq) {
        std::lock_guard<std::mutex> lk(virtiofs_mtx_);
        virq_status_ |= 1; // used buffer notification
        set_irq_line(VIRTIO_MMIO_IRQ, 1);
    }
}

static void sigusr1_handler(int) {
    // No-op: just interrupts KVM_RUN so the run loop can check for IRQs
}

// Background thread that polls call_fds and sends a signal to interrupt
// KVM_RUN when virtiofsd has completed a request.
void *Vmm::irq_thread_func(void *arg) {
    auto *vmm = static_cast<Vmm *>(arg);

    while (vmm->irq_thread_running_.load(std::memory_order_relaxed)) {
        struct pollfd fds[NUM_QUEUES + 1];
        int nfds = 0;

        for (int i = 0; i < NUM_QUEUES; i++) {
            if (vmm->vqs_[i].call_fd >= 0) {
                fds[nfds].fd = vmm->vqs_[i].call_fd;
                fds[nfds].events = POLLIN;
                fds[nfds].revents = 0;
                nfds++;
            }
        }
        // Also poll the wakeup fd to allow clean shutdown
        fds[nfds].fd = vmm->irq_wakeup_fd_;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;

        int ret = poll(fds, nfds, 10); // 10ms timeout (allows rapid HLT detection)

        // Check wakeup fd (shutdown signal)
        if (ret > 0 && fds[nfds - 1].revents & POLLIN) {
            uint64_t v;
            ssize_t nr = ::read(vmm->irq_wakeup_fd_, &v, 8);
            (void)nr;
            break;
        }

        // Wake vCPU: either a call_fd has data (virtiofsd completed a request)
        // or the timeout expired (allows the run loop to check for HLT).
        pthread_kill(vmm->vcpu_thread_, SIGUSR1);
    }
    return nullptr;
}

void Vmm::start_irq_thread() {
    if (irq_thread_running_.load()) return;

    // Set up SIGUSR1 handler before starting the thread
    struct sigaction sa = {};
    sa.sa_handler = sigusr1_handler;
    sa.sa_flags = 0; // No SA_RESTART -- we want KVM_RUN to return EINTR
    sigaction(SIGUSR1, &sa, nullptr);

    irq_wakeup_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    irq_thread_running_.store(true);
    vcpu_thread_ = pthread_self(); // run() is called from this thread
    pthread_create(&irq_thread_, nullptr, irq_thread_func, this);
}

// ---------------------------------------------------------------------------
// Vhost-user protocol
// ---------------------------------------------------------------------------

bool Vmm::vu_connect(const char *sock_path) {
    vu_sock_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (vu_sock_ < 0) { perror("socket"); return false; }

    struct sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

    // Retry connection with fast exponential backoff
    for (int us = 50; us <= 50000; us = std::min(us * 2, 50000)) {
        if (connect(vu_sock_, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            DBG("vu_connect: connected after backoff=%dus", us);
            return true;
        }
        usleep(us);
    }

    perror("connect to virtiofsd");
    return false;
}

bool Vmm::vu_send(uint32_t req, const void *payload, uint32_t sz,
                   const int *fds, int nfds) {
    if (sz > sizeof(VhostUserMsg::payload) || nfds < 0 || nfds > 8) {
        fprintf(stderr, "[VMM] vu_send(req=%u) invalid size=%u nfds=%d\n",
                req, sz, nfds);
        return false;
    }
    VhostUserMsg msg = {};
    msg.hdr.request = req;
    msg.hdr.flags   = VHOST_USER_VERSION;
    msg.hdr.size    = sz;
    if (sz > 0) memcpy(&msg.payload, payload, sz);

    struct iovec iov = { &msg, VHOST_USER_HDR_SIZE + sz };
    struct msghdr mh = {};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;

    char cmsg_buf[CMSG_SPACE(sizeof(int) * 8)] = {};
    if (nfds > 0) {
        mh.msg_control = cmsg_buf;
        mh.msg_controllen = CMSG_SPACE(nfds * sizeof(int));
        auto *cmsg = CMSG_FIRSTHDR(&mh);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type  = SCM_RIGHTS;
        cmsg->cmsg_len   = CMSG_LEN(nfds * sizeof(int));
        memcpy(CMSG_DATA(cmsg), fds, nfds * sizeof(int));
    }

    ssize_t ret = sendmsg(vu_sock_, &mh, 0);
    if (ret <= 0) {
        fprintf(stderr, "[VMM] vu_send(req=%u) failed: %s\n",
                req, strerror(errno));
        return false;
    }
    return true;
}

bool Vmm::vu_recv(VhostUserMsg &msg) {
    memset(&msg, 0, sizeof(msg));
    struct iovec iov = { &msg, sizeof(msg) };
    struct msghdr mh = {};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    char cmsg_buf[CMSG_SPACE(sizeof(int) * 8)] = {};
    mh.msg_control = cmsg_buf;
    mh.msg_controllen = sizeof(cmsg_buf);

    ssize_t n = recvmsg(vu_sock_, &mh, 0);
    if (n < (ssize_t)VHOST_USER_HDR_SIZE) {
        fprintf(stderr, "[VMM] vu_recv failed (%zd bytes)\n", n);
        return false;
    }
    return true;
}

bool Vmm::vu_transact(uint32_t req, const void *payload, uint32_t sz,
                      VhostUserMsg &reply, const int *fds, int nfds) {
    if (!vu_send(req, payload, sz, fds, nfds)) return false;
    return vu_recv(reply);
}

// Early init: get features, set owner, share memory with virtiofsd.
bool Vmm::vu_early_init() {
    DBG("vu_early_init: starting vhost-user handshake");
    VhostUserMsg reply = {};

    // 1. Get backend features
    if (!vu_transact(VU_GET_FEATURES, nullptr, 0, reply)) {
        fprintf(stderr, "[VMM] vhost-user GET_FEATURES failed\n");
        return false;
    }
    vu_features_ = reply.payload.u64;

    // SET_FEATURES must come first -- ack all offered features.
    uint64_t ack_features = vu_features_;
    if (!vu_send(VU_SET_FEATURES, &ack_features, 8)) return false;

    // Expose to guest: VERSION_1 must be present.
    vu_features_ |= VIRT_F_VERSION_1;

    // 2. Protocol features
    uint64_t proto = 0;
    if (vu_transact(VU_GET_PROTOCOL_FEATURES, nullptr, 0, reply)) {
        vu_proto_features_ = reply.payload.u64;

        proto = vu_proto_features_ & (VU_PROTO_F_MQ | VU_PROTO_F_REPLY_ACK
                                      | VU_PROTO_F_BACKEND_REQ
                                      | VU_PROTO_F_BACKEND_SEND_FD
                                      | VU_PROTO_F_CONFIG);
        if (!vu_send(VU_SET_PROTOCOL_FEATURES, &proto, 8)) return false;
    }

    // 3. Set owner
    if (!vu_send(VU_SET_OWNER, nullptr, 0)) return false;

    // 4. Share guest RAM with virtiofsd (supports >3 GiB split)
    VhostUserMemMsg mem = {};
    int ram_fds[2] = { ram_memfd_, ram_memfd_ };
    mem.nregions = (high_ram_bytes_ > 0) ? 2 : 1;
    mem.regions[0].guest_phys_addr = RAM_BASE_GPA;
    mem.regions[0].memory_size     = low_ram_bytes_;
    mem.regions[0].userspace_addr  = (uint64_t)ram_;
    mem.regions[0].mmap_offset     = 0;
#if defined(__x86_64__)
    if (high_ram_bytes_ > 0) {
        mem.regions[1].guest_phys_addr = HIGH_RAM_BASE;
        mem.regions[1].memory_size     = high_ram_bytes_;
        mem.regions[1].userspace_addr  = (uint64_t)((uint8_t *)ram_ + low_ram_bytes_);
        mem.regions[1].mmap_offset     = low_ram_bytes_;
    }
#endif
    if (!vu_send(VU_SET_MEM_TABLE, &mem,
                 sizeof(uint64_t) + mem.nregions * sizeof(VhostUserMemRegion),
                 ram_fds, (int)mem.nregions)) {
        fprintf(stderr, "[VMM] SET_MEM_TABLE failed\n");
        return false;
    }

    // 5. Backend request channel (if supported)
    if (proto & VU_PROTO_F_BACKEND_REQ) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
            vu_backend_sock_ = sv[0];
            uint64_t dummy = 0;
            vu_send(VU_SET_BACKEND_REQ_FD, &dummy, 0, &sv[1], 1);
            close(sv[1]);
        }
    }

    return true;
}

// Late init: called when guest writes DRIVER_OK to the virtio status register.
bool Vmm::vu_setup() {
    if (virtio_active_ || vu_sock_ < 0) return true;

    // Set up each virtqueue
    for (int i = 0; i < NUM_QUEUES; i++) {
        auto &q = vqs_[i];
        if (q.num == 0 || !q.ready) continue;

        if (q.call_fd >= 0) close(q.call_fd);
        if (q.kick_fd >= 0) close(q.kick_fd);

        q.kick_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        q.call_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

        VhostUserVringState vs = { (uint32_t)i, q.num };
        vu_send(VU_SET_VRING_NUM, &vs, sizeof(vs));

        VhostUserVringState base = { (uint32_t)i, 0 };
        vu_send(VU_SET_VRING_BASE, &base, sizeof(base));

        VhostUserVringAddr va = {};
        va.index          = i;
        va.desc_user_addr  = (uint64_t)gpa_ptr(q.desc);
        va.used_user_addr  = (uint64_t)gpa_ptr(q.device);
        va.avail_user_addr = (uint64_t)gpa_ptr(q.driver);
        vu_send(VU_SET_VRING_ADDR, &va, sizeof(va));

        uint64_t kick_msg = (uint64_t)i | (0ULL << 8);
        vu_send(VU_SET_VRING_KICK, &kick_msg, 8, &q.kick_fd, 1);

        uint64_t call_msg = (uint64_t)i;
        vu_send(VU_SET_VRING_CALL, &call_msg, 8, &q.call_fd, 1);

        VhostUserVringState en = { (uint32_t)i, 1 };
        vu_send(VU_SET_VRING_ENABLE, &en, sizeof(en));
    }

    virtio_active_ = true;
    start_irq_thread();
    return true;
}

bool Vmm::start_virtiofsd(const char *shared_dir) {
    char sock_dir[] = "/tmp/vmtainer-XXXXXX";
    if (!mkdtemp(sock_dir)) {
        perror("mkdtemp virtiofsd");
        return false;
    }
    chmod(sock_dir, 0700);
    char sock_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/vhost.sock", sock_dir);
    unlink(sock_path);

    virtiofsd_pid_ = fork();
    if (virtiofsd_pid_ < 0) { perror("fork virtiofsd"); return false; }

    if (virtiofsd_pid_ == 0) {
        // Close all inherited host FDs > 2 to prevent leaking KVM/disk/TAP FDs
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++)
            close(fd);
        setenv("RUST_LOG", "error", 1);
        const char *sandbox_mode = getenv("VMTAINER_VIRTIOFSD_SANDBOX");
        if (!sandbox_mode || !sandbox_mode[0])
            sandbox_mode = "namespace";
        execlp("/usr/libexec/virtiofsd", "virtiofsd",
               "--socket-path", sock_path,
               "--shared-dir", shared_dir,
               "--sandbox", sandbox_mode,
               "--cache", "auto",
               (char *)nullptr);
        perror("exec virtiofsd");
        _exit(1);
    }

    if (timing_entrypoint_) printf("[+%6.2fms] ", ms_since_start());
    printf("[VMM] started virtiofsd (pid %d) sharing %s\n",
           virtiofsd_pid_, shared_dir);

    if (!vu_connect(sock_path)) {
        fprintf(stderr, "[VMM] failed to connect to virtiofsd\n");
        return false;
    }

    if (!vu_early_init()) {
        fprintf(stderr, "[VMM] vhost-user early init failed\n");
        return false;
    }

    setup_virtio_fs();

    if (timing_entrypoint_) printf("[+%6.2fms] ", ms_since_start());
    printf("[VMM] virtiofs connected, tag='myfs'\n");
    return true;
}

bool Vmm::setup_virtio_fs(bool add_cmdline) {
    memset(&fs_config_, 0, sizeof(fs_config_));
    strncpy(fs_config_.tag, "myfs", sizeof(fs_config_.tag));
    fs_config_.num_request_queues = 1;

    if (vu_features_ == 0) {
        vu_features_ = VIRT_F_VERSION_1;
    }

    if (add_cmdline) {
        char mmio_param[128];
        snprintf(mmio_param, sizeof(mmio_param),
                 " virtio_mmio.device=0x%lx@0x%llx:%u",
                 VIRTIO_MMIO_SIZE,
                 (unsigned long long)VIRTIO_MMIO_GPA,
                 VIRTIO_MMIO_IRQ);
        strncat(cmdline_, mmio_param, sizeof(cmdline_) - strlen(cmdline_) - 1);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Virtio-net: TAP, MMIO transport, TX/RX
// ---------------------------------------------------------------------------

int Vmm::open_tap(const char *name) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/net/tun"); return -1; }

    struct ifreq ifr = {};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("TUNSETIFF");
        close(fd);
        return -1;
    }

    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

bool Vmm::setup_virtio_net(const uint8_t mac[6], bool add_cmdline) {
    memcpy(net_config_.mac, mac, 6);
    net_config_.status = VIRTIO_NET_S_LINK_UP;
    net_config_.max_vq_pairs = 1;
    net_config_.mtu = 1500;

    if (add_cmdline) {
        char mmio_param[128];
        snprintf(mmio_param, sizeof(mmio_param),
                 " virtio_mmio.device=0x%lx@0x%llx:%u",
                 VIRTIO_NET_MMIO_SIZE,
                 (unsigned long long)VIRTIO_NET_MMIO_GPA,
                 VIRTIO_NET_MMIO_IRQ);
        strncat(cmdline_, mmio_param, sizeof(cmdline_) - strlen(cmdline_) - 1);
    }

    if (timing_entrypoint_) printf("[+%6.2fms] ", ms_since_start());
    printf("[VMM] virtio-net: mac=%02x:%02x:%02x:%02x:%02x:%02x%s\n",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
           add_cmdline ? " (cmdline)" : " (restore)");
    return true;
}

bool Vmm::connect_tap(const char *tap_name) {
    DBG("connect_tap: name=%s", tap_name);
    tap_fd_ = open_tap(tap_name);
    if (tap_fd_ < 0) return false;
    DBG("connect_tap: fd=%d", tap_fd_);
    if (timing_entrypoint_) printf("[+%6.2fms] ", ms_since_start());
    printf("[VMM] TAP connected: %s\n", tap_name);
    return true;
}

void Vmm::net_mmio_read(uint64_t off, uint8_t *data, uint32_t len) {
    std::lock_guard<std::mutex> lk(net_mtx_);
    uint32_t val = 0;
    DBG("net mmio read: off=0x%lx len=%u", off, len);

    switch (off) {
    case VIRTIO_MMIO_MAGIC_VALUE:  val = 0x74726976; break; // "virt"
    case VIRTIO_MMIO_VERSION:      val = 2;          break;
    case VIRTIO_MMIO_DEVICE_ID:    val = VIRTIO_DEV_NET; break;
    case VIRTIO_MMIO_VENDOR_ID:    val = VIRTIO_VENDOR_ID; break;

    case VIRTIO_MMIO_DEVICE_FEATURES: {
        uint64_t feat = VIRTIO_NET_F_MAC | VIRT_F_VERSION_1;
        if (net_features_sel_ == 0) val = (uint32_t)(feat & 0xFFFFFFFF);
        else if (net_features_sel_ == 1) val = (uint32_t)(feat >> 32);
        break;
    }
    case VIRTIO_MMIO_QUEUE_NUM_MAX: val = 256; break;
    case VIRTIO_MMIO_QUEUE_READY:
        if (net_queue_sel_ < NET_NUM_QUEUES) val = net_vqs_[net_queue_sel_].ready;
        break;
    case VIRTIO_MMIO_INTERRUPT_STATUS: val = net_irq_status_; break;
    case VIRTIO_MMIO_STATUS:       val = net_status_;  break;
    case VIRTIO_MMIO_CONFIG_GEN:   val = 0;           break;
    case VIRTIO_MMIO_SHM_LEN_LOW:
    case VIRTIO_MMIO_SHM_LEN_HIGH:
    case VIRTIO_MMIO_SHM_BASE_LOW:
    case VIRTIO_MMIO_SHM_BASE_HIGH: val = 0xFFFFFFFF; break;
    default:
        if (off >= VIRTIO_MMIO_CONFIG &&
            off < VIRTIO_MMIO_CONFIG + sizeof(net_config_)) {
            uint32_t cfg_off = (uint32_t)(off - VIRTIO_MMIO_CONFIG);
            uint32_t avail = (uint32_t)(sizeof(net_config_) - cfg_off);
            uint32_t copy_len = std::min(len, std::min(avail, 4U));
            memset(data, 0, len);
            memcpy(data, (const uint8_t *)&net_config_ + cfg_off, copy_len);
            return;
        }
        break;
    }
    memset(data, 0, len);
    memcpy(data, &val, (len < 4) ? len : 4);
}

void Vmm::net_mmio_write(uint64_t off, const uint8_t *data, uint32_t len) {
    std::lock_guard<std::mutex> lk(net_mtx_);
    uint32_t val = 0;
    memcpy(&val, data, (len < 4) ? len : 4);

    switch (off) {
    case VIRTIO_MMIO_DEVICE_FEATURES_SEL: net_features_sel_ = val; break;
    case VIRTIO_MMIO_DRIVER_FEATURES_SEL: net_drv_features_sel_ = val; break;
    case VIRTIO_MMIO_DRIVER_FEATURES:
        if (net_drv_features_sel_ == 0)
            net_drv_features_ = (net_drv_features_ & 0xFFFFFFFF00000000ULL) | val;
        else if (net_drv_features_sel_ == 1)
            net_drv_features_ = (net_drv_features_ & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_SEL: net_queue_sel_ = val; break;
    case VIRTIO_MMIO_QUEUE_NUM:
        if (net_queue_sel_ < NET_NUM_QUEUES && val > 0 && val <= 256 &&
            (val & (val - 1)) == 0)
            net_vqs_[net_queue_sel_].num = val;
        break;
    case VIRTIO_MMIO_QUEUE_READY:
        if (net_queue_sel_ < NET_NUM_QUEUES) net_vqs_[net_queue_sel_].ready = val;
        break;
    case VIRTIO_MMIO_QUEUE_NOTIFY:
        if (net_active_ && net_wakeup_fd_ >= 0) {
            uint64_t one = 1;
            ssize_t nw = ::write(net_wakeup_fd_, &one, sizeof(one));
            (void)nw;
        }
        break;
    case VIRTIO_MMIO_INTERRUPT_ACK:
        net_irq_status_ &= ~val;
        if (net_irq_status_ == 0) {
            set_irq_line(VIRTIO_NET_MMIO_IRQ, 0);
        }
        break;
    case VIRTIO_MMIO_STATUS: {
        uint32_t old = net_status_;
        net_status_ = val;
        if (val == 0) {
            net_active_ = false;
            net_thread_stop_ = true;
            if (net_wakeup_fd_ >= 0) {
                uint64_t one = 1;
                ssize_t nw = ::write(net_wakeup_fd_, &one, sizeof(one));
                (void)nw;
            }
            if (net_thread_running_) {
                net_mtx_.unlock();
                pthread_join(net_thread_, nullptr);
                net_mtx_.lock();
                net_thread_running_ = false;
            }
            if (net_wakeup_fd_ >= 0) {
                close(net_wakeup_fd_);
                net_wakeup_fd_ = -1;
            }
            for (auto &q : net_vqs_) q = {};
            net_drv_features_ = 0;
            net_irq_status_ = 0;
            set_irq_line(VIRTIO_NET_MMIO_IRQ, 0);
        }
        if ((val & 0x4) && !(old & 0x4)) {
            net_active_ = true;
            net_thread_stop_ = false;
            vhost_net_setup();
        }
        break;
    }
    case VIRTIO_MMIO_QUEUE_DESC_LOW:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].desc = (net_vqs_[net_queue_sel_].desc & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DESC_HIGH:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].desc = (net_vqs_[net_queue_sel_].desc & 0xFFFFFFFFULL)
                                          | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_DRIVER_LOW:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].driver = (net_vqs_[net_queue_sel_].driver & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DRIVER_HIGH:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].driver = (net_vqs_[net_queue_sel_].driver & 0xFFFFFFFFULL)
                                            | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_DEVICE_LOW:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].device = (net_vqs_[net_queue_sel_].device & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DEVICE_HIGH:
        if (net_queue_sel_ < NET_NUM_QUEUES)
            net_vqs_[net_queue_sel_].device = (net_vqs_[net_queue_sel_].device & 0xFFFFFFFFULL)
                                            | ((uint64_t)val << 32);
        break;
    default: break;
    }
}

// ---------------------------------------------------------------------------
// Userspace virtio-net data path
// ---------------------------------------------------------------------------

bool Vmm::vhost_net_setup() {
    if (tap_fd_ < 0) return true;

    net_wakeup_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);

    pthread_create(&net_thread_, nullptr, net_thread_func, this);
    net_thread_running_ = true;

    if (timing_entrypoint_) printf("[+%6.2fms] ", ms_since_start());
    printf("[VMM] virtio-net: userspace data path active\n");
    return true;
}

void *net_thread_func(void *arg) {
    auto *vmm = (Vmm *)arg;
    DBG("net_thread: started, tap_fd=%d", vmm->tap_fd_);

    auto gpa_to_hva = [&](uint64_t gpa, size_t len = 1) -> void * {
        return vmm->gpa_to_hva(gpa, len);
    };

    auto &rxq = vmm->net_vqs_[0]; // RX: host -> guest
    auto &txq = vmm->net_vqs_[1]; // TX: guest -> host

    uint16_t rx_last_used = 0;
    uint16_t tx_last_avail = 0;

    // Wait until the queues are ready
    while (!vmm->net_thread_stop_ && (!vmm->net_active_ || !rxq.ready || !txq.ready)) {
        usleep(10000); // 10ms
        if (vmm->tap_fd_ < 0 || vmm->net_thread_stop_) return nullptr;
    }

    uint32_t rx_num = rxq.num;
    uint32_t tx_num = txq.num;
    if (rx_num == 0 || rx_num > 256 || (rx_num & (rx_num - 1)) != 0 ||
        tx_num == 0 || tx_num > 256 || (tx_num & (tx_num - 1)) != 0) {
        fprintf(stderr, "[VMM] net_thread: invalid queue sizes rx=%u tx=%u\n", rx_num, tx_num);
        return nullptr;
    }

    auto *rx_avail = (VringAvail *)gpa_to_hva(rxq.driver, sizeof(VringAvail) + sizeof(uint16_t) * rx_num);
    auto *rx_used  = (VringUsed *)gpa_to_hva(rxq.device, sizeof(VringUsed) + sizeof(VringUsedElem) * rx_num);
    auto *rx_desc  = (VringDesc *)gpa_to_hva(rxq.desc, sizeof(VringDesc) * rx_num);
    auto *tx_avail = (VringAvail *)gpa_to_hva(txq.driver, sizeof(VringAvail) + sizeof(uint16_t) * tx_num);
    auto *tx_used  = (VringUsed *)gpa_to_hva(txq.device, sizeof(VringUsed) + sizeof(VringUsedElem) * tx_num);
    auto *tx_desc  = (VringDesc *)gpa_to_hva(txq.desc, sizeof(VringDesc) * tx_num);

    if (!rx_avail || !rx_used || !rx_desc || !tx_avail || !tx_used || !tx_desc) {
        fprintf(stderr, "[VMM] net_thread: invalid queue addresses\n");
        return nullptr;
    }

    tx_last_avail = tx_used->idx;
    rx_last_used = rx_used->idx;

    uint8_t pkt_buf[65536];
    struct pollfd pfds[2];
    pfds[0].fd = vmm->tap_fd_;
    pfds[0].events = POLLIN;
    pfds[1].fd = vmm->net_wakeup_fd_;
    pfds[1].events = POLLIN;

    while (!vmm->net_thread_stop_ && vmm->tap_fd_ >= 0) {
        bool did_work = false;

        // ---- TX: process guest -> host packets ----
        std::atomic_thread_fence(std::memory_order_acquire);
        uint32_t tx_budget = tx_num;
        while (tx_budget-- > 0 && tx_last_avail != tx_avail->idx) {
            uint16_t desc_idx = tx_avail->ring[tx_last_avail % tx_num];
            uint8_t *out = pkt_buf;
            size_t total = 0;
            uint16_t cur = desc_idx;
            for (int chain = 0; chain < 64; chain++) {
                // Copy descriptor by value to prevent guest TOCTOU mutation
                VringDesc d = tx_desc[cur % tx_num];
                if (d.len > 0 && d.len <= sizeof(pkt_buf) - total) {
                    void *buf = gpa_to_hva(d.addr, d.len);
                    if (buf) {
                        memcpy(out + total, buf, d.len);
                        total += d.len;
                    }
                }
                if (!(d.flags & VRING_DESC_F_NEXT)) break;
                cur = d.next;
            }

            // Write to TAP (skip virtio_net_hdr)
            if (total > sizeof(VirtioNetHdr)) {
                uint8_t *eth = pkt_buf + sizeof(VirtioNetHdr);
                size_t eth_len = total - sizeof(VirtioNetHdr);
                ssize_t nw = ::write(vmm->tap_fd_, eth, eth_len);
                (void)nw;
            }

            auto *ue = &tx_used->ring[tx_used->idx % tx_num];
            ue->id = desc_idx;
            ue->len = 0;
            std::atomic_thread_fence(std::memory_order_release);
            tx_used->idx++;
            tx_last_avail++;
            did_work = true;
        }

        if (did_work) {
            std::lock_guard<std::mutex> lk(vmm->net_mtx_);
            vmm->net_irq_status_ |= 1;
            vmm->set_irq_line(VIRTIO_NET_MMIO_IRQ, 0);
            vmm->set_irq_line(VIRTIO_NET_MMIO_IRQ, 1);
        }

        // ---- RX: drain available packets from TAP into guest ----
        {
            bool rx_did_work = false;
            std::atomic_thread_fence(std::memory_order_acquire);
            uint32_t rx_budget = rx_num;
            while (rx_budget-- > 0 && rx_last_used != rx_avail->idx) {
                ssize_t nr = ::read(vmm->tap_fd_, pkt_buf, sizeof(pkt_buf));
                if (nr <= 0) break;

                uint16_t desc_idx = rx_avail->ring[rx_last_used % rx_num];
                // Copy descriptor by value to prevent guest TOCTOU mutation
                VringDesc d = rx_desc[desc_idx % rx_num];
                if (!(d.flags & VRING_DESC_F_WRITE) || d.len == 0) break;

                size_t total = 0;
                size_t need = sizeof(VirtioNetHdr) + (size_t)nr;
                if (d.len >= need) {
                    void *buf = gpa_to_hva(d.addr, need);
                    if (!buf) break;
                    memset(buf, 0, sizeof(VirtioNetHdr));
                    memcpy((uint8_t *)buf + sizeof(VirtioNetHdr), pkt_buf, (size_t)nr);
                    total = need;
                } else if (d.flags & VRING_DESC_F_NEXT) {
                    size_t hdr_len = std::min((size_t)sizeof(VirtioNetHdr), (size_t)d.len);
                    void *buf = gpa_to_hva(d.addr, hdr_len);
                    VringDesc d2 = rx_desc[d.next % rx_num];
                    if (buf && (d2.flags & VRING_DESC_F_WRITE) && d2.len >= (uint32_t)nr) {
                        void *buf2 = gpa_to_hva(d2.addr, (size_t)nr);
                        if (buf2) {
                            memset(buf, 0, hdr_len);
                            memcpy(buf2, pkt_buf, (size_t)nr);
                            total = sizeof(VirtioNetHdr) + (size_t)nr;
                        }
                    }
                }

                if (total > 0) {
                    auto *ue = &rx_used->ring[rx_used->idx % rx_num];
                    ue->id = desc_idx;
                    ue->len = (uint32_t)total;
                    std::atomic_thread_fence(std::memory_order_release);
                    rx_used->idx++;
                    rx_last_used++;
                    rx_did_work = true;
                } else {
                    break;
                }
            }
            if (rx_did_work) {
                std::lock_guard<std::mutex> lk(vmm->net_mtx_);
                vmm->net_irq_status_ |= 1;
                vmm->set_irq_line(VIRTIO_NET_MMIO_IRQ, 0);
                vmm->set_irq_line(VIRTIO_NET_MMIO_IRQ, 1);
                did_work = true;
            }
        }

        if (!did_work) {
            poll(pfds, 2, 10);
            if (pfds[1].revents & POLLIN) {
                uint64_t v;
                ssize_t nr = ::read(vmm->net_wakeup_fd_, &v, 8);
                (void)nr;
            }
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Virtio-blk: raw images, /dev/loop*, /dev/mapper/* (MMIO + KVM_IOEVENTFD)
// ---------------------------------------------------------------------------

struct BlkWorkerArg {
    Vmm *vmm;
    VirtioBlkDev *dev;
    int qidx;
};

static bool blk_preadv_full(int fd, struct iovec *iovs, int niov,
                            uint64_t offset, size_t total) {
    size_t done = 0;
    int idx = 0;
    while (done < total && idx < niov) {
        ssize_t n = preadv(fd, &iovs[idx], niov - idx, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
        size_t rem = (size_t)n;
        while (idx < niov && rem > 0) {
            if (rem >= iovs[idx].iov_len) {
                rem -= iovs[idx].iov_len;
                idx++;
            } else {
                iovs[idx].iov_base = (uint8_t *)iovs[idx].iov_base + rem;
                iovs[idx].iov_len -= rem;
                rem = 0;
            }
        }
    }
    return done == total;
}

static bool blk_pwritev_full(int fd, struct iovec *iovs, int niov,
                             uint64_t offset, size_t total) {
    size_t done = 0;
    int idx = 0;
    while (done < total && idx < niov) {
        ssize_t n = pwritev(fd, &iovs[idx], niov - idx, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
        size_t rem = (size_t)n;
        while (idx < niov && rem > 0) {
            if (rem >= iovs[idx].iov_len) {
                rem -= iovs[idx].iov_len;
                idx++;
            } else {
                iovs[idx].iov_base = (uint8_t *)iovs[idx].iov_base + rem;
                iovs[idx].iov_len -= rem;
                rem = 0;
            }
        }
    }
    return done == total;
}

static bool blk_pread_full(int fd, void *buf, size_t len, uint64_t offset) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, (uint8_t *)buf + done, len - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += (size_t)n;
    }
    return true;
}

static bool blk_pwrite_full(int fd, const void *buf, size_t len, uint64_t offset) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, (const uint8_t *)buf + done, len - done, (off_t)(offset + done));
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
// Zero-dependency Linux io_uring ring (pre-created & opcode-restricted)
// ---------------------------------------------------------------------------

bool IoUringQueue::init(uint32_t entries, bool require_restricted) {
    destroy();
    if (entries < 64) entries = 64;

    struct io_uring_params p = {};
    p.flags = IORING_SETUP_R_DISABLED;
    int fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    bool restricted = false;

    if (fd >= 0) {
        struct io_uring_restriction res[6] = {};
        res[0].opcode = IORING_RESTRICTION_SQE_OP; res[0].sqe_op = IORING_OP_READ;
        res[1].opcode = IORING_RESTRICTION_SQE_OP; res[1].sqe_op = IORING_OP_WRITE;
        res[2].opcode = IORING_RESTRICTION_SQE_OP; res[2].sqe_op = IORING_OP_READV;
        res[3].opcode = IORING_RESTRICTION_SQE_OP; res[3].sqe_op = IORING_OP_WRITEV;
        res[4].opcode = IORING_RESTRICTION_SQE_OP; res[4].sqe_op = IORING_OP_FSYNC;
        res[5].opcode = IORING_RESTRICTION_SQE_OP; res[5].sqe_op = IORING_OP_POLL_ADD;

        if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_RESTRICTIONS, res, 6) == 0 &&
            syscall(__NR_io_uring_register, fd, IORING_REGISTER_ENABLE_RINGS, nullptr, 0) == 0) {
            restricted = true;
        } else {
            close(fd);
            fd = -1;
        }
    }

    if (fd < 0 && !require_restricted) {
        memset(&p, 0, sizeof(p));
        fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    }
    if (fd < 0) return false;
    (void)restricted;

    // Ensure O_CLOEXEC on ring fd
    int fl = fcntl(fd, F_GETFD);
    if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);

    size_t sring_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (single_mmap && cring_sz > sring_sz) sring_sz = cring_sz;

    void *sptr = mmap(nullptr, sring_sz, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    if (sptr == MAP_FAILED) {
        close(fd);
        return false;
    }

    void *cptr = sptr;
    if (!single_mmap) {
        cptr = mmap(nullptr, cring_sz, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
        if (cptr == MAP_FAILED) {
            munmap(sptr, sring_sz);
            close(fd);
            return false;
        }
    }

    size_t sqe_bytes = p.sq_entries * sizeof(struct io_uring_sqe);
    void *sqe_ptr = mmap(nullptr, sqe_bytes, PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    if (sqe_ptr == MAP_FAILED) {
        if (!single_mmap) munmap(cptr, cring_sz);
        munmap(sptr, sring_sz);
        close(fd);
        return false;
    }

    ring_fd = fd;
    sq_ring = sptr;
    sq_ring_sz = sring_sz;
    cq_ring = cptr;
    cq_ring_sz = cring_sz;
    sqes = (struct io_uring_sqe *)sqe_ptr;
    sqes_sz = sqe_bytes;

    auto *sb = (uint8_t *)sq_ring;
    sq_head         = (uint32_t *)(sb + p.sq_off.head);
    sq_tail         = (uint32_t *)(sb + p.sq_off.tail);
    sq_ring_mask    = (uint32_t *)(sb + p.sq_off.ring_mask);
    sq_ring_entries = (uint32_t *)(sb + p.sq_off.ring_entries);
    sq_array        = (uint32_t *)(sb + p.sq_off.array);
    sq_local_tail   = *sq_tail;

    auto *cb = (uint8_t *)cq_ring;
    cq_head      = (uint32_t *)(cb + p.cq_off.head);
    cq_tail      = (uint32_t *)(cb + p.cq_off.tail);
    cq_ring_mask = (uint32_t *)(cb + p.cq_off.ring_mask);
    cqes         = (struct io_uring_cqe *)(cb + p.cq_off.cqes);
    return true;
}

void IoUringQueue::destroy() {
    if (sqes && sqes != MAP_FAILED) munmap(sqes, sqes_sz);
    if (!single_mmap && cq_ring && cq_ring != MAP_FAILED) munmap(cq_ring, cq_ring_sz);
    if (sq_ring && sq_ring != MAP_FAILED) munmap(sq_ring, sq_ring_sz);
    if (ring_fd >= 0) close(ring_fd);
    ring_fd = -1;
    sq_ring = cq_ring = nullptr;
    sqes = nullptr;
    sq_ring_sz = cq_ring_sz = sqes_sz = 0;
    single_mmap = false;
    sq_head = sq_tail = sq_ring_mask = sq_ring_entries = sq_array = nullptr;
    cq_head = cq_tail = cq_ring_mask = nullptr;
    cqes = nullptr;
    sq_local_tail = 0;
}

uint32_t IoUringQueue::sq_space() const {
    uint32_t head = __atomic_load_n(sq_head, __ATOMIC_ACQUIRE);
    uint32_t used = sq_local_tail - head;
    uint32_t cap = *sq_ring_entries;
    return (used < cap) ? (cap - used) : 0;
}

struct io_uring_sqe *IoUringQueue::get_sqe() {
    if (sq_space() == 0) return nullptr;
    uint32_t idx = sq_local_tail & (*sq_ring_mask);
    sq_array[idx] = idx;
    sq_local_tail++;
    struct io_uring_sqe *sqe = &sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    return sqe;
}

int IoUringQueue::submit_and_wait(uint32_t to_submit, uint32_t min_complete) {
    if (to_submit > 0) {
        __atomic_store_n(sq_tail, sq_local_tail, __ATOMIC_RELEASE);
    }
    uint32_t flags = (min_complete > 0) ? IORING_ENTER_GETEVENTS : 0;
    uint32_t rem = to_submit;
    int total_submitted = 0;
    for (;;) {
        int r = (int)syscall(__NR_io_uring_enter, ring_fd, rem, min_complete,
                             flags, nullptr, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return (total_submitted > 0) ? total_submitted : -errno;
        }
        total_submitted += r;
        if ((uint32_t)r >= rem) break;
        rem -= (uint32_t)r;
        // Once min_complete is satisfied or partial submit occurred, don't block again
        min_complete = 0;
        flags = 0;
    }
    return total_submitted;
}

uint32_t IoUringQueue::cq_ready() const {
    uint32_t tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    return tail - (*cq_head);
}

struct io_uring_cqe *IoUringQueue::peek_cqe() const {
    uint32_t tail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
    uint32_t head = *cq_head;
    if (head == tail) return nullptr;
    return &cqes[head & (*cq_ring_mask)];
}

void IoUringQueue::cqe_seen() {
    __atomic_store_n(cq_head, (*cq_head) + 1, __ATOMIC_RELEASE);
}

bool Vmm::add_virtio_blk(const char *path, bool readonly, bool direct_io,
                         int num_queues, uint32_t queue_size,
                         bool add_cmdline, DiskFormat format) {
    if (!path || !path[0]) {
        fprintf(stderr, "[VMM] virtio-blk: empty disk path\n");
        return false;
    }
    if (num_blk_devs_ >= MAX_BLK_DEVS) {
        fprintf(stderr, "[VMM] virtio-blk: max %d disks supported\n", MAX_BLK_DEVS);
        return false;
    }

    int flags = (readonly ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    bool actual_direct = direct_io;
    int fd = open(path, flags | (direct_io ? O_DIRECT : 0));
    if (fd < 0 && direct_io && (errno == EINVAL || errno == EOPNOTSUPP)) {
        fprintf(stderr, "[VMM] virtio-blk: O_DIRECT unsupported on %s, falling back to buffered I/O\n", path);
        actual_direct = false;
        fd = open(path, flags);
    }
    if (fd < 0) {
        fprintf(stderr, "[VMM] virtio-blk: open(%s) failed: %s\n", path, strerror(errno));
        return false;
    }

    struct stat st = {};
    if (fstat(fd, &st) < 0) {
        perror("fstat disk");
        close(fd);
        return false;
    }

    bool is_qcow2 = false;
    if (format == DiskFormat::QCOW2) {
        is_qcow2 = true;
    } else if (format == DiskFormat::AUTO && S_ISREG(st.st_mode)) {
        is_qcow2 = Qcow2Image::probe_fd(fd);
    }

    uint64_t size_bytes = 0;
    uint32_t logical_bs = 512;
    std::unique_ptr<Qcow2Image> qcow2_img;

    if (is_qcow2) {
        close(fd);
        fd = -1;
        qcow2_img = std::make_unique<Qcow2Image>();
        if (!qcow2_img->open_image(path, readonly, actual_direct)) {
            fprintf(stderr, "[VMM] virtio-blk: failed to open qcow2 image %s\n", path);
            return false;
        }
        size_bytes = qcow2_img->virtual_size();
        actual_direct = qcow2_img->direct_io();
        logical_bs = 512;
    } else if (S_ISBLK(st.st_mode)) {
        if (ioctl(fd, BLKGETSIZE64, &size_bytes) < 0) {
            perror("BLKGETSIZE64");
            close(fd);
            return false;
        }
        int ssz = 512;
        if (ioctl(fd, BLKSSZGET, &ssz) == 0 && ssz >= 512 && (ssz & (ssz - 1)) == 0) {
            logical_bs = (uint32_t)ssz;
        }
    } else {
        size_bytes = (uint64_t)st.st_size;
    }

    if (size_bytes < 512) {
        fprintf(stderr, "[VMM] virtio-blk: %s too small (%llu bytes)\n",
                path, (unsigned long long)size_bytes);
        if (fd >= 0) close(fd);
        return false;
    }

    if (num_queues < 1) num_queues = 1;
    if (num_queues > MAX_BLK_QUEUES) num_queues = MAX_BLK_QUEUES;

    uint32_t qsz = 16;
    while (qsz < queue_size && qsz < 1024) qsz <<= 1;
    if (qsz > 1024) qsz = 1024;

    int idx = num_blk_devs_;
    auto *dev = new VirtioBlkDev();
    dev->index = idx;
    dev->fd = fd;
    dev->qcow2 = std::move(qcow2_img);
    dev->readonly = readonly;
    dev->direct_io = actual_direct;
    dev->size_bytes = size_bytes;
    dev->logical_bs = logical_bs;
    dev->mmio_gpa = BLK_MMIO_BASE_GPA + (uint64_t)idx * BLK_MMIO_SIZE;
    dev->irq = BLK_MMIO_IRQS[idx];
    dev->num_queues = num_queues;
    dev->queue_size_max = qsz;

    // Pre-create opcode-restricted io_uring rings BEFORE apply_jail()
    bool uring_ok = false;
    if (use_io_uring_) {
        uint32_t min_ring = dev->qcow2 ? 1024U : 512U;
        uint32_t ring_entries = std::max(min_ring, qsz * (dev->qcow2 ? 4U : 2U));
        bool require_restricted = use_jail_ || use_seccomp_;
        uring_ok = true;
        for (int q = 0; q < num_queues; q++) {
            if (!dev->rings[q].init(ring_entries, require_restricted)) {
                uring_ok = false;
                break;
            }
        }
        if (!uring_ok) {
            for (int q = 0; q < num_queues; q++)
                dev->rings[q].destroy();
        }
    }
    dev->use_io_uring = uring_ok;

    dev->dev_features = VIRT_F_VERSION_1 | VIRTIO_BLK_F_SIZE_MAX |
                        VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE |
                        VIRTIO_BLK_F_FLUSH;
    if (readonly) dev->dev_features |= VIRTIO_BLK_F_RO;
    if (num_queues > 1) dev->dev_features |= VIRTIO_BLK_F_MQ;

    memset(&dev->config, 0, sizeof(dev->config));
    dev->config.capacity = size_bytes / 512ULL;
    dev->config.size_max = 1048576U; // 1 MiB
    dev->config.seg_max = 126U;
    dev->config.blk_size = logical_bs;
    dev->config.writeback = 1;
    dev->config.num_queues = (uint16_t)num_queues;
    snprintf(dev->disk_id, sizeof(dev->disk_id), "vmtainer-vd%c", 'a' + idx);

    blk_devs_[num_blk_devs_++] = dev;

    if (add_cmdline) {
        char mmio_param[128];
        snprintf(mmio_param, sizeof(mmio_param),
                 " virtio_mmio.device=0x%lx@0x%llx:%u",
                 (unsigned long)BLK_MMIO_SIZE,
                 (unsigned long long)dev->mmio_gpa,
                 dev->irq);
        strncat(cmdline_, mmio_param, sizeof(cmdline_) - strlen(cmdline_) - 1);
    }

    if (dev->qcow2) {
        printf("[VMM] virtio-blk vd%c: %s (%llu MiB, qcow2 v%u, cluster=%uK, backing=%d, %s, %s, %s, queues=%d, qsize=%u, irq=%u)\n",
               'a' + idx, path,
               (unsigned long long)(size_bytes >> 20),
               dev->qcow2->version(),
               dev->qcow2->cluster_size() >> 10,
               dev->qcow2->backing_depth(),
               readonly ? "ro" : "rw",
               actual_direct ? "direct" : "buffered",
               uring_ok ? "io_uring" : "sync",
               num_queues, qsz, dev->irq);
    } else {
        printf("[VMM] virtio-blk vd%c: %s (%llu MiB, bs=%u, %s, %s, %s, queues=%d, qsize=%u, irq=%u)\n",
               'a' + idx, path,
               (unsigned long long)(size_bytes >> 20),
               logical_bs,
               readonly ? "ro" : "rw",
               actual_direct ? "direct" : "buffered",
               uring_ok ? "io_uring" : "sync",
               num_queues, qsz, dev->irq);
    }
    return true;
}

void Vmm::blk_mmio_read(int idx, uint64_t off, uint8_t *data, uint32_t len) {
    if (idx < 0 || idx >= num_blk_devs_ || !blk_devs_[idx]) {
        memset(data, 0xff, len);
        return;
    }
    VirtioBlkDev *dev = blk_devs_[idx];

    if (off == VIRTIO_MMIO_INTERRUPT_STATUS) {
        uint32_t val = 0;
        {
            std::lock_guard<std::mutex> lk(dev->irq_mtx);
            val = dev->irq_status;
        }
        memcpy(data, &val, (len < 4) ? len : 4);
        return;
    }

    std::lock_guard<std::mutex> lk(dev->mtx);
    uint32_t val = 0;

    switch (off) {
    case VIRTIO_MMIO_MAGIC_VALUE:  val = 0x74726976; break; // "virt"
    case VIRTIO_MMIO_VERSION:      val = 2;          break; // modern
    case VIRTIO_MMIO_DEVICE_ID:    val = VIRTIO_DEV_BLK; break;
    case VIRTIO_MMIO_VENDOR_ID:    val = VIRTIO_VENDOR_ID; break;
    case VIRTIO_MMIO_DEVICE_FEATURES:
        if (dev->dev_features_sel == 0)
            val = (uint32_t)(dev->dev_features & 0xFFFFFFFFULL);
        else if (dev->dev_features_sel == 1)
            val = (uint32_t)(dev->dev_features >> 32);
        break;
    case VIRTIO_MMIO_QUEUE_NUM_MAX:
        val = (dev->queue_sel < (uint32_t)dev->num_queues) ? dev->queue_size_max : 0;
        break;
    case VIRTIO_MMIO_QUEUE_READY:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            val = dev->vqs[dev->queue_sel].ready;
        break;
    case VIRTIO_MMIO_STATUS:
        val = dev->status;
        break;
    case VIRTIO_MMIO_CONFIG_GEN:
        val = 0;
        break;
    case VIRTIO_MMIO_SHM_LEN_LOW:
    case VIRTIO_MMIO_SHM_LEN_HIGH:
    case VIRTIO_MMIO_SHM_BASE_LOW:
    case VIRTIO_MMIO_SHM_BASE_HIGH:
        val = 0xFFFFFFFF;
        break;
    default:
        if (off >= VIRTIO_MMIO_CONFIG &&
            off < VIRTIO_MMIO_CONFIG + sizeof(dev->config)) {
            uint32_t cfg_off = (uint32_t)(off - VIRTIO_MMIO_CONFIG);
            uint32_t avail = (uint32_t)(sizeof(dev->config) - cfg_off);
            uint32_t copy_len = std::min(len, std::min(avail, 4U));
            memset(data, 0, len);
            memcpy(data, (const uint8_t *)&dev->config + cfg_off, copy_len);
            return;
        }
        break;
    }

    memset(data, 0, len);
    memcpy(data, &val, (len < 4) ? len : 4);
}

void Vmm::blk_mmio_write(int idx, uint64_t off, const uint8_t *data, uint32_t len) {
    if (idx < 0 || idx >= num_blk_devs_ || !blk_devs_[idx]) return;
    VirtioBlkDev *dev = blk_devs_[idx];

    uint32_t val = 0;
    memcpy(&val, data, (len < 4) ? len : 4);

    if (off == VIRTIO_MMIO_INTERRUPT_ACK) {
        std::lock_guard<std::mutex> lk(dev->irq_mtx);
        dev->irq_status &= ~val;
        if (dev->irq_status == 0) {
            set_irq_line(dev->irq, 0);
        }
        return;
    }

    if (off == VIRTIO_MMIO_QUEUE_NOTIFY) {
        if (val < (uint32_t)dev->num_queues && dev->vqs[val].kick_fd >= 0) {
            uint64_t one = 1;
            ssize_t nw = ::write(dev->vqs[val].kick_fd, &one, sizeof(one));
            (void)nw;
        }
        return;
    }

    std::lock_guard<std::mutex> lk(dev->mtx);
    switch (off) {
    case VIRTIO_MMIO_DEVICE_FEATURES_SEL:
        dev->dev_features_sel = val;
        break;
    case VIRTIO_MMIO_DRIVER_FEATURES_SEL:
        dev->drv_features_sel = val;
        break;
    case VIRTIO_MMIO_DRIVER_FEATURES:
        if (dev->drv_features_sel == 0)
            dev->drv_features = (dev->drv_features & 0xFFFFFFFF00000000ULL) | val;
        else if (dev->drv_features_sel == 1)
            dev->drv_features = (dev->drv_features & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_SEL:
        dev->queue_sel = val;
        break;
    case VIRTIO_MMIO_QUEUE_NUM:
        if (dev->queue_sel < (uint32_t)dev->num_queues &&
            val > 0 && val <= dev->queue_size_max && (val & (val - 1)) == 0)
            dev->vqs[dev->queue_sel].num = val;
        break;
    case VIRTIO_MMIO_QUEUE_READY:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].ready = val;
        break;
    case VIRTIO_MMIO_STATUS: {
        uint32_t old = dev->status;
        dev->status = val;
        DBG("virtio-blk[%d] STATUS: 0x%x -> 0x%x", idx, old, val);
        if (val == 0) {
            blk_deactivate(dev);
            for (int q = 0; q < MAX_BLK_QUEUES; q++) dev->vqs[q] = {};
            dev->drv_features = 0;
            {
                std::lock_guard<std::mutex> ilk(dev->irq_mtx);
                dev->irq_status = 0;
                set_irq_line(dev->irq, 0);
            }
        } else if ((val & 0x4) && !(old & 0x4)) {
            blk_activate(dev);
        }
        break;
    }
    case VIRTIO_MMIO_QUEUE_DESC_LOW:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].desc =
                (dev->vqs[dev->queue_sel].desc & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DESC_HIGH:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].desc =
                (dev->vqs[dev->queue_sel].desc & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_DRIVER_LOW:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].driver =
                (dev->vqs[dev->queue_sel].driver & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DRIVER_HIGH:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].driver =
                (dev->vqs[dev->queue_sel].driver & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case VIRTIO_MMIO_QUEUE_DEVICE_LOW:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].device =
                (dev->vqs[dev->queue_sel].device & ~0xFFFFFFFFULL) | val;
        break;
    case VIRTIO_MMIO_QUEUE_DEVICE_HIGH:
        if (dev->queue_sel < (uint32_t)dev->num_queues)
            dev->vqs[dev->queue_sel].device =
                (dev->vqs[dev->queue_sel].device & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    default:
        break;
    }
}

bool Vmm::blk_activate(VirtioBlkDev *dev) {
    if (dev->active) return true;

    dev->stop.store(false, std::memory_order_release);
    dev->stop_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (dev->stop_fd < 0) {
        perror("eventfd blk stop_fd");
        return false;
    }

    int started = 0;
    for (int q = 0; q < dev->num_queues; q++) {
        auto &vq = dev->vqs[q];
        if (!vq.ready || vq.num == 0) continue;

        vq.kick_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (vq.kick_fd < 0) {
            perror("eventfd blk kick_fd");
            continue;
        }

        // Bind KVM_IOEVENTFD so guest QUEUE_NOTIFY wakes the I/O thread without VM-exit to userspace
        struct kvm_ioeventfd ioev = {};
        ioev.datamatch = (uint64_t)q;
        ioev.addr = dev->mmio_gpa + VIRTIO_MMIO_QUEUE_NOTIFY;
        ioev.len = 4;
        ioev.fd = vq.kick_fd;
        ioev.flags = KVM_IOEVENTFD_FLAG_DATAMATCH;
        if (ioctl(vm_fd_, KVM_IOEVENTFD, &ioev) == 0) {
            dev->ioeventfd_bound[q] = true;
        } else {
            dev->ioeventfd_bound[q] = false;
            DBG("virtio-blk[%d] q%d: KVM_IOEVENTFD failed (%s), using MMIO notify",
                dev->index, q, strerror(errno));
        }

        auto *arg = new BlkWorkerArg{this, dev, q};
        if (pthread_create(&dev->workers[q], nullptr, blk_worker_func, arg) == 0) {
            dev->worker_running[q] = true;
            started++;
            // Kick once in case guest populated ring prior to DRIVER_OK
            uint64_t one = 1;
            ssize_t nw = ::write(vq.kick_fd, &one, sizeof(one));
            (void)nw;
        } else {
            delete arg;
            perror("pthread_create blk_worker");
        }
    }

    dev->active = true;
    DBG("virtio-blk[%d]: activated (%d/%d queues)", dev->index, started, dev->num_queues);
    return true;
}

void Vmm::blk_deactivate(VirtioBlkDev *dev) {
    if (!dev->active && dev->stop_fd < 0) return;

    dev->stop.store(true, std::memory_order_release);
    if (dev->stop_fd >= 0) {
        uint64_t one = 1;
        ssize_t nw = ::write(dev->stop_fd, &one, sizeof(one));
        (void)nw;
    }

    for (int q = 0; q < MAX_BLK_QUEUES; q++) {
        if (dev->worker_running[q]) {
            pthread_join(dev->workers[q], nullptr);
            dev->worker_running[q] = false;
        }
        if (dev->ioeventfd_bound[q] && vm_fd_ >= 0 && dev->vqs[q].kick_fd >= 0) {
            struct kvm_ioeventfd ioev = {};
            ioev.datamatch = (uint64_t)q;
            ioev.addr = dev->mmio_gpa + VIRTIO_MMIO_QUEUE_NOTIFY;
            ioev.len = 4;
            ioev.fd = dev->vqs[q].kick_fd;
            ioev.flags = KVM_IOEVENTFD_FLAG_DATAMATCH | KVM_IOEVENTFD_FLAG_DEASSIGN;
            ioctl(vm_fd_, KVM_IOEVENTFD, &ioev);
            dev->ioeventfd_bound[q] = false;
        }
        if (dev->vqs[q].kick_fd >= 0) {
            close(dev->vqs[q].kick_fd);
            dev->vqs[q].kick_fd = -1;
        }
    }

    if (dev->stop_fd >= 0) {
        close(dev->stop_fd);
        dev->stop_fd = -1;
    }
    dev->active = false;
}

struct BlkReqSlot {
    bool in_use = false;
    uint16_t head = 0;
    uint8_t *status_ptr = nullptr;
    uint32_t req_type = 0;
    int niov = 0;
    uint64_t offset = 0;
    size_t data_len = 0;
    size_t done_bytes = 0;
    struct iovec iovs[128];
};

void Vmm::blk_worker_io_uring(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                              VringDesc *desc, VringAvail *avail,
                              VringUsed *used) {
    auto &vq = dev->vqs[qidx];
    auto &ring = dev->rings[qidx];
    uint32_t qnum = vq.num;

    constexpr size_t MAX_BLK_REQ_BYTES = 8ULL * 1024 * 1024;
    constexpr uint64_t TAG_KICK = 0xFFFFFFFF00000001ULL;
    constexpr uint64_t TAG_STOP = 0xFFFFFFFF00000002ULL;

    uint16_t last_avail = used->idx;
    std::vector<BlkReqSlot> slots(qnum);
    uint32_t in_flight = 0;
    uint32_t pending_sqes = 0;
    bool kick_armed = false;
    bool stop_armed = false;
    bool stopping = false;

    void *bounce = nullptr;
    size_t bounce_cap = 0;
    auto ensure_bounce = [&](size_t need) -> uint8_t * {
        if (need == 0 || need > MAX_BLK_REQ_BYTES + 8192ULL) return nullptr;
        if (need <= bounce_cap && bounce) return (uint8_t *)bounce;
        size_t alloc_sz = (need + 4095ULL) & ~4095ULL;
        void *nb = nullptr;
        if (posix_memalign(&nb, 4096, alloc_sz) != 0) return nullptr;
        free(bounce);
        bounce = nb;
        bounce_cap = alloc_sz;
        return (uint8_t *)bounce;
    };

    auto complete_used = [&](uint16_t head, uint8_t *status_ptr,
                             uint8_t status, uint32_t used_len) {
        if (status_ptr) *status_ptr = status;
        auto *ue = &used->ring[used->idx % qnum];
        ue->id = head;
        ue->len = used_len;
        std::atomic_thread_fence(std::memory_order_release);
        used->idx++;
    };

    auto submit_slot_sqe = [&](uint16_t slot_id) -> bool {
        auto &s = slots[slot_id];
        struct io_uring_sqe *sqe = ring.get_sqe();
        if (!sqe) return false;
        sqe->fd = dev->fd;
        sqe->user_data = (uint64_t)slot_id;
        if (s.req_type == VIRTIO_BLK_T_FLUSH) {
            sqe->opcode = IORING_OP_FSYNC;
            sqe->fsync_flags = IORING_FSYNC_DATASYNC;
        } else if (s.niov == 1) {
            sqe->opcode = (s.req_type == VIRTIO_BLK_T_IN) ? IORING_OP_READ : IORING_OP_WRITE;
            sqe->addr = (uint64_t)s.iovs[0].iov_base;
            sqe->len = (uint32_t)s.iovs[0].iov_len;
            sqe->off = s.offset + s.done_bytes;
        } else {
            sqe->opcode = (s.req_type == VIRTIO_BLK_T_IN) ? IORING_OP_READV : IORING_OP_WRITEV;
            sqe->addr = (uint64_t)s.iovs;
            sqe->len = (uint32_t)s.niov;
            sqe->off = s.offset + s.done_bytes;
        }
        pending_sqes++;
        return true;
    };

    auto arm_poll = [&](int fd, uint64_t tag) -> bool {
        struct io_uring_sqe *sqe = ring.get_sqe();
        if (!sqe) return false;
        sqe->opcode = IORING_OP_POLL_ADD;
        sqe->fd = fd;
        sqe->poll_events = POLLIN;
        sqe->user_data = tag;
        pending_sqes++;
        return true;
    };

    auto inject_irq = [&]() {
        std::lock_guard<std::mutex> lk(dev->irq_mtx);
        dev->irq_status |= 1;
        vmm->set_irq_line(dev->irq, 0);
        vmm->set_irq_line(dev->irq, 1);
    };

    while (true) {
        if (!stopping && dev->stop.load(std::memory_order_acquire)) {
            stopping = true;
            if (kick_armed) {
                uint64_t one = 1;
                ssize_t nw = ::write(vq.kick_fd, &one, sizeof(one));
                (void)nw;
            }
            if (stop_armed) {
                uint64_t one = 1;
                ssize_t nw = ::write(dev->stop_fd, &one, sizeof(one));
                (void)nw;
            }
        }

        if (!stopping && !stop_armed && ring.sq_space() >= 2) {
            if (arm_poll(dev->stop_fd, TAG_STOP))
                stop_armed = true;
        }

        bool completed_any = false;

        // Harvest available virtqueue requests into SQEs (reserve 4 SQ slots for polls/retries)
        if (!stopping) {
            std::atomic_thread_fence(std::memory_order_acquire);
            uint32_t budget = qnum;
            while (budget-- > 0 && last_avail != avail->idx && ring.sq_space() > 4) {
                uint16_t head = avail->ring[last_avail % qnum];
                last_avail++;

                struct iovec data_iovs[128];
                int niov = 0;
                size_t data_len = 0;
                bool all_data_writable = true;
                bool any_data_writable = false;

                VirtioBlkReqHdr hdr_copy = {};
                bool have_hdr = false;
                uint8_t *status_ptr = nullptr;
                bool chain_ok = (head < qnum && !slots[head].in_use);

                uint16_t cur = head;
                for (int step = 0; chain_ok && step < 256; step++) {
                    if (cur >= qnum) { chain_ok = false; break; }
                    VringDesc d = desc[cur];
                    bool has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
                    bool is_write = (d.flags & VRING_DESC_F_WRITE) != 0;

                    if (step == 0) {
                        if (is_write || d.len < sizeof(VirtioBlkReqHdr)) {
                            chain_ok = false; break;
                        }
                        const void *hdr_ptr = vmm->gpa_to_hva(d.addr, sizeof(VirtioBlkReqHdr));
                        if (!hdr_ptr) { chain_ok = false; break; }
                        memcpy(&hdr_copy, hdr_ptr, sizeof(hdr_copy));
                        have_hdr = true;
                    } else if (!has_next) {
                        if (!is_write || d.len < 1) {
                            chain_ok = false; break;
                        }
                        status_ptr = vmm->gpa_to_hva(d.addr, 1);
                        if (!status_ptr) { chain_ok = false; break; }
                    } else {
                        if (niov >= 128 || d.len == 0 ||
                            d.len > MAX_BLK_REQ_BYTES - data_len) {
                            chain_ok = false; break;
                        }
                        uint8_t *buf = vmm->gpa_to_hva(d.addr, d.len);
                        if (!buf) { chain_ok = false; break; }
                        data_iovs[niov].iov_base = buf;
                        data_iovs[niov].iov_len = d.len;
                        niov++;
                        data_len += d.len;
                        if (is_write) any_data_writable = true;
                        else all_data_writable = false;
                    }
                    if (!has_next) break;
                    cur = d.next;
                }

                if (!chain_ok || !have_hdr || !status_ptr) {
                    complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, status_ptr ? 1 : 0);
                    completed_any = true;
                    continue;
                }

                uint32_t req_type = hdr_copy.type;
                bool sector_ok = (hdr_copy.sector <= dev->size_bytes / 512ULL);
                uint64_t offset = sector_ok ? (hdr_copy.sector * 512ULL) : dev->size_bytes;

                if (req_type == VIRTIO_BLK_T_IN || req_type == VIRTIO_BLK_T_OUT) {
                    bool perms_ok = (req_type == VIRTIO_BLK_T_IN)
                                        ? all_data_writable
                                        : (!dev->readonly && !any_data_writable);
                    if (!sector_ok || !perms_ok || offset > dev->size_bytes ||
                        data_len > dev->size_bytes - offset || niov == 0) {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                        completed_any = true;
                        continue;
                    }

                    bool aligned = true;
                    uint32_t align = dev->logical_bs;
                    if (dev->direct_io) {
                        if ((offset & (align - 1)) != 0) aligned = false;
                        for (int i = 0; i < niov && aligned; i++) {
                            if ((((uintptr_t)data_iovs[i].iov_base) & (align - 1)) != 0 ||
                                (data_iovs[i].iov_len & (align - 1)) != 0) {
                                aligned = false;
                            }
                        }
                    }

                    if (aligned) {
                        auto &s = slots[head];
                        s.in_use = true;
                        s.head = head;
                        s.status_ptr = status_ptr;
                        s.req_type = req_type;
                        s.niov = niov;
                        s.offset = offset;
                        s.data_len = data_len;
                        s.done_bytes = 0;
                        memcpy(s.iovs, data_iovs, sizeof(struct iovec) * (size_t)niov);
                        if (submit_slot_sqe(head)) {
                            in_flight++;
                        } else {
                            s.in_use = false;
                            complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                            completed_any = true;
                        }
                    } else {
                        // Rare unaligned O_DIRECT fallback via synchronous bounce buffer
                        uint8_t st = VIRTIO_BLK_S_IOERR;
                        uint32_t ulen = 1;
                        uint64_t a_off = offset & ~((uint64_t)align - 1);
                        size_t pad_head = (size_t)(offset - a_off);
                        size_t a_len = (pad_head + data_len + align - 1) & ~((size_t)align - 1);
                        if (a_off <= dev->size_bytes && a_len <= dev->size_bytes - a_off) {
                            uint8_t *bb = ensure_bounce(a_len);
                            if (bb) {
                                if (req_type == VIRTIO_BLK_T_IN) {
                                    if (blk_pread_full(dev->fd, bb, a_len, a_off)) {
                                        size_t pos = pad_head;
                                        for (int i = 0; i < niov; i++) {
                                            memcpy(data_iovs[i].iov_base, bb + pos, data_iovs[i].iov_len);
                                            pos += data_iovs[i].iov_len;
                                        }
                                        st = VIRTIO_BLK_S_OK;
                                        ulen = (uint32_t)(data_len + 1);
                                    }
                                } else {
                                    bool ok = true;
                                    if (pad_head != 0 || pad_head + data_len != a_len)
                                        ok = blk_pread_full(dev->fd, bb, a_len, a_off);
                                    if (ok) {
                                        size_t pos = pad_head;
                                        for (int i = 0; i < niov; i++) {
                                            memcpy(bb + pos, data_iovs[i].iov_base, data_iovs[i].iov_len);
                                            pos += data_iovs[i].iov_len;
                                        }
                                        if (blk_pwrite_full(dev->fd, bb, a_len, a_off))
                                            st = VIRTIO_BLK_S_OK;
                                    }
                                }
                            }
                        }
                        complete_used(head, status_ptr, st, ulen);
                        completed_any = true;
                    }
                } else if (req_type == VIRTIO_BLK_T_FLUSH) {
                    if (dev->readonly) {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_OK, 1);
                        completed_any = true;
                    } else {
                        auto &s = slots[head];
                        s.in_use = true;
                        s.head = head;
                        s.status_ptr = status_ptr;
                        s.req_type = VIRTIO_BLK_T_FLUSH;
                        s.niov = 0;
                        s.offset = 0;
                        s.data_len = 0;
                        s.done_bytes = 0;
                        if (submit_slot_sqe(head)) {
                            in_flight++;
                        } else {
                            s.in_use = false;
                            complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                            completed_any = true;
                        }
                    }
                } else if (req_type == VIRTIO_BLK_T_GET_ID) {
                    if (all_data_writable && niov > 0) {
                        size_t id_len = strlen(dev->disk_id);
                        size_t rem = id_len, pos = 0;
                        for (int i = 0; i < niov && rem > 0; i++) {
                            size_t n = std::min(rem, data_iovs[i].iov_len);
                            memcpy(data_iovs[i].iov_base, dev->disk_id + pos, n);
                            pos += n;
                            rem -= n;
                        }
                        complete_used(head, status_ptr, VIRTIO_BLK_S_OK, (uint32_t)(pos + 1));
                    } else {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                    }
                    completed_any = true;
                } else {
                    complete_used(head, status_ptr, VIRTIO_BLK_S_UNSUPP, 1);
                    completed_any = true;
                }
            }
        }

        if (completed_any) {
            inject_irq();
            completed_any = false;
        }

        // Arm kick poll if idle/not armed and not stopping
        if (!stopping && !kick_armed && ring.sq_space() >= 1) {
            if (arm_poll(vq.kick_fd, TAG_KICK))
                kick_armed = true;
        }

        if (stopping && in_flight == 0 && !kick_armed && !stop_armed && pending_sqes == 0) {
            break;
        }

        // Re-check avail ring after arming kick poll to close wakeup race
        bool more_avail = false;
        if (!stopping && ring.sq_space() > 4) {
            std::atomic_thread_fence(std::memory_order_acquire);
            more_avail = (last_avail != avail->idx);
        }

        uint32_t min_complete = (more_avail || ring.cq_ready() > 0) ? 0U : 1U;
        if (pending_sqes > 0 || min_complete > 0) {
            int sr = ring.submit_and_wait(pending_sqes, min_complete);
            pending_sqes = 0;
            if (sr < 0 && sr != -EAGAIN && sr != -EBUSY) {
                fprintf(stderr, "[VMM] virtio-blk[%d] q%d: io_uring_enter error %d\n",
                        dev->index, qidx, sr);
                break;
            }
        }

        // Drain all ready CQEs in one batch
        while (struct io_uring_cqe *cqe = ring.peek_cqe()) {
            uint64_t ud = cqe->user_data;
            int32_t res = cqe->res;
            ring.cqe_seen();

            if (ud == TAG_STOP) {
                stop_armed = false;
                stopping = true;
                if (kick_armed) {
                    uint64_t one = 1;
                    ssize_t nw = ::write(vq.kick_fd, &one, sizeof(one));
                    (void)nw;
                }
                continue;
            }
            if (ud == TAG_KICK) {
                kick_armed = false;
                uint64_t v;
                ssize_t nr = ::read(vq.kick_fd, &v, sizeof(v));
                (void)nr;
                continue;
            }

            if (ud >= qnum) continue;
            uint16_t slot_id = (uint16_t)ud;
            auto &s = slots[slot_id];
            if (!s.in_use) continue;

            if (s.req_type == VIRTIO_BLK_T_FLUSH) {
                uint8_t st = (res == 0) ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
                complete_used(s.head, s.status_ptr, st, 1);
                s.in_use = false;
                in_flight--;
                completed_any = true;
            } else {
                size_t want = s.data_len - s.done_bytes;
                if (res == (int32_t)want) {
                    uint32_t ulen = (s.req_type == VIRTIO_BLK_T_IN)
                                        ? (uint32_t)(s.data_len + 1) : 1;
                    complete_used(s.head, s.status_ptr, VIRTIO_BLK_S_OK, ulen);
                    s.in_use = false;
                    in_flight--;
                    completed_any = true;
                } else if (res > 0 && (size_t)res < want) {
                    // Partial I/O: advance iovs and resubmit remainder
                    size_t adv = (size_t)res;
                    s.done_bytes += adv;
                    int idx = 0;
                    while (idx < s.niov && adv > 0) {
                        if (adv >= s.iovs[idx].iov_len) {
                            adv -= s.iovs[idx].iov_len;
                            idx++;
                        } else {
                            s.iovs[idx].iov_base = (uint8_t *)s.iovs[idx].iov_base + adv;
                            s.iovs[idx].iov_len -= adv;
                            adv = 0;
                        }
                    }
                    if (idx > 0 && idx < s.niov) {
                        memmove(&s.iovs[0], &s.iovs[idx],
                                sizeof(struct iovec) * (size_t)(s.niov - idx));
                    }
                    s.niov -= idx;
                    if (s.niov > 0 && submit_slot_sqe(slot_id)) {
                        // stays in_flight
                    } else {
                        complete_used(s.head, s.status_ptr, VIRTIO_BLK_S_IOERR, 1);
                        s.in_use = false;
                        in_flight--;
                        completed_any = true;
                    }
                } else if (res == -EAGAIN || res == -EINTR) {
                    if (!submit_slot_sqe(slot_id)) {
                        complete_used(s.head, s.status_ptr, VIRTIO_BLK_S_IOERR, 1);
                        s.in_use = false;
                        in_flight--;
                        completed_any = true;
                    }
                } else {
                    complete_used(s.head, s.status_ptr, VIRTIO_BLK_S_IOERR, 1);
                    s.in_use = false;
                    in_flight--;
                    completed_any = true;
                }
            }
        }

        if (completed_any) {
            inject_irq();
        }
    }

    free(bounce);
}

// ---------------------------------------------------------------------------
// Native QCOW2 multiqueue workers (async io_uring batched + sync fallback)
// ---------------------------------------------------------------------------

static int slice_iovecs(const struct iovec *src, int src_niov,
                        size_t rel_off, size_t len,
                        struct iovec *dst, int dst_cap) {
    int out = 0;
    size_t skip = rel_off;
    size_t rem = len;
    for (int i = 0; i < src_niov && rem > 0; i++) {
        size_t slen = src[i].iov_len;
        if (skip >= slen) {
            skip -= slen;
            continue;
        }
        size_t take = std::min(rem, slen - skip);
        if (out >= dst_cap) return -1;
        dst[out].iov_base = (uint8_t *)src[i].iov_base + skip;
        dst[out].iov_len  = take;
        out++;
        skip = 0;
        rem -= take;
    }
    return (rem == 0) ? out : -1;
}

static void zero_iov_slice(const struct iovec *src, int src_niov,
                           size_t rel_off, size_t len) {
    size_t skip = rel_off;
    size_t rem = len;
    for (int i = 0; i < src_niov && rem > 0; i++) {
        size_t slen = src[i].iov_len;
        if (skip >= slen) {
            skip -= slen;
            continue;
        }
        size_t take = std::min(rem, slen - skip);
        memset((uint8_t *)src[i].iov_base + skip, 0, take);
        skip = 0;
        rem -= take;
    }
}

struct QcowReqSlot {
    bool     in_use        = false;
    uint16_t head          = 0;
    uint8_t *status_ptr    = nullptr;
    uint32_t used_len      = 1;
    uint32_t remaining_ops = 0;
    bool     any_error     = false;
};

struct QcowSubOp {
    bool     in_use   = false;
    uint16_t req_head = 0;
    int      fd       = -1;
    uint64_t host_off = 0;
    uint32_t req_type = 0;
    size_t   len      = 0;
    size_t   done     = 0;
    int      niov     = 0;
    struct iovec iovs[128];
};

void Vmm::blk_worker_qcow2_io_uring(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                                    VringDesc *desc, VringAvail *avail,
                                    VringUsed *used) {
    auto &vq = dev->vqs[qidx];
    auto &ring = dev->rings[qidx];
    Qcow2Image *img = dev->qcow2.get();
    uint32_t qnum = vq.num;

    constexpr size_t   MAX_BLK_REQ_BYTES = 8ULL * 1024 * 1024;
    constexpr uint32_t MAX_SUBOPS        = 1024;
    constexpr uint64_t TAG_KICK          = 0xFFFFFFFF00000001ULL;
    constexpr uint64_t TAG_STOP          = 0xFFFFFFFF00000002ULL;

    uint16_t last_avail = used->idx;
    std::vector<QcowReqSlot> slots(qnum);
    std::vector<QcowSubOp>   subops(MAX_SUBOPS);
    std::vector<uint32_t>    free_ops;
    free_ops.reserve(MAX_SUBOPS);
    for (uint32_t i = MAX_SUBOPS; i > 0; i--) free_ops.push_back(i - 1);

    std::vector<Qcow2Extent> exts;
    exts.reserve(32);

    uint32_t in_flight    = 0; // total in-flight QcowSubOp SQEs
    uint32_t pending_sqes = 0;
    bool kick_armed = false;
    bool stop_armed = false;
    bool stopping   = false;

    void *bounce = nullptr;
    size_t bounce_cap = 0;
    auto ensure_bounce = [&](size_t need) -> uint8_t * {
        if (need == 0 || need > MAX_BLK_REQ_BYTES + 8192ULL) return nullptr;
        if (need <= bounce_cap && bounce) return (uint8_t *)bounce;
        size_t alloc_sz = (need + 4095ULL) & ~4095ULL;
        void *nb = nullptr;
        if (posix_memalign(&nb, 4096, alloc_sz) != 0) return nullptr;
        free(bounce);
        bounce = nb;
        bounce_cap = alloc_sz;
        return (uint8_t *)bounce;
    };

    auto complete_used = [&](uint16_t head, uint8_t *status_ptr,
                             uint8_t status, uint32_t used_len) {
        if (status_ptr) *status_ptr = status;
        auto *ue = &used->ring[used->idx % qnum];
        ue->id = head;
        ue->len = used_len;
        std::atomic_thread_fence(std::memory_order_release);
        used->idx++;
    };

    auto submit_subop_sqe = [&](uint32_t op_id) -> bool {
        auto &op = subops[op_id];
        struct io_uring_sqe *sqe = ring.get_sqe();
        if (!sqe) return false;
        sqe->fd = op.fd;
        sqe->user_data = (uint64_t)op_id;
        if (op.niov == 1) {
            sqe->opcode = (op.req_type == VIRTIO_BLK_T_IN) ? IORING_OP_READ : IORING_OP_WRITE;
            sqe->addr   = (uint64_t)op.iovs[0].iov_base;
            sqe->len    = (uint32_t)op.iovs[0].iov_len;
            sqe->off    = op.host_off + op.done;
        } else {
            sqe->opcode = (op.req_type == VIRTIO_BLK_T_IN) ? IORING_OP_READV : IORING_OP_WRITEV;
            sqe->addr   = (uint64_t)op.iovs;
            sqe->len    = (uint32_t)op.niov;
            sqe->off    = op.host_off + op.done;
        }
        pending_sqes++;
        return true;
    };

    auto arm_poll = [&](int fd, uint64_t tag) -> bool {
        struct io_uring_sqe *sqe = ring.get_sqe();
        if (!sqe) return false;
        sqe->opcode = IORING_OP_POLL_ADD;
        sqe->fd = fd;
        sqe->poll_events = POLLIN;
        sqe->user_data = tag;
        pending_sqes++;
        return true;
    };

    auto inject_irq = [&]() {
        std::lock_guard<std::mutex> lk(dev->irq_mtx);
        dev->irq_status |= 1;
        vmm->set_irq_line(dev->irq, 0);
        vmm->set_irq_line(dev->irq, 1);
    };

    while (true) {
        if (!stopping && dev->stop.load(std::memory_order_acquire)) {
            stopping = true;
            if (kick_armed) {
                uint64_t one = 1;
                ssize_t nw = ::write(vq.kick_fd, &one, sizeof(one));
                (void)nw;
            }
            if (stop_armed) {
                uint64_t one = 1;
                ssize_t nw = ::write(dev->stop_fd, &one, sizeof(one));
                (void)nw;
            }
        }

        if (!stopping && !stop_armed && ring.sq_space() >= 2) {
            if (arm_poll(dev->stop_fd, TAG_STOP)) stop_armed = true;
        }

        bool completed_any = false;
        bool flush_barrier_wait = false;

        // Batch-harvest available virtqueue descriptors into async io_uring sub-ops
        if (!stopping) {
            std::atomic_thread_fence(std::memory_order_acquire);
            uint32_t budget = qnum;
            while (budget-- > 0 && last_avail != avail->idx &&
                   free_ops.size() >= 16 && ring.sq_space() > 16) {
                uint16_t head = avail->ring[last_avail % qnum];
                last_avail++;

                struct iovec data_iovs[128];
                int niov = 0;
                size_t data_len = 0;
                bool all_data_writable = true;
                bool any_data_writable = false;

                VirtioBlkReqHdr hdr_copy = {};
                bool have_hdr = false;
                uint8_t *status_ptr = nullptr;
                bool chain_ok = (head < qnum && !slots[head].in_use);

                uint16_t cur = head;
                for (int step = 0; chain_ok && step < 256; step++) {
                    if (cur >= qnum) { chain_ok = false; break; }
                    VringDesc d = desc[cur];
                    bool has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
                    bool is_write = (d.flags & VRING_DESC_F_WRITE) != 0;

                    if (step == 0) {
                        if (is_write || d.len < sizeof(VirtioBlkReqHdr)) {
                            chain_ok = false; break;
                        }
                        const void *hdr_ptr = vmm->gpa_to_hva(d.addr, sizeof(VirtioBlkReqHdr));
                        if (!hdr_ptr) { chain_ok = false; break; }
                        memcpy(&hdr_copy, hdr_ptr, sizeof(hdr_copy));
                        have_hdr = true;
                    } else if (!has_next) {
                        if (!is_write || d.len < 1) {
                            chain_ok = false; break;
                        }
                        status_ptr = vmm->gpa_to_hva(d.addr, 1);
                        if (!status_ptr) { chain_ok = false; break; }
                    } else {
                        if (niov >= 128 || d.len == 0 ||
                            d.len > MAX_BLK_REQ_BYTES - data_len) {
                            chain_ok = false; break;
                        }
                        uint8_t *buf = vmm->gpa_to_hva(d.addr, d.len);
                        if (!buf) { chain_ok = false; break; }
                        data_iovs[niov].iov_base = buf;
                        data_iovs[niov].iov_len  = d.len;
                        niov++;
                        data_len += d.len;
                        if (is_write) any_data_writable = true;
                        else all_data_writable = false;
                    }
                    if (!has_next) break;
                    cur = d.next;
                }

                if (!chain_ok || !have_hdr || !status_ptr) {
                    complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, status_ptr ? 1 : 0);
                    completed_any = true;
                    continue;
                }

                uint32_t req_type = hdr_copy.type;
                bool sector_ok = (hdr_copy.sector <= dev->size_bytes / 512ULL);
                uint64_t offset = sector_ok ? (hdr_copy.sector * 512ULL) : dev->size_bytes;

                if (req_type == VIRTIO_BLK_T_IN || req_type == VIRTIO_BLK_T_OUT) {
                    bool perms_ok = (req_type == VIRTIO_BLK_T_IN)
                                        ? all_data_writable
                                        : (!dev->readonly && !any_data_writable);
                    if (!sector_ok || !perms_ok || offset > dev->size_bytes ||
                        data_len > dev->size_bytes - offset || niov == 0) {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                        completed_any = true;
                        continue;
                    }

                    bool mapped = (req_type == VIRTIO_BLK_T_IN)
                                      ? img->map_read(offset, data_len, exts)
                                      : img->map_write(offset, data_len, exts);
                    if (!mapped) {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                        completed_any = true;
                        continue;
                    }

                    // Ensure we have enough sub-op slots + SQ space for multi-extent request
                    size_t data_exts = 0;
                    for (const auto &e : exts)
                        if (e.kind == Qcow2ExtentKind::DATA) data_exts++;
                    if (data_exts > free_ops.size() || data_exts + 4 > ring.sq_space()) {
                        if (in_flight > 0) {
                            // Drain current batch first, then re-process this request
                            last_avail--;
                            break;
                        }
                    }

                    auto &slot = slots[head];
                    slot.in_use        = true;
                    slot.head          = head;
                    slot.status_ptr    = status_ptr;
                    slot.used_len      = (req_type == VIRTIO_BLK_T_IN)
                                             ? (uint32_t)(data_len + 1) : 1U;
                    slot.remaining_ops = 0;
                    slot.any_error     = false;

                    for (const auto &e : exts) {
                        if (e.kind == Qcow2ExtentKind::ZERO) {
                            if (req_type == VIRTIO_BLK_T_IN) {
                                zero_iov_slice(data_iovs, niov, (size_t)e.guest_off, (size_t)e.length);
                            }
                            continue;
                        }

                        struct iovec slice_iov[128];
                        int sniov = slice_iovecs(data_iovs, niov, (size_t)e.guest_off,
                                                 (size_t)e.length, slice_iov, 128);
                        if (sniov <= 0) {
                            slot.any_error = true;
                            continue;
                        }

                        bool aligned = true;
                        uint32_t align = dev->logical_bs;
                        if (dev->direct_io) {
                            if ((e.host_offset & (align - 1)) != 0) aligned = false;
                            for (int i = 0; i < sniov && aligned; i++) {
                                if ((((uintptr_t)slice_iov[i].iov_base) & (align - 1)) != 0 ||
                                    (slice_iov[i].iov_len & (align - 1)) != 0) {
                                    aligned = false;
                                }
                            }
                        }

                        if (aligned && !free_ops.empty() && ring.sq_space() > 4) {
                            uint32_t op_id = free_ops.back();
                            free_ops.pop_back();
                            auto &op = subops[op_id];
                            op.in_use   = true;
                            op.req_head = head;
                            op.fd       = e.fd;
                            op.host_off = e.host_offset;
                            op.req_type = req_type;
                            op.len      = (size_t)e.length;
                            op.done     = 0;
                            op.niov     = sniov;
                            memcpy(op.iovs, slice_iov, sizeof(struct iovec) * (size_t)sniov);
                            if (submit_subop_sqe(op_id)) {
                                slot.remaining_ops++;
                                in_flight++;
                            } else {
                                op.in_use = false;
                                free_ops.push_back(op_id);
                                slot.any_error = true;
                            }
                        } else if (aligned) {
                            // Overflow sync fallback if single request spans >MAX_SUBOPS
                            bool ok = (req_type == VIRTIO_BLK_T_IN)
                                          ? blk_preadv_full(e.fd, slice_iov, sniov, e.host_offset, (size_t)e.length)
                                          : blk_pwritev_full(e.fd, slice_iov, sniov, e.host_offset, (size_t)e.length);
                            if (!ok) slot.any_error = true;
                        } else {
                            // Unaligned O_DIRECT sync bounce
                            uint64_t a_off = e.host_offset & ~((uint64_t)align - 1);
                            size_t pad_head = (size_t)(e.host_offset - a_off);
                            size_t a_len = (pad_head + (size_t)e.length + align - 1) & ~((size_t)align - 1);
                            uint8_t *bb = ensure_bounce(a_len);
                            bool ok = false;
                            if (bb) {
                                if (req_type == VIRTIO_BLK_T_IN) {
                                    if (blk_pread_full(e.fd, bb, a_len, a_off)) {
                                        size_t pos = pad_head;
                                        for (int i = 0; i < sniov; i++) {
                                            memcpy(slice_iov[i].iov_base, bb + pos, slice_iov[i].iov_len);
                                            pos += slice_iov[i].iov_len;
                                        }
                                        ok = true;
                                    }
                                } else {
                                    bool pre_ok = true;
                                    if (pad_head != 0 || pad_head + (size_t)e.length != a_len)
                                        pre_ok = blk_pread_full(e.fd, bb, a_len, a_off);
                                    if (pre_ok) {
                                        size_t pos = pad_head;
                                        for (int i = 0; i < sniov; i++) {
                                            memcpy(bb + pos, slice_iov[i].iov_base, slice_iov[i].iov_len);
                                            pos += slice_iov[i].iov_len;
                                        }
                                        ok = blk_pwrite_full(e.fd, bb, a_len, a_off);
                                    }
                                }
                            }
                            if (!ok) slot.any_error = true;
                        }
                    }

                    if (slot.remaining_ops == 0) {
                        uint8_t st = slot.any_error ? VIRTIO_BLK_S_IOERR : VIRTIO_BLK_S_OK;
                        uint32_t ul = slot.any_error ? 1U : slot.used_len;
                        slot.in_use = false;
                        complete_used(head, status_ptr, st, ul);
                        completed_any = true;
                    }
                } else if (req_type == VIRTIO_BLK_T_FLUSH) {
                    if (in_flight > 0) {
                        // Strict barrier: wait for all prior async io_uring writes to finish first
                        last_avail--;
                        flush_barrier_wait = true;
                        break;
                    }
                    uint8_t st = (dev->readonly || img->flush())
                                     ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
                    complete_used(head, status_ptr, st, 1);
                    completed_any = true;
                } else if (req_type == VIRTIO_BLK_T_GET_ID) {
                    if (all_data_writable && niov > 0) {
                        size_t id_len = strlen(dev->disk_id);
                        size_t rem = id_len, pos = 0;
                        for (int i = 0; i < niov && rem > 0; i++) {
                            size_t n = std::min(rem, data_iovs[i].iov_len);
                            memcpy(data_iovs[i].iov_base, dev->disk_id + pos, n);
                            pos += n;
                            rem -= n;
                        }
                        complete_used(head, status_ptr, VIRTIO_BLK_S_OK, (uint32_t)(pos + 1));
                    } else {
                        complete_used(head, status_ptr, VIRTIO_BLK_S_IOERR, 1);
                    }
                    completed_any = true;
                } else {
                    complete_used(head, status_ptr, VIRTIO_BLK_S_UNSUPP, 1);
                    completed_any = true;
                }
            }
        }

        if (completed_any) {
            inject_irq();
            completed_any = false;
        }

        if (!stopping && !kick_armed && !flush_barrier_wait && ring.sq_space() >= 1) {
            if (arm_poll(vq.kick_fd, TAG_KICK)) kick_armed = true;
        }

        if (stopping && in_flight == 0 && !kick_armed && !stop_armed && pending_sqes == 0) {
            break;
        }

        bool more_avail = false;
        if (!stopping && !flush_barrier_wait && free_ops.size() >= 16 && ring.sq_space() > 16) {
            std::atomic_thread_fence(std::memory_order_acquire);
            more_avail = (last_avail != avail->idx);
        }

        uint32_t min_complete = (more_avail || ring.cq_ready() > 0) ? 0U : 1U;
        if (pending_sqes > 0 || min_complete > 0) {
            int sr = ring.submit_and_wait(pending_sqes, min_complete);
            pending_sqes = 0;
            if (sr < 0 && sr != -EAGAIN && sr != -EBUSY) {
                fprintf(stderr, "[VMM] virtio-blk[%d] q%d (qcow2): io_uring_enter error %d\n",
                        dev->index, qidx, sr);
                break;
            }
        }

        // Drain all ready CQEs in one pass
        while (struct io_uring_cqe *cqe = ring.peek_cqe()) {
            uint64_t ud = cqe->user_data;
            int32_t res = cqe->res;
            ring.cqe_seen();

            if (ud == TAG_STOP) {
                stop_armed = false;
                stopping = true;
                if (kick_armed) {
                    uint64_t one = 1;
                    ssize_t nw = ::write(vq.kick_fd, &one, sizeof(one));
                    (void)nw;
                }
                continue;
            }
            if (ud == TAG_KICK) {
                kick_armed = false;
                uint64_t v;
                ssize_t nr = ::read(vq.kick_fd, &v, sizeof(v));
                (void)nr;
                continue;
            }

            if (ud >= MAX_SUBOPS) continue;
            uint32_t op_id = (uint32_t)ud;
            auto &op = subops[op_id];
            if (!op.in_use) continue;

            size_t want = op.len - op.done;
            bool op_finished = false;
            bool op_err = false;

            if (res == (int32_t)want) {
                op_finished = true;
            } else if (res == 0 && op.req_type == VIRTIO_BLK_T_IN) {
                // Short read past EOF on sparse file -> zero-fill remaining guest buffer
                zero_iov_slice(op.iovs, op.niov, 0, want);
                op_finished = true;
            } else if (res > 0 && (size_t)res < want) {
                size_t adv = (size_t)res;
                op.done += adv;
                int idx = 0;
                while (idx < op.niov && adv > 0) {
                    if (adv >= op.iovs[idx].iov_len) {
                        adv -= op.iovs[idx].iov_len;
                        idx++;
                    } else {
                        op.iovs[idx].iov_base = (uint8_t *)op.iovs[idx].iov_base + adv;
                        op.iovs[idx].iov_len  -= adv;
                        adv = 0;
                    }
                }
                if (idx > 0 && idx < op.niov) {
                    memmove(&op.iovs[0], &op.iovs[idx],
                            sizeof(struct iovec) * (size_t)(op.niov - idx));
                }
                op.niov -= idx;
                if (op.niov <= 0 || !submit_subop_sqe(op_id)) {
                    op_finished = true;
                    op_err = true;
                }
            } else if (res == -EAGAIN || res == -EINTR) {
                if (!submit_subop_sqe(op_id)) {
                    op_finished = true;
                    op_err = true;
                }
            } else {
                op_finished = true;
                op_err = true;
            }

            if (op_finished) {
                uint16_t rhead = op.req_head;
                op.in_use = false;
                free_ops.push_back(op_id);
                in_flight--;

                auto &slot = slots[rhead];
                if (op_err) slot.any_error = true;
                if (slot.remaining_ops > 0) slot.remaining_ops--;
                if (slot.in_use && slot.remaining_ops == 0) {
                    uint8_t st = slot.any_error ? VIRTIO_BLK_S_IOERR : VIRTIO_BLK_S_OK;
                    uint32_t ul = slot.any_error ? 1U : slot.used_len;
                    slot.in_use = false;
                    complete_used(slot.head, slot.status_ptr, st, ul);
                    completed_any = true;
                }
            }
        }

        if (completed_any) {
            inject_irq();
        }
    }

    free(bounce);
}

void Vmm::blk_worker_qcow2_sync(Vmm *vmm, VirtioBlkDev *dev, int qidx,
                                VringDesc *desc, VringAvail *avail,
                                VringUsed *used) {
    auto &vq = dev->vqs[qidx];
    Qcow2Image *img = dev->qcow2.get();
    uint32_t qnum = vq.num;
    constexpr size_t MAX_BLK_REQ_BYTES = 8ULL * 1024 * 1024;
    uint16_t last_avail = used->idx;
    std::vector<Qcow2Extent> exts;
    exts.reserve(32);

    struct pollfd pfds[2];
    pfds[0].fd = vq.kick_fd; pfds[0].events = POLLIN;
    pfds[1].fd = dev->stop_fd; pfds[1].events = POLLIN;

    while (!dev->stop.load(std::memory_order_acquire)) {
        bool did_work = false;
        std::atomic_thread_fence(std::memory_order_acquire);
        uint32_t budget = qnum;
        while (budget-- > 0 && last_avail != avail->idx) {
            uint16_t head = avail->ring[last_avail % qnum];
            last_avail++;

            struct iovec data_iovs[128];
            int niov = 0;
            size_t data_len = 0;
            bool all_data_writable = true, any_data_writable = false;
            VirtioBlkReqHdr hdr_copy = {};
            bool have_hdr = false;
            uint8_t *status_ptr = nullptr;
            bool chain_ok = true;

            uint16_t cur = head;
            for (int step = 0; step < 256; step++) {
                if (cur >= qnum) { chain_ok = false; break; }
                VringDesc d = desc[cur];
                bool has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
                bool is_write = (d.flags & VRING_DESC_F_WRITE) != 0;
                if (step == 0) {
                    if (is_write || d.len < sizeof(VirtioBlkReqHdr)) { chain_ok = false; break; }
                    const void *hp = vmm->gpa_to_hva(d.addr, sizeof(VirtioBlkReqHdr));
                    if (!hp) { chain_ok = false; break; }
                    memcpy(&hdr_copy, hp, sizeof(hdr_copy));
                    have_hdr = true;
                } else if (!has_next) {
                    if (!is_write || d.len < 1) { chain_ok = false; break; }
                    status_ptr = vmm->gpa_to_hva(d.addr, 1);
                    if (!status_ptr) { chain_ok = false; break; }
                } else {
                    if (niov >= 128 || d.len == 0 || d.len > MAX_BLK_REQ_BYTES - data_len) {
                        chain_ok = false; break;
                    }
                    uint8_t *buf = vmm->gpa_to_hva(d.addr, d.len);
                    if (!buf) { chain_ok = false; break; }
                    data_iovs[niov].iov_base = buf;
                    data_iovs[niov].iov_len  = d.len;
                    niov++;
                    data_len += d.len;
                    if (is_write) any_data_writable = true; else all_data_writable = false;
                }
                if (!has_next) break;
                cur = d.next;
            }

            uint8_t status = VIRTIO_BLK_S_IOERR;
            uint32_t used_len = 0;
            if (chain_ok && have_hdr && status_ptr) {
                uint32_t rt = hdr_copy.type;
                bool sector_ok = (hdr_copy.sector <= dev->size_bytes / 512ULL);
                uint64_t offset = sector_ok ? (hdr_copy.sector * 512ULL) : dev->size_bytes;
                used_len = 1;
                if (rt == VIRTIO_BLK_T_IN && sector_ok && all_data_writable &&
                    offset <= dev->size_bytes && data_len <= dev->size_bytes - offset) {
                    if (img->map_read(offset, data_len, exts)) {
                        bool ok = true;
                        for (const auto &e : exts) {
                            if (e.kind == Qcow2ExtentKind::ZERO) {
                                zero_iov_slice(data_iovs, niov, (size_t)e.guest_off, (size_t)e.length);
                            } else {
                                struct iovec si[128];
                                int sn = slice_iovecs(data_iovs, niov, (size_t)e.guest_off, (size_t)e.length, si, 128);
                                if (sn <= 0 || !blk_preadv_full(e.fd, si, sn, e.host_offset, (size_t)e.length)) {
                                    ok = false; break;
                                }
                            }
                        }
                        if (ok) { status = VIRTIO_BLK_S_OK; used_len = (uint32_t)(data_len + 1); }
                    }
                } else if (rt == VIRTIO_BLK_T_OUT && sector_ok && !dev->readonly && !any_data_writable &&
                           offset <= dev->size_bytes && data_len <= dev->size_bytes - offset) {
                    if (img->map_write(offset, data_len, exts)) {
                        bool ok = true;
                        for (const auto &e : exts) {
                            struct iovec si[128];
                            int sn = slice_iovecs(data_iovs, niov, (size_t)e.guest_off, (size_t)e.length, si, 128);
                            if (sn <= 0 || !blk_pwritev_full(e.fd, si, sn, e.host_offset, (size_t)e.length)) {
                                ok = false; break;
                            }
                        }
                        if (ok) status = VIRTIO_BLK_S_OK;
                    }
                } else if (rt == VIRTIO_BLK_T_FLUSH) {
                    if (dev->readonly || img->flush()) status = VIRTIO_BLK_S_OK;
                } else if (rt == VIRTIO_BLK_T_GET_ID && all_data_writable && niov > 0) {
                    size_t id_len = strlen(dev->disk_id), rem = id_len, pos = 0;
                    for (int i = 0; i < niov && rem > 0; i++) {
                        size_t n = std::min(rem, data_iovs[i].iov_len);
                        memcpy(data_iovs[i].iov_base, dev->disk_id + pos, n);
                        pos += n; rem -= n;
                    }
                    status = VIRTIO_BLK_S_OK;
                    used_len = (uint32_t)(pos + 1);
                } else if (rt != VIRTIO_BLK_T_IN && rt != VIRTIO_BLK_T_OUT) {
                    status = VIRTIO_BLK_S_UNSUPP;
                }
                *status_ptr = status;
            }
            auto *ue = &used->ring[used->idx % qnum];
            ue->id = head; ue->len = used_len;
            std::atomic_thread_fence(std::memory_order_release);
            used->idx++;
            did_work = true;
        }
        if (did_work) {
            std::lock_guard<std::mutex> lk(dev->irq_mtx);
            dev->irq_status |= 1;
            vmm->set_irq_line(dev->irq, 0);
            vmm->set_irq_line(dev->irq, 1);
            continue;
        }
        int pr = poll(pfds, 2, -1);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pfds[1].revents & POLLIN) break;
        if (pfds[0].revents & POLLIN) { uint64_t v; ssize_t nr = ::read(vq.kick_fd, &v, sizeof(v)); (void)nr; }
    }
}

void *blk_worker_func(void *arg) {
    auto *a = (BlkWorkerArg *)arg;
    Vmm *vmm = a->vmm;
    VirtioBlkDev *dev = a->dev;
    int qidx = a->qidx;
    delete a;

    auto &vq = dev->vqs[qidx];
    uint32_t qnum = vq.num;
    auto *desc  = (VringDesc *)vmm->gpa_to_hva(vq.desc, sizeof(VringDesc) * qnum);
    auto *avail = (VringAvail *)vmm->gpa_to_hva(vq.driver, sizeof(VringAvail) + sizeof(uint16_t) * qnum);
    auto *used  = (VringUsed *)vmm->gpa_to_hva(vq.device, sizeof(VringUsed) + sizeof(VringUsedElem) * qnum);
    if (!desc || !avail || !used) {
        fprintf(stderr, "[VMM] virtio-blk[%d] q%d: invalid ring GPAs\n", dev->index, qidx);
        return nullptr;
    }

    if (dev->qcow2) {
        if (dev->use_io_uring && dev->rings[qidx].active()) {
            Vmm::blk_worker_qcow2_io_uring(vmm, dev, qidx, desc, avail, used);
        } else {
            Vmm::blk_worker_qcow2_sync(vmm, dev, qidx, desc, avail, used);
        }
        return nullptr;
    }

    if (dev->use_io_uring && dev->rings[qidx].active()) {
        Vmm::blk_worker_io_uring(vmm, dev, qidx, desc, avail, used);
        return nullptr;
    }

    constexpr size_t MAX_BLK_REQ_BYTES = 8ULL * 1024 * 1024; // 8 MiB per-request cap

    uint16_t last_avail = used->idx;
    void *bounce = nullptr;
    size_t bounce_cap = 0;

    auto ensure_bounce = [&](size_t need) -> uint8_t * {
        if (need == 0 || need > MAX_BLK_REQ_BYTES + 8192ULL) return nullptr;
        if (need <= bounce_cap && bounce) return (uint8_t *)bounce;
        size_t alloc_sz = (need + 4095ULL) & ~4095ULL;
        void *nb = nullptr;
        if (posix_memalign(&nb, 4096, alloc_sz) != 0) return nullptr;
        free(bounce);
        bounce = nb;
        bounce_cap = alloc_sz;
        return (uint8_t *)bounce;
    };

    struct pollfd pfds[2];
    pfds[0].fd = vq.kick_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = dev->stop_fd;
    pfds[1].events = POLLIN;

    while (!dev->stop.load(std::memory_order_acquire)) {
        bool did_work = false;
        std::atomic_thread_fence(std::memory_order_acquire);

        uint32_t budget = qnum;
        while (budget-- > 0 && last_avail != avail->idx) {
            uint16_t head = avail->ring[last_avail % qnum];
            last_avail++;

            // Walk descriptor chain: [header] [data0 ... dataN] [status]
            struct iovec data_iovs[128];
            int niov = 0;
            size_t data_len = 0;
            bool all_data_writable = true;
            bool any_data_writable = false;

            VirtioBlkReqHdr hdr_copy = {};
            bool have_hdr = false;
            uint8_t *status_ptr = nullptr;
            bool chain_ok = true;

            uint16_t cur = head;
            for (int step = 0; step < 256; step++) {
                if (cur >= qnum) { chain_ok = false; break; }
                // Copy descriptor by value to prevent guest TOCTOU mutation
                VringDesc d = desc[cur];
                bool has_next = (d.flags & VRING_DESC_F_NEXT) != 0;
                bool is_write = (d.flags & VRING_DESC_F_WRITE) != 0;

                if (step == 0) {
                    if (is_write || d.len < sizeof(VirtioBlkReqHdr)) {
                        chain_ok = false;
                        break;
                    }
                    const void *hdr_ptr = vmm->gpa_to_hva(d.addr, sizeof(VirtioBlkReqHdr));
                    if (!hdr_ptr) { chain_ok = false; break; }
                    memcpy(&hdr_copy, hdr_ptr, sizeof(hdr_copy));
                    have_hdr = true;
                } else if (!has_next) {
                    if (!is_write || d.len < 1) {
                        chain_ok = false;
                        break;
                    }
                    status_ptr = vmm->gpa_to_hva(d.addr, 1);
                    if (!status_ptr) { chain_ok = false; break; }
                } else {
                    if (niov >= 128 || d.len == 0 ||
                        d.len > MAX_BLK_REQ_BYTES - data_len) {
                        chain_ok = false;
                        break;
                    }
                    uint8_t *buf = vmm->gpa_to_hva(d.addr, d.len);
                    if (!buf) { chain_ok = false; break; }
                    data_iovs[niov].iov_base = buf;
                    data_iovs[niov].iov_len = d.len;
                    niov++;
                    data_len += d.len;
                    if (is_write) any_data_writable = true;
                    else all_data_writable = false;
                }

                if (!has_next) break;
                cur = d.next;
            }

            uint8_t status = VIRTIO_BLK_S_IOERR;
            uint32_t used_len = 0;

            if (chain_ok && have_hdr && status_ptr) {
                uint32_t req_type = hdr_copy.type;
                bool sector_ok = (hdr_copy.sector <= dev->size_bytes / 512ULL);
                uint64_t offset = sector_ok ? (hdr_copy.sector * 512ULL) : dev->size_bytes;
                used_len = 1;

                if (req_type == VIRTIO_BLK_T_IN) {
                    if (sector_ok && all_data_writable && offset <= dev->size_bytes &&
                        data_len <= dev->size_bytes - offset) {
                        bool aligned = true;
                        uint32_t align = dev->logical_bs;
                        if (dev->direct_io) {
                            if ((offset & (align - 1)) != 0) aligned = false;
                            for (int i = 0; i < niov && aligned; i++) {
                                if ((((uintptr_t)data_iovs[i].iov_base) & (align - 1)) != 0 ||
                                    (data_iovs[i].iov_len & (align - 1)) != 0) {
                                    aligned = false;
                                }
                            }
                        }
                        if (aligned) {
                            struct iovec tmp[128];
                            memcpy(tmp, data_iovs, sizeof(struct iovec) * (size_t)niov);
                            if (blk_preadv_full(dev->fd, tmp, niov, offset, data_len)) {
                                status = VIRTIO_BLK_S_OK;
                                used_len = (uint32_t)(data_len + 1);
                            }
                        } else {
                            uint64_t a_off = offset & ~((uint64_t)align - 1);
                            size_t pad_head = (size_t)(offset - a_off);
                            size_t a_len = (pad_head + data_len + align - 1) & ~((size_t)align - 1);
                            if (a_off <= dev->size_bytes && a_len <= dev->size_bytes - a_off) {
                                uint8_t *bb = ensure_bounce(a_len);
                                if (bb && blk_pread_full(dev->fd, bb, a_len, a_off)) {
                                    size_t pos = pad_head;
                                    for (int i = 0; i < niov; i++) {
                                        memcpy(data_iovs[i].iov_base, bb + pos, data_iovs[i].iov_len);
                                        pos += data_iovs[i].iov_len;
                                    }
                                    status = VIRTIO_BLK_S_OK;
                                    used_len = (uint32_t)(data_len + 1);
                                }
                            }
                        }
                    }
                } else if (req_type == VIRTIO_BLK_T_OUT) {
                    if (sector_ok && !dev->readonly && !any_data_writable &&
                        offset <= dev->size_bytes && data_len <= dev->size_bytes - offset) {
                        bool aligned = true;
                        uint32_t align = dev->logical_bs;
                        if (dev->direct_io) {
                            if ((offset & (align - 1)) != 0) aligned = false;
                            for (int i = 0; i < niov && aligned; i++) {
                                if ((((uintptr_t)data_iovs[i].iov_base) & (align - 1)) != 0 ||
                                    (data_iovs[i].iov_len & (align - 1)) != 0) {
                                    aligned = false;
                                }
                            }
                        }
                        if (aligned) {
                            struct iovec tmp[128];
                            memcpy(tmp, data_iovs, sizeof(struct iovec) * (size_t)niov);
                            if (blk_pwritev_full(dev->fd, tmp, niov, offset, data_len)) {
                                status = VIRTIO_BLK_S_OK;
                            }
                        } else {
                            uint64_t a_off = offset & ~((uint64_t)align - 1);
                            size_t pad_head = (size_t)(offset - a_off);
                            size_t a_len = (pad_head + data_len + align - 1) & ~((size_t)align - 1);
                            if (a_off <= dev->size_bytes && a_len <= dev->size_bytes - a_off) {
                                uint8_t *bb = ensure_bounce(a_len);
                                if (bb) {
                                    bool ok = true;
                                    if (pad_head != 0 || pad_head + data_len != a_len) {
                                        ok = blk_pread_full(dev->fd, bb, a_len, a_off);
                                    }
                                    if (ok) {
                                        size_t pos = pad_head;
                                        for (int i = 0; i < niov; i++) {
                                            memcpy(bb + pos, data_iovs[i].iov_base, data_iovs[i].iov_len);
                                            pos += data_iovs[i].iov_len;
                                        }
                                        if (blk_pwrite_full(dev->fd, bb, a_len, a_off)) {
                                            status = VIRTIO_BLK_S_OK;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if (req_type == VIRTIO_BLK_T_FLUSH) {
                    if (dev->readonly || fdatasync(dev->fd) == 0) {
                        status = VIRTIO_BLK_S_OK;
                    }
                } else if (req_type == VIRTIO_BLK_T_GET_ID) {
                    if (all_data_writable && niov > 0) {
                        size_t id_len = strlen(dev->disk_id);
                        size_t rem = id_len;
                        size_t pos = 0;
                        for (int i = 0; i < niov && rem > 0; i++) {
                            size_t n = std::min(rem, data_iovs[i].iov_len);
                            memcpy(data_iovs[i].iov_base, dev->disk_id + pos, n);
                            pos += n;
                            rem -= n;
                        }
                        status = VIRTIO_BLK_S_OK;
                        used_len = (uint32_t)(pos + 1);
                    }
                } else {
                    status = VIRTIO_BLK_S_UNSUPP;
                }

                *status_ptr = status;
            }

            auto *ue = &used->ring[used->idx % qnum];
            ue->id = head;
            ue->len = used_len;
            std::atomic_thread_fence(std::memory_order_release);
            used->idx++;
            did_work = true;
        }

        if (did_work) {
            std::lock_guard<std::mutex> lk(dev->irq_mtx);
            dev->irq_status |= 1;
            vmm->set_irq_line(dev->irq, 0);
            vmm->set_irq_line(dev->irq, 1);
            continue; // re-check avail->idx immediately before blocking in poll()
        }

        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) break;
        if (pfds[0].revents & POLLIN) {
            uint64_t v;
            ssize_t nr = ::read(vq.kick_fd, &v, sizeof(v));
            (void)nr;
        }
    }

    free(bounce);
    return nullptr;
}
