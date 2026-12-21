/* What does perf actually report as IP on this kernel? Try several event
 * types with a getpid loop and print the raw sample IPs.
 * Build: aarch64-linux-android35-clang -O2 -o perf_ip_test perf_ip_test.c */
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>

static int try_event(uint32_t type, uint64_t config, const char *name)
{
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = type;
    attr.size = sizeof(attr);
    attr.config = config;
    attr.sample_period = 50000;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) {
        printf("%-12s open errno=%d\n", name, errno);
        return -1;
    }
    long pg = sysconf(_SC_PAGESIZE);
    void *buf = mmap(NULL, pg * 9, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) { printf("%-12s mmap errno=%d\n", name, errno); close(fd); return -1; }
    volatile unsigned long x = 0;
    for (int i = 0; i < 300000; i++)
        x += (unsigned long)syscall(__NR_getpid);
    (void)x;
    struct perf_event_mmap_page *meta = buf;
    char *data = (char *)buf + pg;
    uint64_t head = meta->data_head, tail = 0, n = 0, lo = ~0ULL, hi = 0;
    uint64_t first[4] = {0};
    while (tail < head) {
        struct perf_event_header *h = (void *)(data + (tail % ((uint64_t)pg * 8)));
        if (h->size == 0 || tail + h->size > head) break;
        if (h->type == PERF_RECORD_SAMPLE) {
            uint64_t ip = *(uint64_t *)((char *)h + sizeof(*h));
            if (n < 4) first[n] = ip;
            if (ip < lo) lo = ip;
            if (ip > hi) hi = ip;
            n++;
        }
        tail += h->size;
    }
    printf("%-12s samples=%llu lo=%016llx hi=%016llx span=%llx\n",
           name, (unsigned long long)n, (unsigned long long)lo,
           (unsigned long long)hi, (unsigned long long)(hi - lo));
    for (int i = 0; i < 4 && i < (int)n; i++)
        printf("    ip%016llx\n", (unsigned long long)first[i]);
    munmap(buf, pg * 9);
    close(fd);
    return 0;
}

int main(void)
{
    try_event(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_CPU_CLOCK, "sw-cpuclock");
    try_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES, "hw-cycles");
    try_event(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS, "hw-instr");
    try_event(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_TASK_CLOCK, "sw-taskclock");
    return 0;
}
