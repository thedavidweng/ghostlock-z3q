#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <errno.h>

int main(void) {
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 1000;
    attr.sample_type = PERF_SAMPLE_IP;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    printf("perf_fd=%d errno=%d\n", fd, errno);
    if (fd < 0) return 1;
    long pg = sysconf(_SC_PAGESIZE);
    void *buf = mmap(NULL, pg * 9, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) { printf("mmap failed errno=%d\n", errno); return 1; }
    volatile unsigned long x = 0;
    for (unsigned long i = 0; i < 400000000UL; i++) x += i * 3;
    struct perf_event_mmap_page *meta = buf;
    printf("head=%llu\n", (unsigned long long)meta->data_head);
    uint64_t head = meta->data_head, tail = 0, n = 0;
    char *data = (char *)buf + pg;
    while (tail < head && n < 8) {
        struct perf_event_header *h = (void *)(data + (tail % (pg * 8)));
        if (h->size == 0 || tail + h->size > head) break;
        if (h->type == PERF_RECORD_SAMPLE) {
            uint64_t ip = *(uint64_t *)((char *)h + sizeof(*h));
            printf("ip=%016llx\n", (unsigned long long)ip);
            n++;
        }
        tail += h->size;
    }
    printf("samples=%llu\n", (unsigned long long)n);
    return 0;
}
