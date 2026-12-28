#define _GNU_SOURCE 1
/* perf_chain.c — dump kernel callchains (read-only) to pin the KASLR slide.
 * perf_event_open(PERF_COUNT_SW_CPU_CLOCK, exclude_user=1,
 * sample_type=IP|CALLCHAIN) returns kernel PCs; every frame must land
 * inside a known function at the *same* displacement from the vmlinux link
 * addresses, which is the slide.
 * Build: aarch64-linux-android33-clang -O2 -static -o perf_chain ...
 * Run:   perf_chain <samples>   -> writes /data/local/tmp/chains.txt
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>

#define MAXFRAMES 64

int main(int argc, char **argv)
{
    int want = argc > 1 ? atoi(argv[1]) : 512;
    struct perf_event_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = 20000;
    attr.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_CALLCHAIN;
    attr.exclude_user = 1;
    attr.exclude_hv = 1;
    int fd = (int)syscall(__NR_perf_event_open, &attr, 0, -1, -1, 0);
    if (fd < 0) {
        perror("perf_event_open");
        return 1;
    }
    long pg = sysconf(_SC_PAGESIZE);
    void *buf = mmap(NULL, (size_t)pg * 9, PROT_READ | PROT_WRITE, MAP_SHARED,
                     fd, 0);
    if (buf == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    for (int i = 0; i < 400000; i++)
        (void)syscall(SYS_getpid);
    struct perf_event_mmap_page *meta = buf;
    char *data = (char *)buf + pg;
    uint64_t head = meta->data_head, tail = 0;
    FILE *out = fopen("/data/local/tmp/chains.txt", "w");
    int n = 0, tframes = 0;
    while (tail < head && n < want) {
        struct perf_event_header *h =
            (void *)(data + (tail % ((uint64_t)pg * 8)));
        if (h->size == 0 || tail + h->size > head)
            break;
        if (h->type == PERF_RECORD_SAMPLE) {
            char *p = (char *)h + sizeof(*h);
            uint64_t ip = *(uint64_t *)p;
            uint64_t nr = *(uint64_t *)(p + 8);
            uint64_t *fr = (uint64_t *)(p + 16);
            if (nr > MAXFRAMES)
                nr = MAXFRAMES;
            fprintf(out, "S %016llx %llu", (unsigned long long)ip,
                    (unsigned long long)nr);
            for (uint64_t i = 0; i < nr; i++) {
                fprintf(out, " %016llx", (unsigned long long)fr[i]);
                tframes++;
            }
            fprintf(out, "\n");
            n++;
        }
        tail += h->size;
    }
    fclose(out);
    munmap(buf, (size_t)pg * 9);
    close(fd);
    printf("samples=%d frames=%d\n", n, tframes);
    return 0;
}
