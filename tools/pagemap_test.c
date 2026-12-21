#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
  size_t ps = (size_t)sysconf(_SC_PAGESIZE);
  char *p = mmap(NULL, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) { perror("mmap"); return 1; }
  p[0] = 'X'; p[ps-1] = 'Y';
  int fd = open("/proc/self/pagemap", O_RDONLY);
  if (fd < 0) { perror("pagemap"); return 1; }
  off_t off = (off_t)(((uintptr_t)p >> 12) * 8);
  uint64_t e = 0;
  if (pread(fd, &e, 8, off) != 8) { perror("pread"); return 1; }
  printf("va=%p entry=%016llx present=%llu pfn=%llx\n", p,
         (unsigned long long)e, (unsigned long long)(e >> 63),
         (unsigned long long)(e & ((1ULL << 55) - 1)));
  return 0;
}
