// Kernel hardware-breakpoint counter for the z3q testbed.
// Usage: bp_probe <hexaddr> <ms> [<hexaddr2>] [pid]
// With pid: attach to that task (cpu=-1, inherit=1) so the breakpoint
// fires when it or its children execute the instruction in kernel mode.
// Without pid: count only in this process.
// Requires perf_event_paranoid <= 0 for kernel addresses.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int open_bp(unsigned long addr, pid_t pid) {
  struct perf_event_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.type = PERF_TYPE_BREAKPOINT;
  attr.size = sizeof(attr);
  attr.bp_type = HW_BREAKPOINT_X;
  attr.bp_addr = addr;
  attr.bp_len = HW_BREAKPOINT_LEN_4;
  attr.sample_period = 0;
  attr.exclude_kernel = 0;
  attr.exclude_user = 1;
  attr.exclude_hv = 1;
  attr.inherit = 1;
  attr.disabled = 1;
  return (int)syscall(SYS_perf_event_open, &attr, pid, -1, -1, 0);
}

int main(int argc, char **argv) {
  if (argc < 3) {
    fprintf(stderr, "usage: %s <hexaddr> <ms> [<hexaddr2>] [pid]\n", argv[0]);
    return 2;
  }
  unsigned long a1 = strtoul(argv[1], NULL, 16);
  int ms = atoi(argv[2]);
  unsigned long a2 = 0;
  pid_t pid = 0;
  if (argc > 3) {
    /* third arg: pid if it does not look like a kernel address */
    if (argv[3][0] == 'f' || argv[3][0] == 'F')
      a2 = strtoul(argv[3], NULL, 16);
    else
      pid = (pid_t)atoi(argv[3]);
  }
  if (argc > 4) pid = (pid_t)atoi(argv[4]);

  int f1 = open_bp(a1, pid);
  if (f1 < 0) {
    fprintf(stderr, "bp1 open errno=%d\n", errno);
    return 1;
  }
  int f2 = -1;
  if (a2) {
    f2 = open_bp(a2, pid);
    if (f2 < 0) fprintf(stderr, "bp2 open errno=%d\n", errno);
  }
  ioctl(f1, PERF_EVENT_IOC_RESET, 0);
  ioctl(f1, PERF_EVENT_IOC_ENABLE, 0);
  if (f2 >= 0) {
    ioctl(f2, PERF_EVENT_IOC_RESET, 0);
    ioctl(f2, PERF_EVENT_IOC_ENABLE, 0);
  }

  struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
  nanosleep(&ts, NULL);

  unsigned long long t1 = 0, t2 = 0;
  ioctl(f1, PERF_EVENT_IOC_DISABLE, 0);
  if (read(f1, &t1, sizeof(t1)) != (ssize_t)sizeof(t1)) t1 = ~0ULL;
  close(f1);
  if (f2 >= 0) {
    ioctl(f2, PERF_EVENT_IOC_DISABLE, 0);
    if (read(f2, &t2, sizeof(t2)) != (ssize_t)sizeof(t2)) t2 = ~0ULL;
    close(f2);
  }
  if (a2)
    printf("bp1 %llx hits=%llu | bp2 %llx hits=%llu\n",
           (unsigned long long)a1, t1, (unsigned long long)a2, t2);
  else
    printf("bp1 %llx hits=%llu\n", (unsigned long long)a1, t1);
  return 0;
}
