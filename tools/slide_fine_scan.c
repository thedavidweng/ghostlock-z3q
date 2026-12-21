#define _GNU_SOURCE 1
// slide_fine_scan.c — zero-risk slide confirmation on z3q.
// The image base is link + D where D is a sub-2MB load misalignment
// (kaslr_early_init returns 0 without a seed; x23 = __PHYS_OFFSET &
// (MIN_KIMG_ALIGN-1)). Scan D over [0,2MB) at 4KB steps and time a 64-PRFM
// burst on data pages the kernel touches constantly:
//   sys_call_table (read on every syscall, warmed by getpid right before)
//   random_table   (read by our own boot_id read)
//   jiffies        (written every tick)
// The true D lands on TLB-resident translations => ~5 ticks; everything else
// walks (~14-22). PRFM never faults. Read-only.
// Build: aarch64-linux-android33-clang -O2 -static -o slide_fine_scan ...
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/syscall.h>

#define LINK 0xffffff8008080000ULL切割 0
