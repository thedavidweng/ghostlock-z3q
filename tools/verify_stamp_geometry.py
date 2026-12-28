#!/usr/bin/env python3
"""Re-derive the z3q setsockopt-MCAST stack overlay from the shipped vmlinux.

The stamp works because every syscall of one thread enters with the same
kernel SP0, so a later syscall's frames overlay the dead do_futex frame that
still holds the dangling rt_waiter. Two numbers must be exact:

  waiter  = fa_stack_depth - rt_waiter_off   (below SP0)
  gsr     = ss_stack_depth - copy_dst_off    (below SP0)
  delta   = gsr - waiter  ->  STAMP_GSR_WAITER_OFF in src/slide.c

Both are measured here from the disassembly instead of being hand-added:
a hand count once charged the two `jopp_springboard_blr_x8` hops 0x10 each,
but they pop their frame *before* `br x8`, so they contribute nothing.

Usage: verify_stamp_geometry.py <vmlinux> [target header]
Exit status 1 when the tool disagrees with the header.
"""
import os
import re
import shutil
import subprocess
import sys

FA_CHAIN = ["__arm64_sys_futex", "do_futex"]
SS_CHAIN = ["__arm64_sys_setsockopt", "sock_common_setsockopt",
            "udp_setsockopt", "ip_setsockopt", "do_ip_setsockopt"]
SPRINGBOARD = "jopp_springboard_blr_x8"
MCAST_COPY_LEN = 0x108          # sizeof(struct group_source_req)


def find_objdump():
    for cand in ("llvm-objdump", "objdump"):
        path = shutil.which(cand)
        if path:
            return [path]
    path = shutil.which("xcrun")
    if path:
        out = subprocess.run([path, "--find", "llvm-objdump"],
                             capture_output=True, text=True)
        if out.returncode == 0:
            return [out.stdout.strip()]
    sys.exit("no objdump found (install llvm or binutils)")


OBJDUMP = find_objdump()


def symbols(vmlinux):
    out = subprocess.run(["nm", vmlinux], capture_output=True, text=True).stdout
    syms = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms.setdefault(parts[2], int(parts[0], 16))
    return syms


def disasm(vmlinux, addr, size):
    out = subprocess.run(
        OBJDUMP + ["-d", "--no-show-raw-insn",
                   "--start-address=0x%x" % addr,
                   "--stop-address=0x%x" % (addr + size), vmlinux],
        capture_output=True, text=True).stdout
    return [re.sub(r"\s+", " ", l.split(":", 1)[1].strip())
            for l in out.splitlines() if re.match(r"^[0-9a-f]+:\s", l)]


def frame_size(insns):
    """Bytes subtracted from sp on entry (sub sp / pre-index stp)."""
    for line in insns[:6]:
        m = re.match(r"sub sp, sp, #0x([0-9a-f]+)$", line)
        if m:
            return int(m.group(1), 16)
        m = re.match(r"stp x\d+, x\d+, \[sp, #-0x([0-9a-f]+)\]!$", line)
        if m:
            return int(m.group(1), 16)
    return 0


def sp_slot_before(insns, anchor_re, expect_before_re=None, window=10):
    """Offset N of the last `add xN, sp, #N` before the anchored instruction;
    the anchor must be confirmed by an instruction matching expect_re."""
    slot = None
    for i, line in enumerate(insns):
        m = re.match(r"add x0, sp, #0x([0-9a-f]+)$", line)
        if m:
            slot = int(m.group(1), 16)
        if re.search(anchor_re, line):
            if expect_before_re and not any(
                    re.search(expect_before_re, l)
                    for l in insns[max(0, i - window):i]):
                return None
            return slot
    return None


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    vmlinux = sys.argv[1]
    header = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "src", "slide.c")
    syms = symbols(vmlinux)

    missing = [s for s in FA_CHAIN + SS_CHAIN + [SPRINGBOARD] if s not in syms]
    if missing:
        sys.exit("missing symbols: %s" % ", ".join(missing))

    for name in FA_CHAIN + SS_CHAIN:
        insns = disasm(vmlinux, syms[name], 0x40)
        frame = frame_size(insns)
        if frame == 0:
            sys.exit("%s: could not read the frame prologue" % name)
        syms["frame:" + name] = frame
        print("%-28s frame 0x%03x" % (name, frame))

    sb = disasm(vmlinux, syms[SPRINGBOARD], 0x20)
    restores = any(re.match(r"ldp\s+x16, xzr, \[sp\], #0x10$", l) for l in sb)
    branches = any(re.match(r"br\s+x8$", l) for l in sb)
    if not (restores and branches):
        sys.exit("%s does not pop its frame before br x8: %r"
                 % (SPRINGBOARD, sb))
    print("%-28s pops before br x8 -> contributes 0" % SPRINGBOARD)

    fa_depth = sum(syms["frame:" + s] for s in FA_CHAIN)
    waiter_off = sp_slot_before(
        disasm(vmlinux, syms["do_futex"], 0x2000),
        r"bl 0x[0-9a-f]+ <rt_mutex_init_waiter>")
    ss_depth = sum(syms["frame:" + s] for s in SS_CHAIN)
    copy_dst = sp_slot_before(
        disasm(vmlinux, syms["do_ip_setsockopt"], 0x1000),
        r"bl 0x[0-9a-f]+ <__arch_copy_from_user>",
        r"mov w2, #0x%x" % MCAST_COPY_LEN)
    if waiter_off is None or copy_dst is None:
        sys.exit("could not locate rt_waiter / gsr stack slots")

    waiter = fa_depth - waiter_off
    gsr = ss_depth - copy_dst
    delta = gsr - waiter
    print()
    print("rt_waiter        SP0-0x%03x  (chain 0x%03x, slot +0x%03x)"
          % (waiter, fa_depth, waiter_off))
    print("gsr copy dst     SP0-0x%03x  (chain 0x%03x, slot +0x%03x)"
          % (gsr, ss_depth, copy_dst))
    print("waiter - gsr     0x%03x" % delta)
    print("copy coverage    [SP0-0x%03x, SP0-0x%03x)  waiter+0x50 ends at SP0-0x%03x"
          % (gsr, gsr - MCAST_COPY_LEN, waiter - 0x50))
    if gsr - MCAST_COPY_LEN > waiter - 0x50:
        sys.exit("MCAST copy does not cover the whole rt_mutex_waiter")

    text = open(header).read()
    m = re.search(r"#define\s+STAMP_GSR_WAITER_OFF\s+0x([0-9a-f]+)", text)
    if not m:
        sys.exit("%s has no STAMP_GSR_WAITER_OFF" % header)
    declared = int(m.group(1), 16)
    print("%-28s 0x%03x  %s" % ("STAMP_GSR_WAITER_OFF", declared,
                                "OK" if declared == delta else "MISMATCH"))
    return 0 if declared == delta else 1


if __name__ == "__main__":
    sys.exit(main())
