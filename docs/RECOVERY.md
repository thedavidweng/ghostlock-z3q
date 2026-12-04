# Workspace cleanup / recovery map

The working directory that produced this repo (`~/Development/s20u-ghostlock`) holds
about **8.6 GB** of local artifacts. Every large item is either a public Git checkout
or a derivative of the Samsung firmware zip. This file records how to get each one
back so the local copies can be removed.

Checked 2026-12-03: all five Git remotes answer `git ls-remote`, and
`samloader check-update -m SM-G988U -r CCT` returns
`G988USQSDHYG2/G988UOYNDHYG2/G988USQSDHYG2/G988USQSDHYG2` without any credentials.
The 7.1 GB firmware download itself was **not** re-run during that check.

## Big items

| Local path | Size | What it is | Recovery | Safe to delete |
| --- | --- | --- | --- | --- |
| `firmware/SM-G988U_4_20250721192240_xk3zpc66ua_fac.zip` | 6.9 GB | Full FUS firmware package, version G988USQSDHYG2 | Re-download with `samloader` (below) | Yes |
| `kernel-z3q/` | 1.5 GB (incl. 227 MB `.git`) | Samsung kernel source mirror | Re-clone from GitHub + apply `docs/kernel-z3q-local.patch` (below) | Yes |
| `out/vmlinux` | 55 MB | `vmlinux-to-elf` output from `firmware/boot.img` | Regenerate (below) | Yes |
| `CVE-2026-43499-root-KernelSU/` | 24 MB | Public upstream, clean at `f2c2614` | `git clone https://github.com/woshimaniubi8/CVE-2026-43499-root-KernelSU` | Yes |
| `bin/samloader` | 8.3 MB | `samloader` 2.2.0, macOS universal binary | `cargo install samloader` or GitHub release (below) | Yes |
| `futex_probe` | 8.6 MB | Static aarch64 on-device oracle | Rebuild from `tools/futex_probe.c` (below) | Yes |
| `CyberMeowfia/` | 3.6 MB | Public upstream, clean at `94ae8ab` | `git clone https://github.com/NebuSec/CyberMeowfia.git` | Yes |
| `k40-base/` | 768 KB | Public upstream, clean at `7bc47b6` | `git clone https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40.git` | Yes |
| `firmware/boot.img` | 64 MB | `boot.img` extracted from the AP tar — the source of all symbol offsets | Keep, or re-extract from the firmware zip | **Keep** unless you re-download first |

## Samsung firmware (6.9 GB zip)

Public FUS endpoint, no Samsung login needed for this model. The local binary is
`samloader` 2.2.0:

```sh
./bin/samloader check-update -m SM-G988U -r CCT
# G988USQSDHYG2/G988UOYNDHYG2/G988USQSDHYG2/G988USQSDHYG2

./bin/samloader download -m SM-G988U -r CCT -d firmware
# pin an exact version with: -v G988USQSDHYG2/G988UOYNDHYG2/G988USQSDHYG2/G988USQSDHYG2
```

If `samloader` is gone, install it again with `cargo install samloader`, grab the
macOS binary from <https://github.com/topjohnwu/samloader-rs/releases/latest>, or use
the browser build at <https://topjohnwu.github.io/samloader-rs/>.

The zip contains six tar.md5 files (AP, BL, CP, HOME_CSC, CSC, USERDATA). Only the
AP tar is needed for this work:

```sh
unzip SM-G988U_4_20250721192240_xk3zpc66ua_fac.zip 'AP_G988USQSDHYG2_*.tar.md5'
tar -xf AP_G988USQSDHYG2_*.tar.md5 boot.img.lz4
lz4 -d boot.img.lz4 boot.img
```

`firmware/abl.elf`, `abl.elf.lz4`, `dtbo.img`, `dtbo.img.lz4` come from the BL/AP
tars; the 0-byte `abl.img` and the broken `AP.tar` symlink are leftovers. All can go.

## Kernel source tree (1.5 GB)

Public repo; local `HEAD` equals the remote `HEAD` (`7cd7ee2`). The 13 locally
modified netfilter files are **not** upstream — `docs/kernel-z3q-local.patch` is
saved here (verified with `git apply --check --reverse` against the local tree):

```sh
git clone https://github.com/savox-326/G988U_android13_kernel.git kernel-z3q
cd kernel-z3q
git apply ../ghostlock-z3q/docs/kernel-z3q-local.patch
```

The patch replaces Samsung's stripped netfilter headers / files with vanilla 4.19
versions, as required by the build fixes in `docs/PORTING.md` §3.

## vmlinux (55 MB)

Derived entirely from `firmware/boot.img`:

```sh
pip3 install vmlinux-to-elf
vmlinux-to-elf firmware/boot.img out/vmlinux
strings out/vmlinux | grep 'Linux version'
# Linux version 4.19.113-27095354 ... KST 2025
```

## Compiled experiment binaries (8.6 MB + ~90 KB)

Sources are now in `tools/`. The three host commands were re-run on 2026-12-03 and
produce binaries of the same size as the originals; the NDK commands are inferred
from the binaries' compiler metadata (no NDK installed locally, so not re-run):

```sh
# on-device aarch64 static oracle
$NDK/toolchains/llvm/prebuilt/darwin_arm64/bin/aarch64-linux-android33-clang \
  -O2 -static -pthread -o futex_probe tools/futex_probe.c
$NDK/toolchains/llvm/prebuilt/darwin_arm64/bin/aarch64-linux-android33-clang \
  -O2 -c -o hash_test.o tools/hash_test.c

# host (macOS arm64) analysis tools
clang -O2 -o ks_repro tools/ks_repro.c
clang -O2 -o ks_shift_scan tools/ks_shift_scan.c
clang -O2 -I tools -o hash_vec tools/hash_vec.c
```

## Small files already moved into this repo

- `docs/s20u_kernel.config` — exact device config. Can also be re-read from a live
  device with `adb shell zcat /proc/config.gz > s20u_kernel.config`.
- `docs/pahole-dump/` — struct layouts from the pahole build, with the generating
  script. Can be regenerated from a built `vmlinux` with `pahole -C <struct>`.
- `tools/fill_target.py` — earlier pahole-driven draft, superseded by
  `tools/fill_target_real.py`. Kept for provenance only.
- `tools/hash_test.c`, `tools/hash_test_upstream.h`, `tools/hash_vec.c` — jhash
  conformance scaffolding used by the KernelSnitch negative result.

## Delete checklist

Once this repo is pushed, the following local paths are redundant and can be
removed: the firmware zip and every extracted image except `boot.img`, `kernel-z3q/`,
`out/vmlinux`, the three public upstream repos, `bin/samloader`, the compiled
binaries and `.o` files, `pahole-dump/` + `pahole-dump.tgz`, root-level copies of
`tools/*`, `targets/z3q-4.19.113/target.h` (an outdated VA48 draft), the root
`s20u_kernel.config`, and `m93p/`.

Keep `ghostlock-z3q/` and `firmware/boot.img`.
