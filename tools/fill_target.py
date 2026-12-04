#!/usr/bin/env python3
"""Fill the pahole-derived [B] offsets into the z3q target.h.

Values come from pahole on the m93p build of the z3q source with the
exact device .config (see docs/PORTING.md). Every replacement below is
(old_placeholder_from_K40, new_z3q_actual); a miss or a double hit is an
error so the script cannot silently corrupt the header.
"""
import sys

path = sys.argv[1]
src = open(path).read()

repl = [
    # mm_struct
    ("/* TODO_PAHOLE: MM_STRUCT_SZ from pahole (oplus was 0x340) */",
     "#define MM_STRUCT_SZ 0x3c8                              /* [B] pahole: 968 bytes */"),
    ("#define MM_OWNER_OFF 0x310", "#define MM_OWNER_OFF 0x378"),
    # task_struct
    ("#define FAKE_TASK_USAGE_OFF 0x68", "#define FAKE_TASK_USAGE_OFF 0x60"),
    ("#define FAKE_TASK_PRIO_OFF 0xac", "#define FAKE_TASK_PRIO_OFF 0xa4"),
    ("#define FAKE_TASK_NORMAL_PRIO_OFF 0xb4", "#define FAKE_TASK_NORMAL_PRIO_OFF 0xac"),
    ("#define FAKE_TASK_TASK_GROUP_OFF 0x3c8", "#define FAKE_TASK_TASK_GROUP_OFF 0x398"),
    ("#define FAKE_TASK_PI_LOCK_OFF 0x8b4", "#define FAKE_TASK_PI_LOCK_OFF 0x888"),
    ("#define FAKE_TASK_PI_WAITERS_OFF 0x8c0", "#define FAKE_TASK_PI_WAITERS_OFF 0x8a0"),
    ("#define FAKE_TASK_PI_TOP_TASK_OFF 0x8d0", "#define FAKE_TASK_PI_TOP_TASK_OFF 0x8b0"),
    ("#define FAKE_TASK_PI_BLOCKED_ON_OFF 0x8d8", "#define FAKE_TASK_PI_BLOCKED_ON_OFF 0x8b8"),
    ("#define TASK_PI_LOCK_OFF 0x8b4", "#define TASK_PI_LOCK_OFF 0x888"),
    ("#define TASK_PI_WAITERS_OFF 0x8c0", "#define TASK_PI_WAITERS_OFF 0x8a0"),
    ("#define TASK_PI_TOP_TASK_OFF 0x8d0", "#define TASK_PI_TOP_TASK_OFF 0x8b0"),
    ("#define TASK_PI_BLOCKED_ON_OFF 0x8d8", "#define TASK_PI_BLOCKED_ON_OFF 0x8b8"),
    ("#define TASK_PID_OFF 0x638", "#define TASK_PID_OFF 0x600"),
    ("#define TASK_TGID_OFF 0x63c", "#define TASK_TGID_OFF 0x604"),
    ("#define TASK_REAL_PARENT_OFF 0x648", "#define TASK_REAL_PARENT_OFF 0x610"),
    ("#define TASK_ATOMIC_FLAGS_OFF 0x600", "#define TASK_ATOMIC_FLAGS_OFF 0x5c8"),
    ("#define TASK_REAL_CRED_OFF 0x7e0", "#define TASK_REAL_CRED_OFF 0x7b0"),
    ("#define TASK_CRED_OFF 0x7e8", "#define TASK_CRED_OFF 0x7b8"),
    ("#define TASK_COMM_OFF 0x7f0", "#define TASK_COMM_OFF 0x7c0"),
    ("#define TASK_TASKS_OFF 0x538", "#define TASK_TASKS_OFF 0x500"),
    ("#define TASK_THREAD_GROUP_OFF 0x6e8", "#define TASK_THREAD_GROUP_OFF 0x6b0"),
    ("#define TASK_SECCOMP_OFF 0x890", "#define TASK_SECCOMP_OFF 0x860"),
    # configfs_buffer (z3q mutex is 0x20 larger than oplus)
    ("#define CFG_NEEDS_READ_FILL_OFF 64", "#define CFG_NEEDS_READ_FILL_OFF 96"),
    ("#define CFG_BIN_BUFFER_OFF 72", "#define CFG_BIN_BUFFER_OFF 104"),
    ("#define CFG_BIN_BUFFER_SIZE_OFF 80", "#define CFG_BIN_BUFFER_SIZE_OFF 112"),
    ("#define CFG_CB_MAX_SIZE_OFF 84", "#define CFG_CB_MAX_SIZE_OFF 116"),
    # pipe_inode_info (z3q legacy layout, mutex+wait are 0x28 larger than oplus)
    ("#define PIPE_INODE_INFO_STRUCT_SIZE 0x88", "#define PIPE_INODE_INFO_STRUCT_SIZE 0xb0"),
    ("#define PIPE_INODE_INFO_SIZE 0x88", "#define PIPE_INODE_INFO_SIZE 0xb0"),
    ("#define PIPE_NRBUFS_OFF 0x38", "#define PIPE_NRBUFS_OFF 0x60"),
    ("#define PIPE_CURBUF_OFF 0x3c", "#define PIPE_CURBUF_OFF 0x64"),
    ("#define PIPE_BUFFERS_OFF 0x40", "#define PIPE_BUFFERS_OFF 0x68"),
    ("#define PIPE_READERS_OFF 0x44", "#define PIPE_READERS_OFF 0x6c"),
    ("#define PIPE_WRITERS_OFF 0x48", "#define PIPE_WRITERS_OFF 0x70"),
    ("#define PIPE_FILES_OFF 0x4c", "#define PIPE_FILES_OFF 0x74"),
    ("#define PIPE_TMP_PAGE_OFF 0x60", "#define PIPE_TMP_PAGE_OFF 0x88"),
    ("#define PIPE_BUFS_OFF 0x78", "#define PIPE_BUFS_OFF 0xa0"),
    ("#define PIPE_USER_OFF 0x80", "#define PIPE_USER_OFF 0xa8"),
]

for old, new in repl:
    n = src.count(old)
    if n != 1:
        print(f"FATAL: pattern {old!r} matched {n} times")
        sys.exit(1)
    src = src.replace(old, new)

open(path, "w").write(src)
print(f"OK: {len(repl)} offsets filled into {path}")
