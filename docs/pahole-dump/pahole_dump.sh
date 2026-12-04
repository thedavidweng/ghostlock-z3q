#!/bin/sh
# Wait for the kernel build to finish, then dump all structs needed by target.h.
cd ~/s20u/out
while pgrep -f "make.*vmlinux" > /dev/null; do sleep 20; done
L=$(ls -t ~/s20u/build*.log 2>/dev/null | head -1)
if [ ! -f vmlinux ]; then
  echo "BUILD FAILED ($L)" > ~/s20u/pahole_status.txt
  grep -iE "error:" "$L" | head -5 >> ~/s20u/pahole_status.txt
  grep -E "Error [12]" "$L" | head -3 >> ~/s20u/pahole_status.txt
  exit 1
fi
mkdir -p ~/s20u/pahole
for s in task_struct mm_struct cred pipe_inode_info rt_mutex_waiter configfs_buffer file_operations page seccomp thread_info ctl_table mutex wait_queue_head_t signal_struct; do
  pahole -C "$s" vmlinux > ~/s20u/pahole/"$s".txt 2>&1
done
pahole --sizes vmlinux 2>/dev/null | grep -E "task_struct|mm_struct|cred|pipe_inode_info|rt_mutex_waiter|configfs_buffer|page|seccomp|thread_info|file_operations" > ~/s20u/pahole/sizes.txt
echo OK > ~/s20u/pahole_status.txt
