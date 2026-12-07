#!/system/bin/sh
# usage: tb_dump.sh '<fetchargs>'   e.g. "a=do_ip_setsockopt:u64 b=do_ip_setsockopt+8:u64"
ARGS="$1"
T=/sys/kernel/tracing
cd $T || exit 1
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
[ -e events/kprobes/enable ] && echo 0 > events/kprobes/enable 2>/dev/null
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.8
echo > kprobe_events
echo "p:dmp __arm64_sys_getuid $ARGS" > kprobe_events || { echo "create failed"; exit 1; }
echo 1 > events/kprobes/dmp/enable
echo 1 > tracing_on
echo > trace
/data/local/tmp/trig
sleep 0.3
grep -m1 'dmp:' trace
