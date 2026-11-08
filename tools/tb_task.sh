#!/system/bin/sh
T=/sys/kernel/tracing
cd $T || exit 1
[ -e events/kprobes/enable ] && echo 0 > events/kprobes/enable 2>/dev/null
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.8
echo > kprobe_events || exit 1
echo 'p:fts finish_task_switch t=%x0' > kprobe_events || exit 1
echo 1 > events/kprobes/fts/enable
echo 1 > tracing_on
echo > trace
sleep 1
grep -m1 'fts:' trace
