#!/system/bin/sh
T=/sys/kernel/tracing
cd $T || exit 1
[ -e events/kprobes/enable ] && echo 0 > events/kprobes/enable 2>/dev/null
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 1
for i in 1 2 3 4; do
  echo > kprobe_events 2>/dev/null && break
  sleep 0.6
done
echo 'p:fts finish_task_switch t=%x0' > kprobe_events || { echo add_fts_failed; exit 1; }
echo 1 > events/kprobes/fts/enable
echo 1 > tracing_on
echo > trace
sleep 1.2
grep -m1 'fts:' trace
