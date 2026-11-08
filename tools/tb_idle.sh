#!/system/bin/sh
T=/sys/kernel/tracing
cd $T || exit 1
for d in events/kprobes/*; do
  [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null
done
sleep 0.6
echo > kprobe_events || { echo "clear failed"; exit 1; }
echo 'p:fts finish_task_switch t=%x0' > kprobe_events || { echo "add failed"; exit 1; }
echo 1 > events/kprobes/fts/enable
echo 1 > tracing_on
echo > trace
sleep 0.8
grep -m1 'fts:' trace
