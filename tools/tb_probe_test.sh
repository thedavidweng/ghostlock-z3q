#!/system/bin/sh
T=/sys/kernel/tracing
cd $T || exit 1
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.6
echo > kprobe_events; echo "clear=$?"
echo 'p:erb rb_erase_cached node=%x0' > kprobe_events; echo "erb1=$?"
cat kprobe_events
echo 'p:erb2 rb_erase_cached node=%x0 pc=+0(%x0):u64' >> kprobe_events; echo "erb2=$?"
cat kprobe_events
echo 'p:erb3 rt_mutex_adjust_prio_chain node=+0(%x0):u64' >> kprobe_events; echo "erb3=$?"
cat kprobe_events
