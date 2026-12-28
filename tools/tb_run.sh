#!/system/bin/sh
# usage: tb_run.sh <ZERO> <LOCK> <SCR> <IDLE>
ZERO=$1; LOCK=$2; SCR=$3; IDLE=$4
T=/sys/kernel/tracing
cd $T || exit 1
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.6
echo > kprobe_events || { echo "clear failed"; exit 1; }
echo 'p:rmw remove_waiter lock=%x0 waiter=%x1 node=+0(%x1):u64' > kprobe_events
echo 'p:apc rt_mutex_adjust_prio_chain task=%x0 orig=%x2 next=%x3' >> kprobe_events
echo 'p:erb rb_erase_cached node=%x0 pc=+0(%x0):u64' >> kprobe_events
cat kprobe_events
echo 1 > events/kprobes/rmw/enable
echo 1 > events/kprobes/apc/enable
echo 1 > events/kprobes/erb/enable 2>/dev/null
echo 1 > tracing_on
echo > trace
cd /data/local/tmp
env GHOSTLOCK_NOKALLSYMS=1 GHOSTLOCK_SLIDE_ONLY=1 GHOSTLOCK_SLIDE=1000 \
    GHOSTLOCK_PAYLOAD=1 GHOSTLOCK_LOCK=$LOCK GHOSTLOCK_P=$ZERO \
    GHOSTLOCK_C=$SCR GHOSTLOCK_TASK=$IDLE \
    LD_PRELOAD=/data/local/tmp/preload.so timeout -s KILL 6 /system/bin/id \
    </dev/null >/dev/null 2>&1
sleep 0.6
echo "=== trace ==="
grep -E 'rmw:|apc:|erb:' $T/trace | tail -30
echo "=== reads (v=SCR z=ZERO) ==="
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.5
echo > kprobe_events
echo "p:scr __arm64_sys_getuid v=@$SCR:u64 z=@$ZERO:u64" > kprobe_events
echo 1 > events/kprobes/scr/enable
echo > trace
/data/local/tmp/trig
sleep 0.3
grep scr: $T/trace | head -2
