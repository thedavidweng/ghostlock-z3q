#!/system/bin/sh
# usage: tb_cfu.sh <ZLOCK> <ZP> <ZC> <ZTASK> <OFF>
ZL=$1; ZP=$2; ZC=$3; ZT=$4; OFF=$5
T=/sys/kernel/tracing
cd $T || exit 1
echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null
[ -e events/kprobes/enable ] && echo 0 > events/kprobes/enable 2>/dev/null
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.8
echo > kprobe_events || { echo clear_failed; exit 1; }
echo 'p:rmw remove_waiter lock=%x0 waiter=%x1 node=+0(%x1):u64' > kprobe_events
echo 'p:cfu __arch_copy_from_user dst=%x0 src=%x1 n=%x2' >> kprobe_events
echo 'n == 264' > events/kprobes/cfu/filter
cat kprobe_events
echo 1 > events/kprobes/rmw/enable
echo 1 > events/kprobes/cfu/enable
echo 1 > tracing_on
echo > trace
cd /data/local/tmp
nohup env GHOSTLOCK_NOKALLSYMS=1 GHOSTLOCK_SLIDE_ONLY=1 GHOSTLOCK_NOFIRE=1 \
    GHOSTLOCK_SLIDE=1000 GHOSTLOCK_OFF=$OFF GHOSTLOCK_PAYLOAD=1 \
    GHOSTLOCK_LOCK=$ZL GHOSTLOCK_P=$ZP GHOSTLOCK_C=$ZC GHOSTLOCK_TASK=$ZT \
    LD_PRELOAD=/data/local/tmp/preload.so /system/bin/id \
    </dev/null >/dev/null 2>&1 &
sleep 2.5
echo 0 > tracing_on 2>/dev/null
sleep 0.2
grep 'rmw:' $T/trace | grep ' id-' | tail -1
grep 'cfu:' $T/trace | grep ' id-' | tail -4
