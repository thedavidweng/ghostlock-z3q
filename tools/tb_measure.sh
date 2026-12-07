#!/system/bin/sh
# usage: tb_measure.sh <ZLOCK> <ZP> <ZC> <ZTASK> <OFF>
ZL=$1; ZP=$2; ZC=$3; ZT=$4; OFF=$5
T=/sys/kernel/tracing
cd $T || exit 1
echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null
[ -e events/kprobes/enable ] && echo 0 > events/kprobes/enable 2>/dev/null
for d in events/kprobes/*; do [ -d "$d" ] && echo 0 > "$d/enable" 2>/dev/null; done
sleep 0.8
echo > kprobe_events || { echo clear_failed; exit 1; }
echo 'p:rmw remove_waiter lock=%x0 waiter=%x1 node=+0(%x1):u64' > kprobe_events
echo 1 > events/kprobes/rmw/enable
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
LINE=$(grep 'rmw:' $T/trace | grep ' id-' | tail -1)
echo "RMW=$LINE"
W=$(printf '%s' "$LINE" | sed -E 's/.*waiter=(0x[0-9a-f]+).*/\1/')
echo "W=$W"
case "$W" in 0x*) ;; *) echo no_waiter; exit 1;; esac
ARGS=$(python3 -c "
w=int('$W',16)
print(' '.join([f'q{i}=@0x{w+8*i:x}:u64' for i in range(10)]))" 2>/dev/null)
if [ -z "$ARGS" ]; then
  # no python on device: build args with shell arithmetic on the low part
  echo "no python"
  exit 1
fi
cd $T
echo > kprobe_events
echo "p:rd __arm64_sys_getuid $ARGS" > kprobe_events || { echo add_rd_failed; exit 1; }
echo 1 > events/kprobes/rd/enable
echo 1 > tracing_on
echo > trace
/data/local/tmp/trig
sleep 0.3
echo 0 > tracing_on
echo "=== waiter memory ==="
grep rd: $T/trace | head -1
