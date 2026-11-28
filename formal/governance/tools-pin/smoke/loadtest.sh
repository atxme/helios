#!/usr/bin/env bash
# Two simultaneous heavy runs at the nominal ceiling, sampled on the cgroup.
# usage: loadtest.sh [duration_s]   (default 180); needs $A/work with Load.tla, Load.cfg, load.spthy
set -u
D=${1:-180}
A=$HOME/.cache/helios-formal/tools-pin; L=$A/logs; cd $A/work
CG=/sys/fs/cgroup
{ echo "# before"; for f in memory.current memory.peak memory.events; do echo "$f: $(tr '\n' ' ' < $CG/$f)"; done; } > $L/load-before.txt
timeout $D tlc -workers 8 -deadlock -metadir $A/work/meta-load -config Load.cfg Load.tla > $L/load-tlc.log 2>&1 &
timeout $D tamarin-prover --prove load.spthy +RTS -M8G -N8 -RTS > $L/load-tamarin.log 2>&1 &
echo "t_s memory.current_bytes tlc_rss_kib tamarin_rss_kib" > $L/load-samples.txt
t=0
while [ $t -le $((D+5)) ]; do
  cur=$(cat $CG/memory.current)
  tl=$(ps -o rss= -C java | sort -n | tail -1); ta=$(ps -o rss= -C tamarin-prover | sort -n | tail -1)
  echo "$t $cur ${tl:-0} ${ta:-0}" >> $L/load-samples.txt
  sleep 2; t=$((t+2))
done
wait
{ echo "# after"; for f in memory.current memory.peak memory.events; do echo "$f: $(tr '\n' ' ' < $CG/$f)"; done; } > $L/load-after.txt
cat $L/load-before.txt $L/load-after.txt
sort -k2 -n $L/load-samples.txt | tail -1
