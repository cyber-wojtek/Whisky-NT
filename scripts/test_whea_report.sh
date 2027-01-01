#!/bin/bash
set -euo pipefail
cd /home/codex/whisky-ordered-current
mode=$1
kind=$2
fixture=whea_report_semantic_test.sys
case "$kind" in
 high-*) fixture=whea_high_semantic_test.sys ;;
 ready) fixture=whea_ready_semantic_test.sys ;;
esac
k=$PWD/windows/System32
test ! -e /sys/module/whisky_ntmm
sha256sum whisky_ntmm.ko driver_graph_test PSHED.DLL "$fixture" "$k/ntoskrnl.exe"
echo "whisky-report $mode $kind start" >/dev/kmsg
insmod ./whisky_ntmm.ko gs_mode="$mode" ibt_mode=legacy_bitmap
instance="/sys/kernel/tracing/instances/whisky-report-$$"
mkdir "$instance"
cleanup(){
 echo 0 >"$instance/tracing_on"
 echo 0 >"$instance/events/whisky_ntmm/whisky_etw/enable"
 rmdir "$instance"
 timeout 15 bash -c 'until [[ $(cat /sys/module/whisky_ntmm/refcnt) == 0 ]];do sleep .1;done'
 echo refcnt=0
 rmmod whisky_ntmm
 test ! -e /sys/module/whisky_ntmm && test ! -e /dev/whisky_ntmm
 echo "mode=$mode clean_unload=1"
}
trap cleanup EXIT
if [[ "$kind" == ready ]];then
 echo 1 >"$instance/events/whisky_ntmm/whisky_etw/enable"
 echo 1 >"$instance/tracing_on"
 echo 1 >/sys/module/whisky_ntmm/parameters/whea_observer
fi
env WHISKY_STANDALONE_PSHED=./PSHED.DLL WHISKY_STANDALONE_PE=1 WHISKY_STANDALONE_HAL=1 timeout -k 3 30 ./driver_graph_test "$k/ntoskrnl.exe" "$k/hal.dll" "$k/drivers/wmilib.sys" "./$fixture" "$PWD/windows" &
runner=$!
if [[ "$kind" != *pending && "$kind" != ready ]];then
 for n in {1..160};do
  if dmesg |awk '/whisky-report .* start/{f=0} /W090 queued=32/{f=1} END{exit !f}';then
   echo 1 >"$instance/events/whisky_ntmm/whisky_etw/enable"
   echo 1 >"$instance/tracing_on"
   echo 1 >/sys/module/whisky_ntmm/parameters/whea_observer
   echo observer=1
   break
  fi
  kill -0 "$runner" 2>/dev/null || break
  sleep .01
 done
fi
rc=0
wait "$runner" || rc=$?
echo "runner=$rc"
grep 'whisky_etw:' "$instance/trace" || :
exit "$rc"
