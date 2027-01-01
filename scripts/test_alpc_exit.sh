#!/bin/bash
set -euo pipefail
cd /home/codex/whisky-ordered-current
mode=$1
test ! -d /sys/module/whisky_ntmm
echo "whisky-client $mode start" >/dev/kmsg
insmod ./whisky_ntmm.ko gs_mode="$mode" ibt_mode=legacy_bitmap
rc=0
timeout -k 5 55 python3 test_alpc_exit.py "$mode" || rc=$?
echo "runner=$rc"
timeout 20 bash -c 'until [[ $(cat /sys/module/whisky_ntmm/refcnt) == 0 ]];do sleep .1;done'
echo refcnt=0
rmmod whisky_ntmm
test ! -e /sys/module/whisky_ntmm && test ! -e /dev/whisky_ntmm
echo "mode=$mode clean_unload=1"
exit "$rc"
