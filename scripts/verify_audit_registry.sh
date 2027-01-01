#!/bin/bash
set -euo pipefail
cd /home/codex/whisky-ordered-current
mode=$1
test ! -e /sys/module/whisky_ntmm
k=$PWD/windows/System32
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
python3 - "$dir" <<'PY'
from pathlib import Path
import struct,sys
path=Path(sys.argv[1])
base=r'\Registry\Machine\System'
key=base+r'\CurrentControlSet\Control\Lsa'
other=key+'Other'
dword=lambda n:struct.pack('<I',n)
def record(key,name,t,data):
 k=key.encode('utf-16le');n=name.encode('utf-16le')
 return struct.pack('<IIII',len(k),len(n),t,len(data))+k+n+data
def crash(n,k=key,t=4):
 return record(k,'crashonauditfail',t,dword(n))
def bounds(mx,mn,k=key,t=3):
 return record(k,'BOUNDS',t,dword(mx)+dword(mn))
def save(name,*rows):
 (path/name).write_bytes(b'WHR2'+dword(len(rows))+dword(0)+b''.join(rows))
first=base+r'\ControlSet001\Control\Lsa'
second=base+r'\ControlSet002\Control\Lsa'
save('before_select',crash(1,second),bounds(80,48,second))
save('preload',crash(1,second),bounds(80,48,second),
     record(base+r'\Select','Current',4,dword(1)))
save('switch',record(base+r'\Select','Current',4,dword(2)))
save('inactive',crash(2,first),bounds(90,50,first))
save('restore',record(base+r'\Select','Current',4,dword(1)))
save('empty',record(base+r'\Select','Current',4,dword(3)))
save('select',record(base+r'\Select','Current',4,dword(1)),crash(1,other),bounds(64,32,other))
save('on',crash(1),bounds(48,32))
save('outside',crash(2,other),bounds(64,32,other))
save('invalid',crash(3),bounds(47,32))
save('badtype',crash(1,t=3),bounds(64,32,t=4))
save('badlength',record(key,'CrashOnAuditFail',4,b'\1'),record(key,'Bounds',3,dword(32)))
save('off',crash(2),bounds(32,16))
save('zero',crash(0),bounds(15,0xffffffff))
save('rejected',record(base+r'\Select','Current',4,dword(1000)))
# Each failing image has a valid prefix. The first changes both active
# settings, creates a new numbered set and redirects the link twice.
def metadata(path,stamp):
 k=path.encode('utf-16le')
 return struct.pack('<IQ',len(k),stamp)+k
(path/'seed').write_bytes(b'WHR2'+dword(0)+dword(1)+metadata(first,132456789012345678))
prefix=[crash(1),bounds(120,70),record(key,'WhiskyTransient',4,dword(777)),crash(1,base+r'\ControlSet004\Control\Lsa'),
        bounds(110,60,base+r'\ControlSet004\Control\Lsa'),
        record(base+r'\Select','Current',4,dword(4))]
save('late_select',*prefix,record(base+r'\Select','Current',4,dword(1000)))
(path/'late_metadata').write_bytes(b'WHR2'+dword(len(prefix))+dword(2)+
                                   b''.join(prefix)+metadata(first,999)+dword(12)+dword(7))
save('fourth',record(base+r'\Select','Current',4,dword(4)))
for label,blob in {
 'magic':b'FAIL',
 'header':b'WHR2'+dword(1),
 'value':b'WHR2'+dword(1)+dword(0)+dword(8),
 'metadata':b'WHR2'+dword(0)+dword(1)+dword(8),
 'body':b'WHR2'+dword(1)+dword(0)+dword(8)+dword(2)+dword(4)+dword(4)+b'xx',
 'tail':b'WHR2'+dword(0)+dword(0)+b'x',
}.items():
 (path/label).write_bytes(blob)
PY
sha256sum whisky_ntmm.ko registry_snapshot_semantic_test.sys audit_parameter_semantic_test.sys driver_graph_test "$dir"/*
echo "whisky-reg-policy $mode start" >/dev/kmsg
insmod ./whisky_ntmm.ko gs_mode="$mode" ibt_mode=legacy_bitmap
result=0
check_state(){
 local state
 state=$(cat /sys/module/whisky_ntmm/parameters/audit_settings)
 echo "$mode $1 $state"
 if [[ $state != "crash_on_fail=$2 maximum=$3 minimum=$4" ]]; then result=1;fi
}
stage_case(){
 if ! env WHISKY_STANDALONE_PE=1 WHISKY_STANDALONE_HAL=1 timeout -k 3 30 ./driver_graph_test "$k/ntoskrnl.exe" "$k/hal.dll" "$k/drivers/wmilib.sys" ./audit_parameter_semantic_test.sys "$PWD/windows" "$dir/$1"; then result=1;fi
 check_state "$@"
}
check_state initial 0 12288 8192
# Start a driver before the first Select record. PCI creates its Enum
# subtree here. The subsequent snapshot must still publish its link.
stage_case before_select 0 12288 8192
for rejected in magic header value metadata body tail rejected; do
 rc=0
 env WHISKY_STANDALONE_PE=1 WHISKY_STANDALONE_HAL=1 timeout -k 3 30 ./driver_graph_test "$k/ntoskrnl.exe" "$k/hal.dll" "$k/drivers/wmilib.sys" ./audit_parameter_semantic_test.sys "$PWD/windows" "$dir/$rejected" >"$dir/error.log" 2>&1 || rc=$?
 cat "$dir/error.log"
 if [[ $rc != 1 ]] || ! grep -qx 'Registry import failed, provider cleanup complete' "$dir/error.log"; then
  result=1
 fi
 check_state "$rejected" 0 12288 8192
done
stage_case preload 0 12288 8192
stage_case select 0 12288 8192
stage_case on 1 48 32
stage_case outside 1 48 32
stage_case invalid 1 48 32
stage_case badtype 0 48 32
stage_case on 1 48 32
stage_case badlength 0 48 32
stage_case on 1 48 32
stage_case off 0 32 16
stage_case zero 0 32 16
stage_case switch 1 80 48
stage_case inactive 1 80 48
stage_case empty 0 80 48
stage_case restore 0 90 50
stage_case switch 1 80 48
# Select a populated branch, then ensure failure preserves its values
# and that switching to the transient branch cannot reveal leaked data.
stage_case restore 0 90 50
stage_case seed 0 90 50
for rejected in late_select late_metadata; do
 echo "whisky-snapshot $mode $rejected start" >/dev/kmsg
 rc=0
 env WHISKY_STANDALONE_PE=1 WHISKY_STANDALONE_HAL=1 timeout -k 3 30 ./driver_graph_test "$k/ntoskrnl.exe" "$k/hal.dll" "$k/drivers/wmilib.sys" ./audit_parameter_semantic_test.sys "$PWD/windows" "$dir/$rejected" >"$dir/error.log" 2>&1 || rc=$?
 cat "$dir/error.log"
 if [[ $rc != 1 ]] || ! grep -qx 'Registry import failed, provider cleanup complete' "$dir/error.log"; then
  result=1
 fi
 check_state "$rejected" 0 90 50
 echo "whisky-snapshot $mode $rejected retry" >/dev/kmsg
 if ! env WHISKY_STANDALONE_PE=1 WHISKY_STANDALONE_HAL=1 timeout -k 3 30 ./driver_graph_test "$k/ntoskrnl.exe" "$k/hal.dll" "$k/drivers/wmilib.sys" ./registry_snapshot_semantic_test.sys "$PWD/windows"; then
  result=1
 fi
 echo "whisky-snapshot $mode $rejected probed" >/dev/kmsg
 stage_case fourth 0 90 50
 stage_case restore 0 90 50
 echo "whisky-snapshot $mode $rejected complete" >/dev/kmsg
done
timeout 15 bash -c 'until [[ $(cat /sys/module/whisky_ntmm/refcnt) == 0 ]]; do sleep .1; done'
echo refcnt=0
rmmod whisky_ntmm
test ! -e /sys/module/whisky_ntmm && test ! -e /dev/whisky_ntmm
echo "mode=$mode clean_unload=1 result=$result"
exit "$result"
