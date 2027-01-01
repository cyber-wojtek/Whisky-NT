"""Isolated guest: actual quota allocation owner exit and foreign free."""
from pathlib import Path
import os,select,subprocess as sp,sys,time
mode,case=sys.argv[1:3]
assert mode in ('native','translated') and case in ('lifetime','concurrent','cleanup')
assert Path('/sys/module/whisky_ntmm/parameters/gs_mode').read_text().strip()==mode
assert Path('/sys/module/whisky_ntmm/parameters/ibt_mode').read_text().strip()=='legacy_bitmap'
fixture='pool_quota_ownership_'+{'lifetime':'semantic_test','concurrent':'concurrent_test','cleanup':'cleanup_test'}[case]+'.sys'
print(sp.check_output(['sha256sum','whisky_ntmm.ko','driver_graph_test','registry_snapshot_writer',fixture,'windows/System32/ntoskrnl.exe'],text=True),flush=True)
tag='whisky-quota-owner '+mode+' '+case+' start';Path('/dev/kmsg').write_text(tag)
k=Path('windows/System32')
server=sp.Popen(['./driver_graph_test',k/'ntoskrnl.exe',k/'hal.dll',k/'drivers/wmilib.sys','./'+fixture,str(Path('windows').resolve())],env=dict(os.environ,WHISKY_STANDALONE_PE='1',WHISKY_STANDALONE_HAL='1'))
clients=[]
def wait_for(marker):
 deadline=time.monotonic()+25
 while time.monotonic()<deadline:
  log=sp.check_output(['dmesg'],text=True).rsplit(tag,1)[-1]
  if marker in log:return log
  if server.poll() is not None:break
  time.sleep(.02)
 raise RuntimeError('missing '+marker)
try:
 number=4 if case=='concurrent' else 1
 wait_for('W134 ready children='+str(number))
 for _ in range(number):clients.append(sp.Popen(['./registry_snapshot_writer','system.whr2','1','0'],stdin=sp.PIPE,stdout=sp.PIPE,text=True))
 wait_for('W134 held children='+str(number))
 for client in clients:
  available,_,_=select.select([client.stdout],[],[],5)
  assert available and client.stdout.readline().strip()=='ready' and client.poll() is None
  client.kill();assert client.wait(timeout=5)==-9
  print(f'client pid={client.pid} registered=1 actual_exit=-9',flush=True)
 wait_for('W134 exited children='+str(number)+' charges=retained processes=baseline')
 wait_for('W134 cleanup status=00000000 pool_only_owners=' if case=='cleanup' else 'W134 complete status=00000000')
 assert server.wait(timeout=20)==0
 print('quota allocation owner exit and '+('final cleanup pending' if case=='cleanup' else 'foreign free verified'),flush=True)
finally:
 for client in clients:
  if client.poll() is None:client.kill();client.wait(timeout=5)
  client.stdin.close();client.stdout.close()
 if server.poll() is None:server.wait(timeout=25)
