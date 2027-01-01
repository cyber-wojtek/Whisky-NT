"""Isolated guest only: retain a child's EPROCESS through actual process exit."""
from pathlib import Path
import os
import select
import subprocess as sp
import sys
import time

mode = sys.argv[1]
case = sys.argv[2] if len(sys.argv) > 2 else 'lifetime'
assert mode in ('native', 'translated')
assert case in ('lifetime', 'concurrent')
assert Path('/sys/module/whisky_ntmm/parameters/gs_mode').read_text().strip() == mode
assert Path('/sys/module/whisky_ntmm/parameters/ibt_mode').read_text().strip() == 'legacy_bitmap'
tag = 'whisky-quota ' + mode + ' start'
fixture = 'alpc_quota_' + ('concurrent_test.sys' if case == 'concurrent' else 'semantic_test.sys')
Path('/dev/kmsg').write_text(tag)
print(sp.check_output(['sha256sum', 'whisky_ntmm.ko', 'driver_graph_test',
                      'registry_snapshot_writer', fixture,
                      'windows/System32/ntoskrnl.exe'], text=True), flush=True)
k = Path('windows/System32')
server = sp.Popen(['./driver_graph_test', k/'ntoskrnl.exe', k/'hal.dll',
                   k/'drivers/wmilib.sys', './' + fixture,
                   str(Path('windows').resolve())],
                  env=dict(os.environ, WHISKY_STANDALONE_PE='1', WHISKY_STANDALONE_HAL='1'))
clients = []


def wait_for(marker):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        log = sp.check_output(['dmesg'], text=True).rsplit(tag, 1)[-1]
        if marker in log:
            return log
        if server.poll() is not None:
            break
        time.sleep(.02)
    raise RuntimeError('missing ' + marker)


try:
    wait_for('W131 concurrent ready' if case == 'concurrent' else 'W131 ready references=')
    for _ in range(4 if case == 'concurrent' else 1):
        clients.append(sp.Popen(['./registry_snapshot_writer', 'system.whr2', '1', '0'],
                                stdin=sp.PIPE, stdout=sp.PIPE, text=True))
    if case == 'concurrent':
        wait_for('W131 concurrent held usage=6800 peak=6800 processes=4 rounds=128')
        wait_for('W131 concurrent retire usage=3400 cache=d00 children=4')
    else:
        log = wait_for('W131 child retained id=')
        assert 'cache=340 status=00000000' in log
    for client in clients:
        available, _, _ = select.select([client.stdout], [], [], 5)
        assert available and client.stdout.readline().strip() == 'ready'
        assert client.poll() is None
        client.kill()
        assert client.wait(timeout=5) == -9
        print(f'client pid={client.pid} registered=1 actual_exit=-9', flush=True)
    if case == 'concurrent':
        wait_for('W131 concurrent exited retained=4 usage=0 processes=baseline')
    else:
        wait_for('W131 exited retained cache=0 usage=340')
        wait_for('W131 late return cache=340 usage=340')
        wait_for('W131 retained callback thread System process=4 valid=1')
    assert server.wait(timeout=15) == 0
    print('shared quota, retired process count and retained body reference verified', flush=True)
finally:
    for client in clients:
        if client.poll() is None:
            client.kill()
            client.wait(timeout=5)
        client.stdin.close()
        client.stdout.close()
    if server.poll() is None:
        server.wait(timeout=25)
