"""Isolated guest: direct quota APIs and return after actual process death."""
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
tag = 'whisky-pool-quota ' + mode + ' start'
fixture = 'pool_quota_' + ('concurrent_test.sys' if case == 'concurrent' else 'semantic_test.sys')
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
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        log = sp.check_output(['dmesg'], text=True).rsplit(tag, 1)[-1]
        if marker in log:
            return log
        if server.poll() is not None:
            break
        time.sleep(.02)
    raise RuntimeError('missing ' + marker)


try:
    wait_for('W132 concurrent ready' if case == 'concurrent' else 'W132 child ready references=')
    for _ in range(4 if case == 'concurrent' else 1):
        clients.append(sp.Popen(['./registry_snapshot_writer', 'system.whr2', '1', '0'],
                                stdin=sp.PIPE, stdout=sp.PIPE, text=True))
    if case == 'concurrent':
        wait_for('W132 concurrent held nonpaged=1020 paged=80c peaks=exact cache=0')
    else:
        log = wait_for('W132 child charged id=')
        assert 'usage=123 status=00000000' in log
    for client in clients:
        available, _, _ = select.select([client.stdout], [], [], 5)
        assert available and client.stdout.readline().strip() == 'ready'
        assert client.poll() is None
        client.kill()
        assert client.wait(timeout=5) == -9
        print(f'client pid={client.pid} registered=1 actual_exit=-9', flush=True)
    if case == 'concurrent':
        wait_for('W132 concurrent exited retained=4 nonpaged=1020 paged=80c processes=baseline')
        wait_for('W132 concurrent complete status=00000000 usage=0,0')
    else:
        wait_for('W132 exited process late return usage=0 cache=0')
        wait_for('W132 complete status=00000000 usage=0,0')
    assert server.wait(timeout=15) == 0
    print('direct quota arithmetic, exception, System, IRQL and late return verified', flush=True)
finally:
    for client in clients:
        if client.poll() is None:
            client.kill()
            client.wait(timeout=5)
        client.stdin.close()
        client.stdout.close()
    if server.poll() is None:
        server.wait(timeout=25)
