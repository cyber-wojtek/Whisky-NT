"""Run in the isolated guest with the production module and test files staged."""
from pathlib import Path
import os
import subprocess as sp
import sys
import time

def run(*args):
    return sp.run(args, check=True, text=True, stdout=sp.PIPE).stdout

mode = sys.argv[1]
assert mode in ('native', 'translated')
assert Path('/sys/module/whisky_ntmm').exists()
print(run('sha256sum', 'whisky_ntmm.ko', 'driver_graph_test', 'registry_snapshot_writer',
          'alpc_exit_semantic_test.sys', 'windows/System32/ntoskrnl.exe'), flush=True)
tag = 'whisky-exit-test ' + mode + ' start'
Path('/dev/kmsg').write_text(tag)
k = Path('windows/System32')
env = dict(os.environ, WHISKY_STANDALONE_PE='1', WHISKY_STANDALONE_HAL='1')
server = sp.Popen(['./driver_graph_test', k/'ntoskrnl.exe', k/'hal.dll',
                   k/'drivers/wmilib.sys', './alpc_exit_semantic_test.sys',
                   str(Path('windows').resolve())], env=env)
def wait_for(marker):
    limit = time.monotonic() + 12
    while time.monotonic() < limit:
        log = run('dmesg').rsplit(tag, 1)[-1]
        if marker in log:
            return
        if server.poll() is not None:
            break
        time.sleep(.02)
    raise RuntimeError('missing ' + marker)
try:
    for n in (1, 2):
        wait_for(f'W087 ready round={n}')
        client = sp.Popen(['./registry_snapshot_writer', 'system.whr2', '1', '0'],
                          stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        try:
            wait_for(f'W087 retained round={n}')
            wait_for(f'W087 sent round={n} status=00000000')
            assert client.stdout.readline().strip() == 'ready'
            assert client.poll() is None
            client.kill()
            assert client.wait(timeout=5) == -9
            print(f'client round={n} pid={client.pid} registered=1 exit=-9',flush=True)
        finally:
            if client.poll() is None:
                client.kill()
                client.wait(timeout=5)
            client.stdin.close()
            client.stdout.close()
    assert server.wait(timeout=15) == 0
finally:
    if server.poll() is None:
        server.wait(timeout=25)
