"""Isolated guest only. Drive one synchronous registration per phase."""
import os
import select
from pathlib import Path
import subprocess as sp
import sys
import time

mode = sys.argv[1]
retirement = sys.argv[2] if len(sys.argv) > 2 else None
assert retirement in (None, 'baseline', 'retry', 'owner-exit')
tag = 'whisky-lifetime ' + mode + ' start'
Path('/dev/kmsg').write_text(tag)
k = Path('windows/System32')
server = sp.Popen(['./driver_graph_test', k/'ntoskrnl.exe', k/'hal.dll',
                   k/'drivers/wmilib.sys', './alpc_lifetime_semantic_test.sys',
                   str(Path('windows').resolve())],
                  env=dict(os.environ, WHISKY_STANDALONE_PE='1', WHISKY_STANDALONE_HAL='1'))


def wait_for(marker):
    limit = time.monotonic() + 12
    while time.monotonic() < limit:
        log = sp.check_output(['dmesg'], text=True).rsplit(tag, 1)[-1]
        if marker in log:
            return
        if server.poll() is not None:
            break
        time.sleep(.02)
    raise RuntimeError('missing ' + marker)


def read_line(client, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if client.poll() is not None:
            break
        ready, _, _ = select.select([client.stdout], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            break
        line = client.stdout.readline()
        if line:
            return line.strip()
        break
    raise RuntimeError(f'client {client.pid} did not produce a line')


def wait_exit(proc, timeout, label):
    deadline = time.monotonic() + timeout
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(.02)
    if proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=2)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
        raise RuntimeError(f'{label} timed out')
    return proc.returncode


def stop_client(client, command='g', timeout=5):
    if client.poll() is None:
        try:
            client.stdin.write(command)
            client.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
    return wait_exit(client, timeout, f'client {client.pid}')


def start(n):
    wait_for(f'W103 ready phase={n}')
    args = ['split'] if n == 1 else ['hold'] if n == 4 and retirement else []
    client = sp.Popen(['./alpc_lifetime_client'] + args, stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    clients.append(client)
    assert read_line(client, 5) == 'ready'
    print(f'phase={n} pid={client.pid}', flush=True)
    return client


def maps(client):
    try:
        lines = Path(f'/proc/{client.pid}/maps').read_text().splitlines()
    except FileNotFoundError:
        return []
    return [line for line in lines if 'whisky_alpc_section' in line]


def wait_maps_empty(client, timeout=5):
    deadline = time.monotonic() + timeout
    last = maps(client)
    while last and time.monotonic() < deadline:
        time.sleep(.01)
        last = maps(client)
    return last


clients = []
try:
    owner = start(1)
    initial = maps(owner)
    print(f'phase=1 maps_before count={len(initial)} ranges={initial}', flush=True)
    assert len(initial) >= 4
    deleter = start(2)
    after_delete = wait_maps_empty(owner)
    print(f'phase=2 maps_after_delete count={len(after_delete)} ranges={after_delete}', flush=True)
    assert not after_delete and owner.poll() is None
    assert not maps(deleter)
    wait_for('W103 ready phase=3')
    print('phase=2 deletion observed before granting phase=3 close', flush=True)
    start(3)
    assert not wait_maps_empty(deleter) and deleter.poll() is None
    assert stop_client(owner) == 0
    sentinel = owner.stdout.read().strip()
    assert sentinel.startswith('sentinels intact replacements=')
    print(sentinel, flush=True)
    assert stop_client(deleter) == 0
    for phase in (4, 6):
        owner = start(phase)
        initial = maps(owner)
        print(f'phase={phase} maps_before count={len(initial)} ranges={initial}', flush=True)
        assert len(initial) == 1
        if phase == 6:
            owner.kill()
            assert wait_exit(owner, 5, f'owner {owner.pid}') == -9
        start(phase + 1)
        if phase == 4:
            if retirement:
                held = owner
                wait_for('W137 selected kind=1')
                assert maps(held) and held.poll() is None
            else:
                after_close = wait_maps_empty(owner)
                print(f'phase=5 maps_after_close count={len(after_close)} ranges={after_close}', flush=True)
                assert not after_close and owner.poll() is None
                assert stop_client(owner) == 0
    assert wait_exit(server, 15, 'semantic server') == 0
    if retirement:
        for client in clients:
            if client.poll() is None:
                client.stdin.write('g')
                client.stdin.flush()
                if client == held:
                    assert read_line(client, 5) == 'detached registrations=4'
                    print('live owner detached registrations=4', flush=True)
                else:
                    assert wait_exit(client, 5, 'client') == 0
        ref = Path('/sys/module/whisky_ntmm/refcnt')
        deadline = time.monotonic() + 10
        while ref.read_text().strip() != '0' and time.monotonic() < deadline:
            time.sleep(.01)
        assert ref.read_text().strip() == '0' and held.poll() is None and maps(held)
        print('refcnt=0 live owner pending before unload', held.pid, maps(held), flush=True)
        unloader = sp.Popen(['rmmod', 'whisky_ntmm'])
        if retirement == 'baseline':
            assert unloader.wait(timeout=15) == 0 and maps(held)
            print('baseline ownership lost; live mapping survived unload', flush=True)
        else:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                log = sp.check_output(['dmesg'], text=True).rsplit(tag, 1)[-1]
                if log.count('going=1') >= 4:
                    break
                time.sleep(.02)
            assert log.count('going=1') >= 4 and unloader.poll() is None and maps(held)
            print('unload blocked after repeated failures; live mapping retained', flush=True)
            if retirement == 'owner-exit':
                held.kill()
                assert held.wait(timeout=5) == -9
                print('actual owner exit released address space', flush=True)
            assert unloader.wait(timeout=20) == 0
            assert not maps(held)
            print('retirement complete; owned mappings=0', flush=True)
        if held.poll() is None:
            held.stdin.write('q')
            held.stdin.flush()
            assert held.wait(timeout=5) == 0
            assert 'held owner sentinel intact' in held.stdout.read()
            print('live owner unrelated sentinel intact', flush=True)
finally:
    for client in clients:
        if client.poll() is None:
            stop_client(client)
    if server.poll() is None:
        try:
            wait_exit(server, 25, 'semantic server')
        except RuntimeError:
            pass
