"""Isolated guest only. Drive one synchronous registration per phase."""
import os
import select
from pathlib import Path
import subprocess as sp
import sys
import time

mode = sys.argv[1]
tag = 'whisky-ownership ' + mode + ' start'
Path('/dev/kmsg').write_text(tag)
k = Path('windows/System32')
server = sp.Popen(['./driver_graph_test', k/'ntoskrnl.exe', k/'hal.dll',
                   k/'drivers/wmilib.sys', './alpc_ownership_semantic_test.sys',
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
    wait_for(f'W130 ready phase={n}')
    args = ['owner'] if n == 1 else []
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
    assert not maps(owner)
    creator = start(2)
    owned, foreign = maps(owner), maps(creator)
    print(f'owner_maps={len(owned)} creator_maps={len(foreign)} owner_ranges={owned} creator_ranges={foreign}', flush=True)
    assert len(owned) == 1 and not foreign
    owner.stdin.write('v')
    owner.stdin.flush()
    assert read_line(owner, 5) == 'owner view bytes verified'
    print('owner view bytes verified', flush=True)
    start(3)
    assert not wait_maps_empty(owner) and owner.poll() is None and not maps(creator)
    owner.stdin.write('d')
    owner.stdin.flush()
    assert read_line(owner, 5) == 'owner view removed sentinel intact'
    print('owner view removed sentinel intact', flush=True)
    owner.kill()
    assert wait_exit(owner, 5, 'port owner') == -9
    print('owner exited with port and foreign section creator retained', flush=True)
    start(4)
    assert wait_exit(server, 15, 'semantic server') == 0
finally:
    for client in clients:
        if client.poll() is None:
            stop_client(client)
    if server.poll() is None:
        try:
            wait_exit(server, 25, 'semantic server')
        except RuntimeError:
            pass
