"""Isolated guest only: a bounded NT worker outlives its registration."""
import os
from pathlib import Path
import subprocess as sp
import sys
import time

mode, variant, explicit = sys.argv[1], sys.argv[2], int(sys.argv[3])
assert variant in ('baseline', 'fixed') and explicit in (0, 1)
tag = f'whisky-system-thread {mode} {variant} explicit={explicit}'
Path('/dev/kmsg').write_text(tag)
name = 'system_thread_' + ('terminate_' if explicit else '') + 'lifetime_semantic_test.sys'
k = Path('windows/System32')


def log():
    return sp.check_output(['dmesg'], text=True).rsplit(tag, 1)[-1]


def references():
    return int(Path('/sys/module/whisky_ntmm/refcnt').read_text())


worker_possible = True
try:
    p = sp.run(['./driver_graph_test', k/'ntoskrnl.exe', k/'hal.dll',
                k/'drivers/wmilib.sys', './'+name, str(Path('windows').resolve())],
               env=dict(os.environ, WHISKY_STANDALONE_PE='1', WHISKY_STANDALONE_HAL='1'),
               text=True, capture_output=True, timeout=8)
    output = p.stdout + p.stderr
    print(output, flush=True)
    if 'lifecycle FAIL load=-1/' in output:
        worker_possible = False
        raise RuntimeError('fixture rejected before worker creation')
    assert p.returncode == 1 and 'entry=00000000' in output
    assert 'image_unload=-1/16' in output and 'host_mask_restored=1' in output
    deadline = time.monotonic() + 2
    while references() != (0 if variant == 'baseline' else 1) and time.monotonic() < deadline:
        time.sleep(.01)
    output = log()
    assert f'W138 waiting explicit={explicit}' in output and 'W138 leaving' not in output
    count = references()
    print(f'creator exited; NT worker alive module_references={count}', flush=True)
    assert count == (0 if variant == 'baseline' else 1)
    if variant == 'fixed':
        denied = sp.run(['rmmod', 'whisky_ntmm'], text=True, capture_output=True, timeout=5)
        print(denied.stdout + denied.stderr, flush=True)
        assert denied.returncode != 0 and references() == 1
        assert 'W138 leaving' not in log()
        print('module removal rejected while NT worker executes', flush=True)
    else:
        print('baseline observed missing module ownership; unload deferred until worker exit', flush=True)
finally:
    # Even a failed assertion must not provoke teardown of an unprotected worker.
    if worker_possible:
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            if f'W138 leaving explicit={explicit} status=00000000' in log() and references() == 0:
                break
            time.sleep(.02)
        else:
            raise RuntimeError('worker exit not verified; leave the module loaded')
        print('bounded worker exited; module_references=0', flush=True)
