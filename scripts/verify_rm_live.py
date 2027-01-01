#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Verify isolated RM diagnostic logs against the exact staged binaries."""
import argparse
import hashlib
from pathlib import Path
import re

KERNEL = 'eace65a06bab6b67461ed29783cde9367c3ddd2a31b2594c59d22d77460d4f4b'
WARNINGS = re.compile(r'BUG:|WARNING:|Oops:|kernel panic|scheduling while atomic|refcount_t:|'
                      r'lockup|general protection fault|KASAN:|KCSAN:|unable to handle kernel|'
                      r'W089 probe bind failed|bad=1|audit queue discarded', re.I)
# Expected packed lengths, independent of the producer's alignment calculation.
FIRST = (24, 464, 472, 4096, 480, 472, 4096, 472)
SECOND = {0x8920: 472, 0x8923: 4104, 0x8924: 8192, 0x8925: 16448,
          0x8926: 12288, 0x8927: 4112, 0x8928: 71688}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def expected(case):
    """The worker and PE run concurrently. Check each ordered stream separately."""
    if not case:
        return [], ['ready round=1', 'no grant refused', 'client round=1 status=c0890013',
                            'final case=0 events=0 errors=0 failures=0 suppressed=0 escalated=0 '
                            'reverse_failed=0 last=0 policy=0 bad=0']
    lengths = dict(enumerate(FIRST, 0x8911))
    lengths.update(SECOND)
    lengths[0x8929] = 480 if case % 2 else 4104
    records = []
    for event, size in lengths.items():
        storage = 1 if size <= 464 else 2 if size <= 4096 else 3
        total = 48 + size if storage == 1 else 56
        records.append(f'record id={event:x} storage={storage} packed={size} total={total} retry=2')
    pages = [1, 2, 2, 2, 5, 3, 2, 18]
    if case % 2 == 0:
        pages.append(2)
    releases = []
    for index, count in enumerate(pages, 1):
        replaced = int(index == 6)
        releases.append(f'release index={index} pages={count} replaced={replaced} '
                        f'refaults={count - replaced} bad=0')
    failures = [(0x8901, 0xc00002fe), (0x8902, 0xc0000008), (0x8914, 0xc0000022),
                (0x8915, 0xc000000d), (0x8916, 0xc0000701)]
    if case == 1:
        failures.append((0x8917, 0xc00000b5))
    failures.extend([(0x8918, 0xc0000037), (0x8921, 0xc0000017),
                     (0x8922, 0xc0000001), (0x8926, 0xc00000a0)])
    if case % 2:
        failures.append((0x8929, 0xc0000037))
    markers = [f'ready round={case}', 'denied missing=1 silo=1 service=1 swapped=1 output=preserved',
               f'bound case={case} stale=denied grant=checked logger=published',
               f'foreign denied round={case}', *records[:8],
               f'reverse round={case} replies={5 if case == 1 else 6} cancel=1 '
               f'timeout={int(case == 1)} outstanding=1',
               f'retired case={case} rebound=0 pending=0 policy=0 bad=0',
               'populated rebind stale=denied refault=denied bad=0', *records[8:],
               f'rebound round={case} writable=6 cancellation=1 timeout={int(case == 2)} '
               f'outstanding={2 if case % 2 else 3}']
    retired = f'retired case={case} rebound=1 pending=0 policy=0 bad=0'
    client = f'client round={case} status=00000000'
    markers.extend([client, retired] if case == 4 else [retired, client])
    markers.extend([f'complete round={case}',
                    f'final case={case} events=3 errors=1 failures=2 suppressed=1 escalated=1 '
                    f'reverse_failed={len(failures)-2} last={failures[-1][0]:x} policy=0 bad=0'])
    statuses = [f'id={event:#x} status={value - (1 << 32)}' for event, value in failures]
    # Failed preparations are released after 8920. For subsequent
    # deliveries the worker releases the allocation before the next record.
    first_large = markers.index(records[9])
    markers[first_large:first_large] = releases[:2]
    for record, release in zip(records[9:15], releases[2:8]):
        markers.insert(markers.index(record)+1, release)
    if case % 2 == 0:
        markers.insert(markers.index(retired), releases[8])
    return statuses, markers


def verify(log, kernel, mode, case, hashes, paging, cpus):
    lines = log.splitlines()
    for name, digest in hashes.items():
        require(f'{digest}  {name}' in lines, f'artifact mismatch for {name}')
    require(lines.count('refcnt=0') == lines.count('clean_unload=1 rc=0') == 1 and
            lines.index('refcnt=0') < lines.index('clean_unload=1 rc=0'),
            'incomplete rundown')
    require(log.count('Standalone PE lifecycle ') == 1, 'unexpected lifecycle count')
    outcome = 'PASS' if case else 'FAIL'
    status = '00000000' if case else 'c0890023'
    teardown = 'stop=0/0 unload_called=1' if case else 'stop=-1/0 unload_called=0'
    require(re.search(f'lifecycle {outcome} load=0/0 executable=1 unresolved=0 entry={status} '
                      f'object=\\S+ start=0/0 {teardown} image_unload=0/0 host_mask_restored=1$',
                      log, re.M), 'entry or teardown mismatch')
    require(not WARNINGS.search(kernel), 'kernel or diagnostic error')
    for item in (f'whisky-rm-test {mode} {case} start', f'whisky-rm-live {case} start',
                 f'active paging {paging} (CR4.LA57={int(paging == "LA57")})',
                 f'supervisor IBT legacy_bitmap mode active, changed on {cpus} CPUs '
                 '(kernel_ibt_config=1 cpu_ibt=1)', 'live token copies after rundown=0',
                 'whisky_ntmm: unloaded'):
        require(kernel.count(item) == 1, f'missing or repeated {item}')
    require(kernel.count('callback claim target=') == kernel.count('callback release owner='),
            'callback imbalance')
    statuses, markers = expected(case)
    # A freed reservation can immediately be reused at the same VA. The
    # disposable probe holds the prior file while checking fresh backing,
    # and scans every VMA fragment by identity after each retirement.
    mappings = re.findall(r'W089-map fresh capacity=(\d+) bad=(\d+)', kernel)
    retirements = re.findall(r'W089 reservation retired capacity=(\d+) owned=(\d+) bad=(\d+)', kernel)
    if case:
        shared = 4 if case == 1 else 3
        transient = 8 + int(case % 2 == 0)
        require(mappings.count(('4096', '0')) == shared, 'shared mapping identity count')
        capacities = [8192, 8192, 8192, 8192, 20480, 12288, 8192, 73728]
        if case % 2 == 0:
            capacities.append(8192)
        require([int(capacity) for capacity, bad in mappings if capacity != '4096'] == capacities,
                'transient mapping capacities')
        require(len(mappings) == shared + transient, 'unexpected mapping identity')
        require(len(retirements) == shared + transient + 6 + int(case % 2 == 0),
                'retirement observation count')
        require(all(owned == bad == '0' for _, owned, bad in retirements),
                'recipient reservation survived retirement')
    else:
        require(not mappings and not retirements, 'unauthorized recipient mapping')
    capacities = re.findall(r'W089-cap record=([0-9a-f]+) expected=(\d+) actual=(\d+) valid=(\d+) bad=(\d+)', kernel)
    require(len(capacities) == (16 if case else 0), 'capacity observation count')
    if case:
        sizes = dict(enumerate(FIRST, 0x8911))
        sizes.update(SECOND)
        sizes.update({0x8921: 4104, 0x8922: 4104,
                      0x8929: 480 if case % 2 else 4104})
        require([(int(event, 16), int(expected)) for event, expected, *_ in capacities] ==
                [(event, (size + 4095) & ~4095) for event, size in sorted(sizes.items())
                 if size > 464], 'capacity record stream')
    require(all(expected == actual and valid == '1' and bad == '0'
                for _, expected, actual, valid, bad in capacities), 'recipient mapping capacity')
    events = [line for line in re.findall(r'W089 (.*)', kernel)
              if not line.startswith('reservation retired ')]
    for i, marker in enumerate(markers):
        require(events[i:i+1] == [marker], f'expected {marker} at event {i}, got {events[i:i+1]}')
    require(len(events) == len(markers), 'extra diagnostic events')
    require(re.findall(r'audit delivery failed (.*)', kernel) == statuses, 'delivery status stream')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('logs', type=Path)
    parser.add_argument('--binaries', type=Path, default=Path.cwd())
    parser.add_argument('--paging', choices=('LA48', 'LA57'), required=True)
    parser.add_argument('--cpus', required=True, type=int)
    args = parser.parse_args()
    require(args.cpus > 0, 'invalid CPU count')
    names = ['whisky_ntmm.ko', 'driver_graph_test', 'registry_snapshot_writer',
             *(f'rm{i}.sys' for i in range(1, 5))]
    hashes = {name: hashlib.sha256((args.binaries/name).read_bytes()).hexdigest() for name in names}
    hashes['windows/System32/ntoskrnl.exe'] = KERNEL
    for mode in ('native', 'translated'):
        for case in range(5):
            base = args.logs / f'{mode}-{case}'
            try:
                verify(base.with_suffix('.log').read_text(), base.with_suffix('.dmesg').read_text(),
                       mode, case, hashes, args.paging, args.cpus)
            except ValueError as error:
                raise SystemExit(f'{base} failed with {error}') from error
            print(mode, case, 'verified')


if __name__ == '__main__':
    main()
