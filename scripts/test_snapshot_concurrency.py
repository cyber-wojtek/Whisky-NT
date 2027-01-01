#!/usr/bin/env python3
"""Exercise competing WHR2 writers in an already loaded disposable guest."""
import collections
import errno
import pathlib
import struct
import subprocess
import tempfile

settings = pathlib.Path('/sys/module/whisky_ntmm/parameters/audit_settings')
base = r'\Registry\Machine\System'
lsa = base + r'\CurrentControlSet\Control\Lsa'


def row(path, name, *values):
    key, field = (s.encode('utf-16le') for s in (path, name))
    payload = struct.pack('<' + 'I' * len(values), *values)
    header = struct.pack('<4I', len(key), len(field), 4 if len(values) == 1 else 3, len(payload))
    return header + key + field + payload


def snapshot(flag, high, low, selection, invalid=False):
    rows = [row(base + r'\Select', 'Current', selection),
            row(lsa, 'CrashOnAuditFail', flag)]
    # Unrelated updates separate the two policy writes. They remain part
    # of the same snapshot and cannot publish a partially updated policy.
    rows.extend(row(lsa, 'Sequence', i) for i in range(64))
    rows.append(row(lsa, 'Bounds', high, low))
    if invalid:
        rows.append(row(base + r'\Select', 'Current', 1000))
    return b'WHR2' + struct.pack('<II', len(rows), 0) + b''.join(rows)


def run(directory, specs):
    writers = []
    sample = collections.Counter()
    try:
        for name, count, error in specs:
            proc = subprocess.Popen(['./registry_snapshot_writer', str(directory / name),
                                     str(count), str(error)], text=True,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            writers.append(proc)
            if proc.stdout.readline().strip() != 'ready':
                raise RuntimeError('writer did not register')
        for proc in writers:
            proc.stdin.write('g')
            proc.stdin.flush()
        while any(proc.poll() is None for proc in writers):
            sample[settings.read_text().strip()] += 1
        for proc, (name, count, error) in zip(writers, specs):
            output = proc.stdout.read().strip()
            if proc.wait() or output != f'completed={count} errno={error}':
                raise RuntimeError(f'{name} failed {output}')
            print(name, output)
        sample[settings.read_text().strip()] += 1
        return sample
    finally:
        for proc in writers:
            if proc.poll() is None:
                proc.kill()
            proc.wait()


def main():
    with tempfile.TemporaryDirectory() as tmp:
        d = pathlib.Path(tmp)
        (d / 'first').write_bytes(snapshot(1, 96, 48, 1))
        (d / 'second').write_bytes(snapshot(2, 128, 64, 1))
        (d / 'invalid').write_bytes(snapshot(1, 200, 100, 4, True))
        run(d, [('first', 1, 0)])
        run(d, [('second', 1, 0)])
        observed = run(d, [('first', 128, 0), ('second', 128, 0),
                           ('invalid', 128, errno.EINVAL)])
        allowed = {'crash_on_fail=1 maximum=96 minimum=48',
                   'crash_on_fail=0 maximum=128 minimum=64'}
        print('observed', dict(observed))
        if not allowed.issubset(observed):
            raise RuntimeError('did not observe both committed settings')
        if set(observed) - allowed:
            raise RuntimeError('partial settings visible')
        print('concurrent snapshot checks passed')


if __name__ == '__main__':
    main()
