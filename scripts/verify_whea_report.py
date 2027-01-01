"""Check the guest trace and the module log for one report fixture session."""
import re
import struct
import sys
from pathlib import Path

def verify(base, case):
    log = base.with_suffix(".log").read_text()
    kernel = base.with_suffix(".dmesg").read_text()
    assert "lifecycle PASS load=0/0 executable=1 unresolved=0 entry=00000000" in log
    assert "stop=0/0 unload_called=1 image_unload=0/0 host_mask_restored=1" in log
    assert "runner=0" in log and "clean_unload=1" in log and "refcnt=0" in log
    if case != "ready":
        assert "W090 queued=32 rejected=6 reentry=1 owned=1" in kernel
    if case.startswith("high-"):
        assert "W090 high slot busy and failed builder recycled" in kernel
        assert "WHEA high=1 deferred=1 exhausted=1" in kernel
    if case == "ready":
        assert "WHEA high=4 deferred=4 " in kernel
    assert "PSHED retired sources=4" in kernel and "whisky_ntmm: unloaded" in kernel
    assert not re.search(r"BUG:|WARNING:|Oops:|kernel panic|refcount_t:|KASAN:|KCSAN:", kernel, re.I)
    counts = {"pending": (0, 0, 32), "delivered": (32, 0, 0), "overlap": (1, 1, 30)}
    counts.update({"ready": (4, 0, 0), "high-delivered": (32, 0, 0),
                   "high-pending": (0, 0, 32), "high-overlap": (1, 0, 31)})
    delivered, failed, cancelled = counts[case]
    summary = (f"WHEA reports delivered={delivered} failed={failed} "
               f"cancelled={cancelled} outstanding=0 bytes=0")
    assert kernel.count(summary) == 1, summary
    descriptor = "descriptor=14 00 00 10 04 00 00 00 00 08 00 00 00 00 00 40"
    events = [line for line in log.splitlines() if descriptor in line]
    assert len(events) == delivered
    expected = [2] if case == "overlap" else range(1, delivered + 1)
    for line, marker in zip(events, expected):
        assert "provider=7b563579-53c8-44e7-8236-0f87b9fe6594" in line
        assert "count=2 total=236 offset=0" in line
        data = bytes.fromhex(line.split("payload=")[1])
        assert len(data) == 236
        assert data[:8] == struct.pack("<I", 232) + b"CPER"
        assert struct.unpack_from("<HII", data, 14)[:2] == (1, 2)
        assert struct.unpack_from("<I", data, 24)[0] == 232
        assert struct.unpack_from("<II", data, 132) == (200, 32)
        assert struct.unpack_from("<I", data, 204)[0] == marker
    if case == "high-overlap":
        points = ["W090 in flight id=2 marker=1", "W090 teardown overlap cancelled=31 refs=1",
                  "W090 resumed after cancellation owned=1 refs=1", "PSHED retired sources=4", summary]
        indices = [kernel.index(x) for x in points]
        assert indices == sorted(indices)
    if case == "overlap":
        points = ["delivery failed status=c000009a", "W090 in flight id=2 marker=2",
                  "W090 teardown overlap cancelled=30 refs=1",
                  "W090 resumed after cancellation owned=1 refs=1",
                  "PSHED retired sources=4", summary]
        indices = [kernel.index(x) for x in points]
        assert indices == sorted(indices)
    print(base, summary)

if __name__ == "__main__":
    for folder in sys.argv[1:]:
        for mode in ["native", "translated"]:
            verify(Path(folder) / mode, Path(folder).name)
