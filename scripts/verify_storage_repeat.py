#!/usr/bin/env python3
"""Reject incomplete storage repeats, including failures followed by clean unload."""
from pathlib import Path
import argparse
import hashlib
import re
import sys

ORDER = ("storage_irp", "storage_executive", "storage_irp")
MODES = ("native", "translated")


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def verify(directory, mode, binaries):
    logfile = directory / f"repeated-{mode}.log"
    text = logfile.read_text()
    lines = text.splitlines()
    require(lines and lines[0] == f"mode={mode}", f"{mode}: wrong mode")
    require("lifecycle FAIL" not in text and "DriverEntry failed" not in text,
            f"{mode}: failed entry or teardown")
    positions = [i for i, line in enumerate(lines) if line.startswith("Standalone PE lifecycle ")]
    require(len(positions) == len(ORDER), f"{mode}: incomplete lifecycle count")
    exits = [line for line in lines if "_semantic_test.sys rc=" in line]
    require(exits == [f"{mode} {name}_semantic_test.sys rc=0" for name in ORDER],
            f"{mode}: wrong fixture order or status")
    for i, pos in enumerate(positions):
        require(re.fullmatch(
            r"Standalone PE lifecycle PASS load=0/0 executable=1 unresolved=0 entry=00000000 "
            r"object=0x[0-9a-fA-F]*[1-9a-fA-F][0-9a-fA-F]* start=0/0 stop=0/0 "
            r"unload_called=1 image_unload=0/0 host_mask_restored=1", lines[pos]),
            f"{mode}: incomplete teardown for occurrence {i+1}")
        require(lines[pos+1:pos+2] == [exits[i]], f"{mode}: misordered lifecycle evidence")
    require(lines[-2:] == ["refcnt=0", f"mode={mode} clean_unload=1"],
            f"{mode}: missing final rundown")
    for filename in ("whisky_ntmm.ko", "driver_graph_test",
                     "storage_irp_semantic_test.sys", "storage_executive_semantic_test.sys"):
        digest = hashlib.sha256((binaries / filename).read_bytes()).hexdigest()
        require(f"{digest}  {filename}" in lines, f"{mode}: hash mismatch for {filename}")
    kernel = logfile.with_suffix(".dmesg").read_text()
    require(kernel.count(f"whisky-audit {mode} start") == 1 and
            kernel.count("whisky_ntmm: unloaded") == 1 and
            "live token copies after rundown=0" in kernel, f"{mode}: incomplete kernel log")
    require(not re.search(r"WARNING:|Oops:|BUG:|lockup|refcount_t:|kernel panic|scheduling while atomic",
                          kernel, re.I), f"{mode}: kernel diagnostic")
    require(kernel.count("callback claim target=") == kernel.count("callback release owner="),
            f"{mode}: callback reference imbalance")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--binaries", type=Path, default=Path.cwd())
    args = parser.parse_args()
    failed = False
    for mode in MODES:
        try:
            verify(args.directory, mode, args.binaries)
        except (OSError, ValueError) as exc:
            print(exc, file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
