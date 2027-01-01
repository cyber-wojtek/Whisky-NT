#!/usr/bin/env python3
"""Run quota arithmetic tests, optionally against exact original target code."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from test_working_set_contract import mapped_image

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path, nargs="?")
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    image = mapped_image(args.kernel) if args.kernel else None
    with tempfile.TemporaryDirectory(prefix="whisky-quota-contract-") as directory:
        output = Path(directory)
        binary = output/"quota-contract"
        subprocess.run([args.cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                        str(ROOT/"quota_contract_test.c"), "-o", str(binary)], check=True)
        command = [str(binary)]
        if image is not None:
            mapped = output/"exact-mapped.bin"
            mapped.write_bytes(image)
            command.append(str(mapped))
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
