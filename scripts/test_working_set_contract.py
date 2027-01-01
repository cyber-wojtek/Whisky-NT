#!/usr/bin/env python3
"""Compare internal validation with original, unprivileged exact-target code.

The optional PE must be supplied from the authorized local reference corpus.
Only the integer normalizer executes; no module, driver, or privileged kernel
instruction is involved. The target code is never patched.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile


TARGET_SHA256 = "eace65a06bab6b67461ed29783cde9367c3ddd2a31b2594c59d22d77460d4f4b"
ROOT = Path(__file__).resolve().parent.parent


def mapped_image(path):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"requires exact target {TARGET_SHA256}; supplied {digest}")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    machine, sections = struct.unpack_from("<HH", data, pe + 4)
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    if machine != 0x8664 or struct.unpack_from("<H", data, optional)[0] != 0x20B:
        raise ValueError("requires AMD64 PE32+")
    image_size, header_size = struct.unpack_from("<II", data, optional + 56)
    image = bytearray(image_size)
    image[:header_size] = data[:header_size]
    for index in range(sections):
        section = optional + optional_size + index * 40
        _, rva, size, raw = struct.unpack_from("<IIII", data, section + 8)
        if raw + size > len(data) or rva + size > image_size:
            raise ValueError("section outside PE or image")
        image[rva:rva + size] = data[raw:raw + size]
    print(f"target_sha256={digest}", flush=True)
    print(f"mapped_sha256={hashlib.sha256(image).hexdigest()}", flush=True)
    for name, start, end in (("hot", 0x31CEA4, 0x31CF80),
                             ("cold", 0x473C56, 0x473CD7)):
        print(f"{name}_sha256={hashlib.sha256(image[start:end]).hexdigest()}", flush=True)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path, nargs="?")
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    # Validate corpus identity before compiling or executing the harness.
    image = mapped_image(args.kernel) if args.kernel else None
    with tempfile.TemporaryDirectory(prefix="whisky-working-set-") as directory:
        output = Path(directory)
        binary = output / "working-set-contract"
        subprocess.run([args.cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(ROOT / "working_set_contract_test.c"), "-o", str(binary)], check=True)
        command = [str(binary)]
        if image is not None:
            mapped = output / "exact-mapped.bin"
            mapped.write_bytes(image)
            command.append(str(mapped))
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
