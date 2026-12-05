#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Export boot-driver Registry branches from a Windows SYSTEM hive."""

import argparse
import hivex
import struct


MAGIC = b"WHRG"


def find_child(hive, parent, name):
    child = hive.node_get_child(parent, name)
    if child is None:
        raise SystemExit(f"SYSTEM hive is missing {name}")
    return child


def write_node_values(hive, node, path, output, count):
    for child in hive.node_children(node):
        child_path = path + "\\" + hive.node_name(child)
        count = write_node_values(hive, child, child_path, output, count)

    for value in hive.node_values(node):
        name = hive.value_key(value)
        value_type, data = hive.value_value(value)
        encoded_path = path.encode("utf-16le")
        encoded_name = name.encode("utf-16le")
        output.write(struct.pack("<IIII", len(encoded_path),
                                 len(encoded_name), value_type, len(data)))
        output.write(encoded_path)
        output.write(encoded_name)
        output.write(data)
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hive", help="active Windows SYSTEM hive")
    parser.add_argument("output", help="flat Registry snapshot output")
    arguments = parser.parse_args()

    hive = hivex.Hivex(arguments.hive)
    root = hive.root()
    select = find_child(hive, root, "Select")
    control_set = find_child(hive, root, "ControlSet001")
    control = find_child(hive, control_set, "Control")
    services = find_child(hive, control_set, "Services")

    with open(arguments.output, "wb") as output:
        output.write(MAGIC)
        output.write(struct.pack("<I", 0))
        count = write_node_values(
            hive, select, "\\Registry\\Machine\\System\\Select",
            output, 0)
        count = write_node_values(
            hive, control, "\\Registry\\Machine\\System\\ControlSet001\\Control",
            output, count)
        count = write_node_values(
            hive, services, "\\Registry\\Machine\\System\\ControlSet001\\Services",
            output, count)
        output.seek(4)
        output.write(struct.pack("<I", count))

    print(f"wrote {count} active SYSTEM Registry values")


if __name__ == "__main__":
    main()
