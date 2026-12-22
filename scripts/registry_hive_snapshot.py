#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Export boot-driver Registry branches from a Windows SYSTEM hive."""

import argparse
import hivex
import struct


MAGIC = b"WHR2"


def write_value(output, path, name, value_type, data):
    encoded_path = path.encode("utf-16le")
    encoded_name = name.encode("utf-16le")
    output.write(struct.pack("<IIII", len(encoded_path), len(encoded_name),
                             value_type, len(data)))
    output.write(encoded_path)
    output.write(encoded_name)
    output.write(data)


def find_child(hive, parent, name):
    child = hive.node_get_child(parent, name)
    if child is None:
        raise SystemExit(f"SYSTEM hive is missing {name}")
    return child


def selected_control_set(hive, select):
    current_value = next((value for value in hive.node_values(select)
                          if hive.value_key(value).casefold() == "current"),
                         None)
    if current_value is None:
        raise SystemExit("SYSTEM Select key has no Current value")
    value_type, data = hive.value_value(current_value)
    if value_type != 4 or len(data) != 4:
        raise SystemExit("SYSTEM Select\\Current is not a DWORD")
    number, = struct.unpack("<I", data)
    if number < 1 or number > 999:
        raise SystemExit(f"invalid SYSTEM Select\\Current value {number}")
    name = f"ControlSet{number:03d}"
    return number, find_child(hive, hive.root(), name)


def write_node_values(hive, node, path, output, count, metadata):
    metadata.append((path, hive.node_timestamp(node)))
    for child in hive.node_children(node):
        child_path = path + "\\" + hive.node_name(child)
        count = write_node_values(hive, child, child_path, output, count,
                                  metadata)

    for value in hive.node_values(node):
        name = hive.value_key(value)
        value_type, data = hive.value_value(value)
        write_value(output, path, name, value_type, data)
        count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hive", help="active Windows SYSTEM hive")
    parser.add_argument("output", help="flat Registry snapshot output")
    parser.add_argument(
        "--bind-device-service", nargs=2, action="append", default=[],
        metavar=("INSTANCE", "SERVICE"),
        help="explicit user-mode installation selection for a device instance")
    arguments = parser.parse_args()

    hive = hivex.Hivex(arguments.hive)
    root = hive.root()
    select = find_child(hive, root, "Select")
    control_set_number, control_set = selected_control_set(hive, select)
    control = find_child(hive, control_set, "Control")
    services = find_child(hive, control_set, "Services")
    bindings = []
    for instance, service in arguments.bind_device_service:
        if (len(instance.split("\\")) != 3 or
                any(not part for part in instance.split("\\")) or
                any(character in instance for character in "\x00/") or
                not service or any(character in service
                                   for character in "\x00/\\")):
            parser.error("binding requires an enumerator\\device\\instance and a service name")
        find_child(hive, services, service)
        path = "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\" + instance
        if any(previous[0].casefold() == path.casefold()
               for previous in bindings):
            parser.error(f"duplicate binding for {instance}")
        bindings.append((path, service))

    with open(arguments.output, "wb") as output:
        output.write(MAGIC)
        output.write(struct.pack("<II", 0, 0))
        metadata = []
        count = write_node_values(
            hive, select, "\\Registry\\Machine\\System\\Select",
            output, 0, metadata)
        count = write_node_values(
            hive, control, "\\Registry\\Machine\\System\\CurrentControlSet\\Control",
            output, count, metadata)
        count = write_node_values(
            hive, services, "\\Registry\\Machine\\System\\CurrentControlSet\\Services",
            output, count, metadata)
        for parent, name, path in (
                (control_set, "Policies",
                 "\\Registry\\Machine\\System\\CurrentControlSet\\Policies"),
                (control_set, "Enum",
                 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum"),
                (root, "DriverDatabase",
                 "\\Registry\\Machine\\System\\DriverDatabase")):
            node = hive.node_get_child(parent, name)
            if node is not None:
                count = write_node_values(hive, node, path, output, count,
                                          metadata)
        for path, service in bindings:
            write_value(output, path, "Service", 1,
                        (service + "\0").encode("utf-16le"))
            count += 1
            if not any(existing.casefold() == path.casefold()
                       for existing, _ in metadata):
                metadata.append((path, hive.node_timestamp(control_set)))
        for path, last_write_time_100ns in metadata:
            encoded_path = path.encode("utf-16le")
            output.write(struct.pack("<IQ", len(encoded_path),
                                     last_write_time_100ns))
            output.write(encoded_path)
        output.seek(4)
        output.write(struct.pack("<II", count, len(metadata)))

    print(f"wrote {count} SYSTEM Registry values from ControlSet{control_set_number:03d} and "
          f"{len(metadata)} key timestamps")


if __name__ == "__main__":
    main()
