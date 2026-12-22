#!/usr/bin/env python3
"""Compile a Windows Errata INF into Whisky's bounded EM wire format."""

import re
import struct
import sys
import uuid


MAGIC = b"WEM1"
VERSION = 1
HEADER = struct.Struct("<4sHHIIII")
RECORD = struct.Struct("<HHI")

REC_STRING = 1
REC_DEFINITION = 2
REC_TARGET_TUPLE = 3
REC_EXPRESSION = 4

DEF_ENTRY = 1
DEF_CALLBACK = 2
DEF_RULE = 3

EXPR_CALLBACK = 1
EXPR_RULE = 2
EXPR_AND = 3
EXPR_OR = 4


def sections_from_file(path):
    sections = {}
    section = None
    logical = ""
    with open(path, "r", encoding="utf-8-sig", errors="strict") as source:
        for raw in source:
            line = raw.rstrip("\r\n")
            stripped = line.strip()
            if not logical and stripped.startswith("[") and stripped.endswith("]"):
                section = stripped[1:-1].casefold()
                sections.setdefault(section, [])
                continue
            if section is None:
                continue
            if not logical:
                line = line.lstrip()
            if not logical and (not line or line.startswith(";")):
                continue
            content, _, _comment = line.partition(";")
            content = content.rstrip()
            continuation = content.endswith("\\")
            if continuation:
                content = content[:-1]
            logical += content + (" " if continuation else "")
            if continuation:
                continue
            value = logical.strip()
            logical = ""
            if value:
                sections[section].append(value)
    if logical.strip():
        sections.setdefault(section or "", []).append(logical.strip())
    return sections


def parse_guid(text):
    return uuid.UUID(text.strip()).bytes_le


def assignments(sections, section_name):
    result = {}
    for line in sections.get(section_name.casefold(), []):
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        result[name.strip().casefold()] = value.strip()
    return result


def parse_definitions(sections, section_name, kind):
    definitions = {}
    for name, value in assignments(sections, section_name).items():
        guid_text = re.match(r"\s*(\{[^}]+\})", value)
        if not guid_text:
            continue
        definitions[name] = {
            "name": name,
            "guid": parse_guid(guid_text.group(1)),
            "kind": kind,
            "strings": 0,
            "numbers": 0,
            "entries": [],
        }
    return definitions


def parse_signatures(section_lines, definitions, kind, entry_types):
    for line in section_lines:
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        definition = definitions.get(name.strip().casefold())
        if definition is None:
            continue
        fields = [field.strip() for field in value.split(",")]
        if len(fields) < 2:
            raise ValueError(f"invalid {kind} signature for {name.strip()}")
        definition["strings"] = int(fields[0], 10)
        definition["numbers"] = int(fields[1], 10)
        for entry_name in fields[2:]:
            if entry_name:
                entry = entry_types.get(entry_name.casefold())
                if entry is None:
                    raise ValueError(f"unknown EM entry type {entry_name}")
                definition["entries"].append(entry["guid"])


def resolve_symbol(field, strings):
    value = strings.get(field.casefold())
    if value is not None:
        return value
    return field


def parse_target_tuples(lines, rules, strings):
    tuples = []
    for line in lines:
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        rule = rules.get(name.strip().casefold())
        if rule is None:
            continue
        for body in re.findall(r"\{([^}]*)\}", value):
            fields = [field.strip() for field in body.split(".")]
            expected = rule["strings"] + rule["numbers"]
            if not body.strip() and expected == 0:
                fields = []
            if len(fields) != expected:
                raise ValueError(
                    f"{rule['name']} tuple has {len(fields)} fields, expected {expected}"
                )
            string_values = [resolve_symbol(field, strings)
                             for field in fields[:rule["strings"]]]
            numbers = [0 if field == "*" else int(field, 16)
                       for field in fields[rule["strings"]:]]
            tuples.append((rule["guid"], string_values, numbers))
    return tuples


def parse_maps(call):
    maps = re.findall(r"\(([^)]*)\)", call)
    if len(maps) not in (2, 3):
        raise ValueError(f"invalid EM expression call {call}")
    if len(maps) == 2:
        maps.append("")
    return [[int(item, 10) for item in part.split(".") if item]
            for part in maps]


def compile_expressions(lines, callbacks, rules):
    expressions = []
    for line in lines:
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        rule = rules.get(name.strip().casefold())
        if rule is None:
            continue
        nodes = []
        stack_depth = 0
        for token in [part.strip() for part in value.split(",") if part.strip()]:
            if token in ("&", "|"):
                if stack_depth < 2:
                    raise ValueError(f"invalid postfix expression for {rule['name']}")
                nodes.append((EXPR_AND if token == "&" else EXPR_OR,
                              bytes(16), [], [], []))
                stack_depth -= 1
                continue
            if token[0] not in "?%":
                raise ValueError(f"unsupported EM expression token {token}")
            match = re.fullmatch(r"([?%])([^(]+)(.*)", token)
            if not match:
                raise ValueError(f"invalid EM expression token {token}")
            prefix, name, suffix = match.groups()
            definition = (callbacks if prefix == "?" else rules).get(name.casefold())
            if definition is None:
                raise ValueError(f"unknown EM callback/rule {name}")
            maps = parse_maps(suffix)
            if tuple(map(len, maps)) != (definition["strings"],
                                         definition["numbers"],
                                         len(definition["entries"])):
                raise ValueError(f"argument map mismatch for {name}")
            nodes.append((EXPR_CALLBACK if prefix == "?" else EXPR_RULE,
                          definition["guid"], *maps))
            stack_depth += 1
        if stack_depth != 1:
            raise ValueError(f"invalid postfix expression for {rule['name']}")
        expressions.append((rule["guid"], nodes))
    return expressions


def record(kind, payload):
    return RECORD.pack(kind, 0, len(payload)) + payload


def encode_string(name, value):
    name = name.encode("utf-8")
    value = value.encode("utf-8")
    return record(REC_STRING, struct.pack("<HH", len(name), len(value)) + name + value)


def encode_definition(definition):
    name = definition["name"].encode("utf-8")
    entries = definition["entries"]
    header = struct.pack("<BBHHHH", definition["kind"], 0, len(name),
                         definition["strings"], definition["numbers"],
                         len(entries))
    return record(REC_DEFINITION, header + definition["guid"] + name + b"".join(entries))


def encode_tuple(rule_guid, strings, numbers):
    payload = rule_guid + struct.pack("<HH", len(strings), len(numbers))
    for value in strings:
        encoded = value.encode("utf-8")
        payload += struct.pack("<H", len(encoded)) + encoded
    payload += b"".join(struct.pack("<I", value) for value in numbers)
    return record(REC_TARGET_TUPLE, payload)


def encode_expression(rule_guid, nodes):
    payload = rule_guid + struct.pack("<HH", len(nodes), 0)
    for kind, definition_guid, string_map, numeric_map, entry_map in nodes:
        payload += struct.pack("<BBHHH", kind, 0, len(string_map),
                               len(numeric_map), len(entry_map))
        if kind in (EXPR_CALLBACK, EXPR_RULE):
            payload += definition_guid
        for mapping in (string_map, numeric_map, entry_map):
            payload += b"".join(struct.pack("<I", value) for value in mapping)
    return record(REC_EXPRESSION, payload)


def compile_inf(path):
    sections = sections_from_file(path)
    strings = {}
    for name, value in assignments(sections, "Strings").items():
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        strings[name] = value
    entries = parse_definitions(sections, "EntryTypeGuidDef", DEF_ENTRY)
    callbacks = parse_definitions(sections, "CallbackGuidDef", DEF_CALLBACK)
    rules = parse_definitions(sections, "RuleNameGuidDef", DEF_RULE)
    parse_signatures(sections.get("callbackdef", []), callbacks,
                     "callback", entries)
    parse_signatures(sections.get("ruledef", []), rules, "rule", entries)
    tuples = parse_target_tuples(sections.get("targetruledef", []), rules, strings)
    expressions = compile_expressions(sections.get("rule", []), callbacks, rules)
    records = [encode_string(name, value) for name, value in strings.items()]
    records += [encode_definition(item) for item in entries.values()]
    records += [encode_definition(item) for item in callbacks.values()]
    records += [encode_definition(item) for item in rules.values()]
    records += [encode_tuple(*item) for item in tuples]
    records += [encode_expression(*item) for item in expressions]
    body = b"".join(records)
    return HEADER.pack(MAGIC, VERSION, HEADER.size, HEADER.size + len(body),
                       len(records), 0, 0) + body


if __name__ == "__main__":
    try:
        sys.stdout.buffer.write(compile_inf(sys.argv[1]))
    except (OSError, UnicodeError, ValueError) as error:
        print(f"compile_em_inf: {error}", file=sys.stderr)
        sys.exit(1)
