#!/usr/bin/env python3
"""Export versioned Zydis selection paths and metadata for offline consumers.

The emitter keeps selection, legality, layout and source definition references
separate from Lendiza's merged length-only tables.  Output is deterministic
JSON Lines (LF, no timestamps or absolute paths).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_zydis_length_tables as gen  # noqa: E402

SCHEMA_VERSION = 1
PRODUCER = "lendiza.rules"
PROFILES = {"legacy32": {"machine_mode": "ZYDIS_MACHINE_MODE_LEGACY_32",
                         "stack_width": "ZYDIS_STACK_WIDTH_32"},
            "long64": {"machine_mode": "ZYDIS_MACHINE_MODE_LONG_64",
                       "stack_width": "ZYDIS_STACK_WIDTH_64"}}

# Node names in the export schema, ordered by their Zydis filter type code.
NODE_NAMES = {
    0x01: "XOP", 0x02: "VEX", 0x03: "EMVEX", 0x04: "OPCODE", 0x05: "MODE",
    0x06: "MODRM_MOD", 0x07: "MODRM_MOD_COMPACT", 0x08: "MODRM_REG",
    0x09: "MODRM_RM", 0x0A: "PREFIX_GROUP1", 0x0B: "MANDATORY_PREFIX",
    0x0C: "OPERAND_SIZE", 0x0D: "ADDRESS_SIZE", 0x0E: "VECTOR_LENGTH",
    0x0F: "REX_W", 0x10: "REX_B", 0x11: "MODE_COMPACT", 0x12: "MODE_AMD",
    0x13: "MODE_KNC", 0x14: "MODE_MPX", 0x15: "MODE_CET", 0x16: "MODE_LZCNT",
    0x17: "MODE_TZCNT", 0x18: "MODE_WBNOINVD", 0x19: "MODE_CLDEMOTE",
    0x1A: "EVEX_B", 0x1B: "MVEX_E", 0x1C: "MODE_IPREFETCH",
    0x1D: "MODE_UD0_COMPAT",
}
# ZydisDecoderInit enables these default decoder modes.
DEFAULT_FEATURE_MODES = {
    "MODE_MPX": True, "MODE_CET": True, "MODE_LZCNT": True, "MODE_TZCNT": True,
    "MODE_CLDEMOTE": True, "MODE_IPREFETCH": True,
    "MODE_AMD": False, "MODE_KNC": False, "MODE_WBNOINVD": False,
    "MODE_UD0_COMPAT": False,
}
FAMILY_LEGACY, FAMILY_3DNOW, FAMILY_XOP, FAMILY_VEX, FAMILY_EVEX, FAMILY_MVEX = range(6)


def parse_operand_metadata(zydis_root: pathlib.Path) -> list[dict]:
    path = zydis_root / "src" / "Generated" / "OperandDefinitions.inc"
    if not path.is_file():
        return []
    text = gen.strip_comments(path.read_text(encoding="utf-8-sig"))
    body = gen.extract_array_body(text, "OPERAND_DEFINITIONS")
    chunks = []
    i, n = 0, len(body)
    while i < n:
        while i < n and body[i] != "{":
            i += 1
        if i >= n:
            break
        depth, j = 0, i
        while j < n:
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        chunks.append(body[i + 1:j])
        i = j + 1
    out = []
    for index, chunk in enumerate(chunks):
        fields = gen.split_top(chunk)
        if len(fields) < 6:
            continue
        def enum_token(value: str, prefix: str) -> str:
            value = value.strip()
            return value[len(prefix):] if value.startswith(prefix) else value
        sizes = [int(x.strip(), 0) for x in gen.split_top(fields[3].strip().strip("{}"))] if fields[3].strip().startswith("{") else []
        raw_encoding = fields[5].strip()
        encoding = None
        implicit = None
        match = gen.re.fullmatch(
            r"\{\s*\.encoding\s*=\s*(\w+)\s*\}", raw_encoding)
        if match:
            encoding = enum_token(match.group(1), "ZYDIS_OPERAND_ENCODING_")
        else:
            match = gen.re.fullmatch(
                r"\{\s*\.reg\s*=\s*\{\s*(\w+)\s*,\s*"
                r"\{\s*\.(reg|id)\s*=\s*(\w+)\s*\}\s*\}\s*\}", raw_encoding)
            if match:
                implicit = {
                    "kind": "reg",
                    "type": enum_token(match.group(1), "ZYDIS_IMPLREG_TYPE_"),
                    "field": match.group(2),
                    "value": (enum_token(match.group(3), "ZYDIS_REGISTER_")
                              if match.group(2) == "reg" else match.group(3)),
                }
            else:
                match = gen.re.fullmatch(
                    r"\{\s*\.mem\s*=\s*\{\s*(\d+)\s*,\s*(\w+)\s*\}\s*\}",
                    raw_encoding)
                if match:
                    implicit = {
                        "kind": "mem", "scale": int(match.group(1)),
                        "base": enum_token(match.group(2), "ZYDIS_IMPLMEM_BASE_"),
                    }
                else:
                    match = gen.re.fullmatch(
                        r"\{\s*\.id\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*\}",
                        raw_encoding)
                    if not match:
                        raise gen.GenError(
                            f"unsupported operand definition: {raw_encoding}")
                    implicit = {"kind": "id", "value": int(match.group(1), 0)}
        out.append({
            "kind": "operand", "schema_version": SCHEMA_VERSION, "index": index,
            "semantic_type": enum_token(fields[0], "ZYDIS_SEMANTIC_OPTYPE_"),
            "visibility": enum_token(fields[1], "ZYDIS_OPERAND_VISIBILITY_"),
            "action": enum_token(fields[2], "ZYDIS_OPERAND_ACTION_"),
            "sizes": sizes,
            "element_type": enum_token(fields[4], "ZYDIS_IELEMENT_TYPE_"),
            "encoding": encoding,
            **({"implicit": implicit} if implicit is not None else {}),
        })
    return out


def parse_definition_metadata(zydis_root: pathlib.Path) -> tuple[list[dict], dict[str, list[int]]]:
    defs_path = zydis_root / "src" / "Generated" / "InstructionDefinitions.inc"
    if not defs_path.is_file():
        raise gen.GenError(f"missing instruction definition source: {defs_path}")
    dtext = gen.strip_comments(defs_path.read_text(encoding="utf-8-sig"))
    records = []
    packed: dict[str, list[int]] = {}
    for family in gen.ENCODINGS:
        chunks = gen.parse_definitions(dtext, family)
        values = []
        for index, chunk in enumerate(chunks):
            values.append(gen.parse_definition_entry(chunk, family, index))
            c = gen.re.sub(r"ZYDIS_NOTMIN\s*\(([^()]*)\)", r", \1", chunk)
            fields = [x.strip() for x in gen.split_top(c) if x.strip()]
            def symbol(pos: int, prefix: str) -> str:
                text = fields[pos]
                return text[len(prefix):] if text.startswith(prefix) else text
            def number(pos: int) -> int:
                try:
                    return int(fields[pos], 0)
                except ValueError:
                    return 0
            operand_ref = number(3)
            operand_count = number(1)
            records.append({
                "kind": "definition", "schema_version": SCHEMA_VERSION,
                "encoding_family": family, "index": index,
                "mnemonic": symbol(0, "ZYDIS_MNEMONIC_"),
                "operand_count": operand_count, "operand_reference": operand_ref,
                "operand_size_map": number(4) & 7, "address_size_map": number(5) & 3,
                "requires_protected_mode": fields[7] == "ZYAN_TRUE",
                "no_compat_mode": fields[8] == "ZYAN_TRUE",
                "category": symbol(9, "ZYDIS_CATEGORY_"),
                "isa_set": symbol(10, "ZYDIS_ISA_SET_"),
                "isa_ext": symbol(11, "ZYDIS_ISA_EXT_"),
                "branch_type": symbol(12, "ZYDIS_BRANCH_TYPE_"),
                "exception_class": symbol(13, "ZYDIS_EXCEPTION_CLASS_"),
                "accepts_lock": (fields[21] == "ZYAN_TRUE") if family == "LEGACY" else False,
                "packed_length_rule": f"0x{values[-1]:09X}",
            })
        packed[family] = values
    return records, packed


class Exporter:
    def __init__(self, tables: dict[str, list[list[tuple[int, int]]]],
                 encodings: list[tuple[int, list[int], list[int], list[int]]],
                 defs: dict[str, list[int]], manifest: dict):
        self.tables = tables
        self.encodings = encodings
        self.defs = defs
        self.manifest = manifest
        self.paths: list[dict] = []
        self.path_ids: set[str] = set()
        self.unknown_nodes: set[int] = set()
        self.conflicts: list[str] = []

    def child(self, node: tuple[int, int], index: int) -> tuple[int, int] | None:
        node_type, value = node
        if node_type & 0x80 or node_type >= 0x20:
            return None
        name = NODE_NAMES.get(node_type)
        if name is None:
            self.unknown_nodes.add(node_type)
            return None
        rows = self.tables.get(name)
        if rows is None or value >= len(rows) or index >= len(rows[0]):
            return None
        child = rows[value][index]
        if child[0] == 0:
            return None
        return child

    def walk(self, profile: str, node: tuple[int, int], selectors: list[dict],
             family: int, seen: frozenset[tuple[int, int, int]] = frozenset()) -> None:
        node_type, value = node
        if node_type & 0x80:
            self.emit_leaf(profile, node, selectors, family)
            return
        if node_type >= 0x20 or node_type == 0:
            return
        name = NODE_NAMES.get(node_type)
        if name is None:
            self.unknown_nodes.add(node_type)
            return
        rows = self.tables.get(name)
        if rows is None or value >= len(rows):
            return
        row = rows[value]
        if name == "MODE":
            indices = [1 if profile == "legacy32" else 2]
        elif name == "MODE_COMPACT":
            indices = [1 if profile == "legacy32" else 0]
        elif name in DEFAULT_FEATURE_MODES:
            indices = [1 if DEFAULT_FEATURE_MODES[name] else 0]
        elif name == "XOP":
            # index 0 is LEGACY, 1..12 are XOP map/pp selections
            indices = list(range(len(row)))
        elif name == "VEX":
            indices = list(range(len(row)))
        elif name == "EMVEX":
            indices = list(range(len(row)))
        else:
            indices = list(range(len(row)))
            if name in ("OPCODE",):
                indices = list(range(len(row)))
        loop_key = (node_type, value, family)
        if loop_key in seen:
            return
        seen2 = seen | {loop_key}
        for index in indices:
            if index >= len(row):
                continue
            child = row[index]
            if child[0] == 0:
                continue
            next_family = family
            if name == "XOP":
                next_family = FAMILY_LEGACY if index == 0 else FAMILY_XOP
            elif name == "VEX":
                next_family = FAMILY_LEGACY if index == 0 else FAMILY_VEX
            elif name == "EMVEX":
                next_family = (FAMILY_LEGACY if index == 0 else
                               FAMILY_EVEX if index <= 32 else FAMILY_MVEX)
            elif name == "OPCODE":
                # OPCODE filter row 2 is the trailing 3DNow! opcode map.
                # Zydis switches to the 3DNow! encoding after the second
                # 0F 0F byte, before consuming that trailing opcode.
                if value == 2:
                    next_family = FAMILY_3DNOW
            # The 3DNow! trailing opcode is redirected to a synthetic path by
            # ZydisNodeHandlerOpcode; mark it through the opcode selector.
            sel = {"node": name, "index": index}
            # A small amount of semantic context helps consumers and diagnostics.
            if name == "OPCODE":
                sel["opcode"] = index
            elif name in ("XOP", "VEX", "EMVEX"):
                sel["encoding_family"] = ["LEGACY", "3DNOW", "XOP", "VEX", "EVEX", "MVEX"][next_family]
            self.walk(profile, child, selectors + [sel], next_family, seen2)

    def emit_leaf(self, profile: str, node: tuple[int, int], selectors: list[dict], family: int) -> None:
        encoding_class = node[0] & 0x7F
        definition_index = node[1]
        family_name = gen.ENCODINGS[family]
        if definition_index >= len(self.defs.get(family_name, [])):
            self.conflicts.append(
                f"unresolved definition reference {family_name}:{definition_index} in profile {profile}")
            return
        if encoding_class >= len(self.encodings):
            self.conflicts.append(
                f"unresolved encoding class {encoding_class} for {family_name}:{definition_index}")
            return
        flags, disp, imm0, imm1 = self.encodings[encoding_class]
        payload = {
            "kind": "path", "schema_version": SCHEMA_VERSION,
            "source_revision": self.manifest["revisions"]["zydis"],
            "profile": profile, "mode": profile,
            "definition_ref": {"encoding_family": family_name,
                               "family_local_index": definition_index},
            "encoding_info_class": encoding_class,
            "selectors": selectors,
            "validity": {"requires_protected_mode": False},
            "layout": {
                "flags": flags,
                "displacement_sizes": disp,
                "immediate_sizes": [imm0, imm1],
                "has_modrm": bool(flags & 0x01),
                "has_displacement": bool(flags & 0x02),
                "has_immediate_0": bool(flags & 0x04),
                "has_immediate_1": bool(flags & 0x08),
                "force_reg_form": bool(flags & 0x10),
            },
            "provenance": {"source_revision": self.manifest["revisions"]["zydis"],
                           "zydis_revision": self.manifest["revisions"]["zydis"],
                           "zycore_revision": self.manifest["revisions"]["zycore"],
                           "profile_settings": PROFILES[profile]},
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        path_id = hashlib.sha256(raw).hexdigest()
        payload["path_id"] = path_id
        if path_id in self.path_ids:
            return
        self.path_ids.add(path_id)
        self.paths.append(payload)


def export(zydis_root: pathlib.Path, manifest_path: pathlib.Path) -> tuple[str, dict]:
    manifest = gen.load_manifest(manifest_path)
    gen.verify_inputs(zydis_root, manifest)
    text = gen.strip_comments((zydis_root / "src/Generated/DecoderTables.inc").read_text(encoding="utf-8-sig"))
    tables: dict[str, list[list[tuple[int, int]]]] = {}
    import re
    for m in re.finditer(
            r"const\s+ZydisDecoderTreeNode\s+(FILTERS_[A-Z0-9_]+)\s*\[\s*\]\s*\[\s*(\d+)\s*\]\s*=\s*\{(.*?)\n\s*\};",
            text, re.S):
        name, cols, body = m.group(1), int(m.group(2)), m.group(3)
        short = name[len("FILTERS_"):]
        if short == "MODE_CENTAUR" or "FILTER_" + short not in gen.FILTER_NODES:
            continue
        tables[short] = gen.parse_filter_table(body, name, cols)
    encodings = gen.parse_encodings(zydis_root)
    definition_records, packed = parse_definition_metadata(zydis_root)
    operands = parse_operand_metadata(zydis_root)
    exporter = Exporter(tables, encodings, packed, manifest)
    root = (0x04, 0)
    for profile in PROFILES:
        exporter.walk(profile, root, [], FAMILY_LEGACY)
    if exporter.unknown_nodes:
        raise gen.GenError(f"unhandled filter node types: {sorted(exporter.unknown_nodes)}")
    if exporter.conflicts:
        raise gen.GenError("conflict validation failed: " + "; ".join(exporter.conflicts[:5]))
    header = {
        "kind": "header", "schema_version": SCHEMA_VERSION, "producer": PRODUCER,
        "zydis_revision": manifest["revisions"]["zydis"],
        "zycore_revision": manifest["revisions"]["zycore"],
        "profiles": PROFILES,
        "profiles_settings": manifest["profiles"],
        "attribution": manifest.get("attribution", {}),
        "source_manifest_schema": manifest["schema_version"],
        "record_kinds": ["header", "definition", "operand", "path"],
    }
    lines = [json.dumps(header, sort_keys=True, ensure_ascii=False, separators=(",", ":"))]
    for rec in definition_records + operands + exporter.paths:
        lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
    stats = {"schema_version": SCHEMA_VERSION, "definitions": len(definition_records),
             "operands": len(operands), "paths": len(exporter.paths),
             "profiles": {p: sum(1 for x in exporter.paths if x["profile"] == p) for p in PROFILES}}
    return "\n".join(lines) + "\n", stats


def main() -> int:
    here = pathlib.Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zydis", default=os_environ("LENDIZA_ZYDIS_ROOT"), help="pinned Zydis checkout")
    ap.add_argument("--manifest", default=str(here / "zydis-manifest.json"))
    ap.add_argument("--out", default=str(here.parent / "build" / "zydis-export" / "zydis-rules-v1.jsonl"))
    ap.add_argument("--check", action="store_true", help="read-only freshness check")
    args = ap.parse_args()
    if not args.zydis:
        print("error: --zydis or LENDIZA_ZYDIS_ROOT is required", file=sys.stderr)
        return 2
    try:
        text, stats = export(pathlib.Path(args.zydis), pathlib.Path(args.manifest))
    except gen.GenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    data = text.encode("utf-8")
    out = pathlib.Path(args.out)
    if args.check:
        if not out.is_file():
            print(f"error: missing exported rules: {out}", file=sys.stderr)
            return 1
        if out.read_bytes() != data:
            print(f"error: stale exported rules: {out}", file=sys.stderr)
            return 1
        print("ok: exported rules are up to date")
        return 0
    gen.write_atomic(out, data)
    print(f"wrote {out} ({stats['definitions']} definitions, {stats['operands']} operands, "
          f"{stats['paths']} paths, {len(data)} bytes)")
    return 0


def os_environ(name: str) -> str:
    import os
    return os.environ.get(name, "")


if __name__ == "__main__":
    raise SystemExit(main())
