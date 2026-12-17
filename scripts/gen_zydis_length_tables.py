#!/usr/bin/env python3
"""Generate Lendiza's length-only decoding tables from a pinned Zydis checkout.

Usage:
    python scripts/gen_zydis_length_tables.py --zydis <checkout> [--out include/lendiza_zydis_tables.hpp]
    python scripts/gen_zydis_length_tables.py --zydis <checkout> --check

The source checkout is optional for normal builds.  Only the generated header
is required to build Lendiza.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ZYDIS_COMMIT = "a2278f1d254e492f6a6b39f6cb5d1f5d515659dc"
ZYCORE_COMMIT = "0b2432ced0884fd152b471d97ecf0258ff4d859f"

FILTER_NODES = {
    "FILTER_XOP": 1,
    "FILTER_VEX": 2,
    "FILTER_EMVEX": 3,
    "FILTER_OPCODE": 4,
    "FILTER_MODE": 5,
    "FILTER_MODRM_MOD": 6,
    "FILTER_MODRM_MOD_COMPACT": 7,
    "FILTER_MODRM_REG": 8,
    "FILTER_MODRM_RM": 9,
    "FILTER_PREFIX_GROUP1": 10,
    "FILTER_MANDATORY_PREFIX": 11,
    "FILTER_OPERAND_SIZE": 12,
    "FILTER_ADDRESS_SIZE": 13,
    "FILTER_VECTOR_LENGTH": 14,
    "FILTER_REX_W": 15,
    "FILTER_REX_B": 16,
    "FILTER_MODE_COMPACT": 17,
    "FILTER_MODE_AMD": 18,
    "FILTER_MODE_KNC": 19,
    "FILTER_MODE_MPX": 20,
    "FILTER_MODE_CET": 21,
    "FILTER_MODE_LZCNT": 22,
    "FILTER_MODE_TZCNT": 23,
    "FILTER_MODE_WBNOINVD": 24,
    "FILTER_MODE_CLDEMOTE": 25,
    "FILTER_MODE_IPREFETCH": 28,
    "FILTER_MODE_UD0_COMPAT": 29,
    "FILTER_EVEX_B": 25 - 1,  # overwritten below; kept explicit mapping instead
}
# Correct explicit map (see ZydisDecoderTreeNodeType_ in DecoderData.h).
FILTER_NODES = {
    "FILTER_XOP": 0x01,
    "FILTER_VEX": 0x02,
    "FILTER_EMVEX": 0x03,
    "FILTER_OPCODE": 0x04,
    "FILTER_MODE": 0x05,
    "FILTER_MODRM_MOD": 0x06,
    "FILTER_MODRM_MOD_COMPACT": 0x07,
    "FILTER_MODRM_REG": 0x08,
    "FILTER_MODRM_RM": 0x09,
    "FILTER_PREFIX_GROUP1": 0x0A,
    "FILTER_MANDATORY_PREFIX": 0x0B,
    "FILTER_OPERAND_SIZE": 0x0C,
    "FILTER_ADDRESS_SIZE": 0x0D,
    "FILTER_VECTOR_LENGTH": 0x0E,
    "FILTER_REX_W": 0x0F,
    "FILTER_REX_B": 0x10,
    "FILTER_MODE_COMPACT": 0x11,
    "FILTER_MODE_AMD": 0x12,
    "FILTER_MODE_KNC": 0x13,
    "FILTER_MODE_MPX": 0x14,
    "FILTER_MODE_CET": 0x15,
    "FILTER_MODE_LZCNT": 0x16,
    "FILTER_MODE_TZCNT": 0x17,
    "FILTER_MODE_WBNOINVD": 0x18,
    "FILTER_MODE_CLDEMOTE": 0x19,
    "FILTER_MODE_IPREFETCH": 0x1C,
    "FILTER_MODE_UD0_COMPAT": 0x1D,
    "FILTER_EVEX_B": 0x1A,
    "FILTER_MVEX_E": 0x1B,
}

REGKIND = {
    "ZYDIS_REGKIND_INVALID": 0, "ZYDIS_REGKIND_GPR": 1, "ZYDIS_REGKIND_X87": 2,
    "ZYDIS_REGKIND_MMX": 3, "ZYDIS_REGKIND_VR": 4, "ZYDIS_REGKIND_TMM": 5,
    "ZYDIS_REGKIND_SEGMENT": 6, "ZYDIS_REGKIND_TEST": 7, "ZYDIS_REGKIND_CONTROL": 8,
    "ZYDIS_REGKIND_DEBUG": 9, "ZYDIS_REGKIND_MASK": 10, "ZYDIS_REGKIND_BOUND": 11,
}
MEMOP = {
    "ZYDIS_MEMOP_TYPE_INVALID": 0, "ZYDIS_MEMOP_TYPE_MEM": 1, "ZYDIS_MEMOP_TYPE_AGEN": 2,
    "ZYDIS_MEMOP_TYPE_MIB": 3, "ZYDIS_MEMOP_TYPE_VSIB": 4,
}
MASK_POLICY = {
    "ZYDIS_MASK_POLICY_INVALID": 0, "ZYDIS_MASK_POLICY_ALLOWED": 1,
    "ZYDIS_MASK_POLICY_REQUIRED": 2, "ZYDIS_MASK_POLICY_FORBIDDEN": 3,
}
MVEX_FUNC = {
    "ZYDIS_MVEX_FUNC_IGNORED": 0, "ZYDIS_MVEX_FUNC_INVALID": 1, "ZYDIS_MVEX_FUNC_RC": 2,
    "ZYDIS_MVEX_FUNC_SAE": 3, "ZYDIS_MVEX_FUNC_F_32": 4, "ZYDIS_MVEX_FUNC_I_32": 5,
    "ZYDIS_MVEX_FUNC_F_64": 6, "ZYDIS_MVEX_FUNC_I_64": 7, "ZYDIS_MVEX_FUNC_SWIZZLE_32": 8,
    "ZYDIS_MVEX_FUNC_SWIZZLE_64": 9, "ZYDIS_MVEX_FUNC_SF_32": 10,
    "ZYDIS_MVEX_FUNC_SF_32_BCST": 11, "ZYDIS_MVEX_FUNC_SF_32_BCST_4TO16": 12,
    "ZYDIS_MVEX_FUNC_SF_64": 13, "ZYDIS_MVEX_FUNC_SI_32": 14,
    "ZYDIS_MVEX_FUNC_SI_32_BCST": 15, "ZYDIS_MVEX_FUNC_SI_32_BCST_4TO16": 16,
    "ZYDIS_MVEX_FUNC_SI_64": 17, "ZYDIS_MVEX_FUNC_UF_32": 18,
    "ZYDIS_MVEX_FUNC_UF_64": 19, "ZYDIS_MVEX_FUNC_UI_32": 20,
    "ZYDIS_MVEX_FUNC_UI_64": 21, "ZYDIS_MVEX_FUNC_DF_32": 22,
    "ZYDIS_MVEX_FUNC_DF_64": 23, "ZYDIS_MVEX_FUNC_DI_32": 24,
    "ZYDIS_MVEX_FUNC_DI_64": 25,
}
ENCODINGS = ["LEGACY", "3DNOW", "XOP", "VEX", "EVEX", "MVEX"]
DEF_ARRAY_NAMES = {
    "LEGACY": "ISTR_DEFINITIONS_LEGACY", "3DNOW": "ISTR_DEFINITIONS_3DNOW",
    "XOP": "ISTR_DEFINITIONS_XOP", "VEX": "ISTR_DEFINITIONS_VEX",
    "EVEX": "ISTR_DEFINITIONS_EVEX", "MVEX": "ISTR_DEFINITIONS_MVEX",
}


class GenError(Exception):
    pass


def strip_comments(text: str) -> str:
    out = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise GenError("unterminated block comment")
            out.append(" ")
            i = j + 2
        elif text.startswith("//", i):
            j = text.find("\n", i + 2)
            i = n if j < 0 else j
        elif text[i] in "\"'":
            q = text[i]
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == q:
                    break
                else:
                    j += 1
            if j >= n:
                raise GenError("unterminated string")
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def split_top(text: str) -> list[str]:
    """Split on top-level commas."""
    parts, depth, start, i, n = [], 0, 0, 0, len(text)
    while i < n:
        c = text[i]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def macro_arg(expr: str, name: str) -> str:
    m = re.fullmatch(r"\w+\s*\((.*)\)", expr.strip(), re.S)
    if not m or m.group(1) is None:
        raise GenError(f"expected macro call: {expr!r}")
    return m.group(1)


def extract_array_body(text: str, array_name: str) -> str:
    m = re.search(r"\b" + re.escape(array_name) + r"\b[^=]*=\s*", text)
    if not m:
        raise GenError(f"missing array {array_name}")
    i = m.end()
    if i >= len(text) or text[i] != "{":
        raise GenError(f"array {array_name} does not have an initializer")
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j]
    raise GenError(f"unterminated array {array_name}")


def parse_filter_table(body: str, name: str, cols: int) -> list[list[tuple[int, int]]]:
    tokens = re.findall(r"ZYDIS_(FILTER|DEFINITION)\s*\(([^)]*)\)|(ZYDIS_INVALID)", body)
    flat = []
    for kind, args, inv in tokens:
        if inv:
            flat.append((0, 0))
            continue
        parts = [x.strip() for x in args.split(",")]
        if kind == "FILTER":
            fname = parts[0]
            if fname.startswith("ZYDIS_NODETYPE_"):
                fname = fname[len("ZYDIS_NODETYPE_"):]
            if len(parts) != 2 or fname not in FILTER_NODES:
                raise GenError(f"unsupported filter in {name}: {args}")
            flat.append((FILTER_NODES[fname], int(parts[1], 0)))
        else:
            if len(parts) != 2:
                raise GenError(f"bad definition in {name}: {args}")
            flat.append((0x80 | int(parts[0], 0), int(parts[1], 0)))
    if len(flat) % cols:
        raise GenError(f"filter table {name} has ragged rows")
    return [flat[i:i + cols] for i in range(0, len(flat), cols)]


def parse_const_member(expr: str) -> str:
    return expr.strip()


def map_symbol(x: str) -> int:
    x = x.strip()
    while x.startswith("(") and x.endswith(")"):
        x = x[1:-1].strip()
    if x in REGKIND:
        return REGKIND[x]
    if x in MEMOP:
        return MEMOP[x]
    if x in MASK_POLICY:
        return MASK_POLICY[x]
    if x in MVEX_FUNC:
        return MVEX_FUNC[x]
    try:
        return int(x, 0)
    except ValueError:
        raise GenError(f"unknown enum symbol: {x}")


def parse_definitions(text: str, family: str) -> list[dict]:
    arr = DEF_ARRAY_NAMES[family]
    body = extract_array_body(text, arr)
    entries = []
    # Entries are brace groups at top level.
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i] not in "{":
            i += 1
        if i >= n:
            break
        depth, start = 0, i
        j = i
        while j < n:
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= n:
            raise GenError(f"unterminated definition entry in {arr}")
        chunk = body[start + 1:j]
        entries.append(chunk)
        i = j + 1
    if not entries:
        raise GenError(f"no definition entries in {arr}")
    return entries


def parse_definition_entry(chunk: str, family: str, index: int) -> int:
    """Return one packed u32 definition used by the length decoder."""
    chunk = re.sub(r"ZYDIS_NOTMIN\s*\(([^()]*)\)", r", \1", chunk)
    fields = [x.strip() for x in split_top(chunk) if x.strip()]
    expected = {"LEGACY": 31, "3DNOW": 20, "XOP": 21, "VEX": 25, "EVEX": 32, "MVEX": 28}
    if len(fields) != expected[family]:
        raise GenError(
            f"{family} definition {index}: expected {expected[family]} fields, got {len(fields)}: {fields}"
        )

    safe_chars = re.compile(r"^[0-9A-Za-z_()|<>+\s]+$")

    def eval_int(expr: str) -> int:
        expr = expr.strip()
        for sym, value in sorted(
            {**REGKIND, **MEMOP, **MASK_POLICY, **MVEX_FUNC}.items(),
            key=lambda kv: -len(kv[0]),
        ):
            expr = re.sub(r"\b" + sym + r"\b", str(value), expr)
        expr = expr.replace("ZYAN_TRUE", "1").replace("ZYAN_FALSE", "0")
        if not safe_chars.match(expr):
            raise GenError(f"unsafe definition expression: {expr!r}")
        try:
            return int(eval(expr, {"__builtins__": {}}, {}))
        except Exception as exc:
            raise GenError(f"cannot evaluate definition expression {expr!r}: {exc}")

    def truth(expr: str) -> bool:
        return bool(eval_int(expr))

    operand_size_map = eval_int(fields[4]) & 0x7
    address_size_map = eval_int(fields[5]) & 0x3
    op_reg = eval_int(fields[14]) & 0x1F
    op_rm = eval_int(fields[15]) & 0x1F
    requires_protected = truth(fields[7])
    no_compat = truth(fields[8])
    accepts_lock = False
    op_ndsndd = 0
    is_gather = False
    no_source_dest = False
    no_source_source = False
    accepts_zero_mask = False
    mask_policy = 0
    functionality = 0
    if family == "LEGACY":
        accepts_lock = truth(fields[21])
    elif family == "3DNOW":
        pass
    elif family == "XOP":
        op_ndsndd = eval_int(fields[20]) & 0x1F
    elif family == "VEX":
        op_ndsndd = eval_int(fields[20]) & 0x1F
        is_gather = truth(fields[21])
        no_source_dest = truth(fields[22])
        no_source_source = truth(fields[23])
    elif family == "EVEX":
        op_ndsndd = eval_int(fields[20]) & 0x1F
        is_gather = truth(fields[21])
        no_source_dest = truth(fields[22])
        no_source_source = truth(fields[23])
        mask_policy = eval_int(fields[28]) & 0x3
        accepts_zero_mask = truth(fields[29])
    elif family == "MVEX":
        op_ndsndd = eval_int(fields[20]) & 0x1F
        is_gather = truth(fields[21])
        functionality = eval_int(fields[24]) & 0x1F
        mask_policy = eval_int(fields[25]) & 0x3

    # Packed definition layout (uint64):
    #  0..4 op_reg | 5..9 op_rm | 10..14 op_ndsndd
    #  15..17 operand_size_map | 18..19 address_size_map
    #  20 requires_protected | 21 no_compat | 22 accepts_lock
    #  23 is_gather | 24 no_source_dest | 25 no_source_source
    #  26 accepts_zero_mask | 27..28 mask_policy | 29..33 functionality
    packed = op_reg | (op_rm << 5) | (op_ndsndd << 10)
    packed |= (operand_size_map & 0x7) << 15
    packed |= (address_size_map & 0x3) << 18
    packed |= (1 << 20) if requires_protected else 0
    packed |= (1 << 21) if no_compat else 0
    packed |= (1 << 22) if accepts_lock else 0
    packed |= (1 << 23) if is_gather else 0
    packed |= (1 << 24) if no_source_dest else 0
    packed |= (1 << 25) if no_source_source else 0
    packed |= (1 << 26) if accepts_zero_mask else 0
    packed |= (mask_policy & 0x3) << 27
    packed |= (functionality & 0x1F) << 29
    return packed


def parse_encodings(zydis_root: pathlib.Path) -> list[tuple[int, list[int], list[int], list[int]]]:
    path = zydis_root / "src" / "Generated" / "InstructionEncodings.inc"
    if not path.is_file():
        raise GenError(f"missing instruction encoding source: {path}")
    text = strip_comments(path.read_text(encoding="utf-8-sig"))
    body = extract_array_body(text, "INSTR_ENCODINGS")
    rows = [r for r in split_top(body) if r.strip()]
    flag_bits = {
        "ZYDIS_INSTR_ENC_FLAG_HAS_MODRM": 0x01,
        "ZYDIS_INSTR_ENC_FLAG_HAS_DISP": 0x02,
        "ZYDIS_INSTR_ENC_FLAG_HAS_IMM0": 0x04,
        "ZYDIS_INSTR_ENC_FLAG_HAS_IMM1": 0x08,
        "ZYDIS_INSTR_ENC_FLAG_FORCE_REG_FORM": 0x10,
    }
    out = []
    for row in rows:
        parts = split_top(row.strip()[1:-1])
        if len(parts) != 3:
            raise GenError(f"unexpected instruction encoding row: {row!r}")
        flags_expr = parts[0].replace(" ", "")
        flags = 0
        if flags_expr != "0":
            for tok in flags_expr.split("|"):
                if tok not in flag_bits:
                    raise GenError(f"unknown encoding flag: {tok}")
                flags |= flag_bits[tok]
        nums = [int(x, 0) for x in re.findall(r"(?<![A-Za-z0-9_])(0x[0-9A-Fa-f]+|\d+)(?![A-Za-z0-9_])", ",".join(parts[1:]))]
        if len(nums) != 9:
            raise GenError(f"unexpected encoding sizes in row: {row!r} ({nums})")
        out.append((flags, nums[0:3], nums[3:6], nums[6:9]))
    if not out:
        raise GenError("empty instruction encoding table")
    return out


def load_manifest(manifest_path: pathlib.Path) -> dict:
    if not manifest_path.is_file():
        raise GenError(f"missing reference manifest: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GenError(f"cannot read manifest {manifest_path}: {exc}")
    if manifest.get("schema_version") != 1:
        raise GenError(f"unsupported manifest schema version: {manifest.get('schema_version')!r}")
    if manifest.get("revisions", {}).get("zydis") != ZYDIS_COMMIT:
        raise GenError("manifest Zydis revision does not match the generator")
    if manifest.get("revisions", {}).get("zycore") != ZYCORE_COMMIT:
        raise GenError("manifest Zycore revision does not match the generator")
    profiles = manifest.get("profiles", {})
    expected_profiles = {
        "legacy32": {"machine_mode": "ZYDIS_MACHINE_MODE_LEGACY_32", "stack_width": "ZYDIS_STACK_WIDTH_32"},
        "long64": {"machine_mode": "ZYDIS_MACHINE_MODE_LONG_64", "stack_width": "ZYDIS_STACK_WIDTH_64"},
    }
    if profiles != expected_profiles:
        raise GenError("manifest decoder profiles do not match the pinned LEGACY_32/LONG_64 settings")
    if not isinstance(manifest.get("inputs"), list) or not manifest["inputs"]:
        raise GenError("manifest lists no reference inputs")
    return manifest


def verify_inputs(zydis_root: pathlib.Path, manifest: dict) -> None:
    """Check revisions, hashes and required generator inputs before publishing."""
    def git_head(path: pathlib.Path) -> str | None:
        if not (path / ".git").exists():
            return None
        try:
            return subprocess.check_output(
                ["git", "-C", str(path), "rev-parse", "HEAD"],
                text=True, stderr=subprocess.STDOUT,
            ).strip()
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "output", str(exc)).strip()
            raise GenError(f"cannot verify git revision of {path}: {detail}")

    head = git_head(zydis_root)
    if head is not None and head != manifest["revisions"]["zydis"]:
        raise GenError(f"Zydis revision drift at {zydis_root}: expected "
                       f"{manifest['revisions']['zydis']}, got {head}")
    zycore = zydis_root / "dependencies" / "zycore"
    zy_head = git_head(zycore)
    if zy_head is not None and zy_head != manifest["revisions"]["zycore"]:
        raise GenError(f"Zycore revision drift at {zycore}: expected "
                       f"{manifest['revisions']['zycore']}, got {zy_head}")
    generator_inputs = set(manifest.get("generator_inputs", []))
    listed: set[str] = set()
    for item in manifest["inputs"]:
        rel = item.get("path")
        if not isinstance(rel, str) or not rel or pathlib.PurePath(rel).is_absolute() or ".." in pathlib.PurePath(rel).parts:
            raise GenError(f"invalid manifest input path: {rel!r}")
        path = zydis_root / rel
        if not path.is_file():
            raise GenError(f"missing reference input: {rel}")
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != item.get("sha256"):
            raise GenError(f"modified reference input: {rel} (sha256 {digest}, expected {item.get('sha256')})")
        if "size" in item and len(data) != item["size"]:
            raise GenError(f"modified reference input size: {rel}")
        listed.add(rel)
    missing_generator_inputs = generator_inputs - listed
    if missing_generator_inputs:
        raise GenError(f"manifest omits generator inputs: {sorted(missing_generator_inputs)}")
    for rel in ("src/Generated/DecoderTables.inc", "src/Generated/InstructionDefinitions.inc",
                "src/Generated/InstructionEncodings.inc"):
        if rel not in listed:
            raise GenError(f"required generator input is not hashed by the manifest: {rel}")


def generate(zydis_root: pathlib.Path, manifest: dict) -> str:
    verify_inputs(zydis_root, manifest)
    tables_path = zydis_root / "src" / "Generated" / "DecoderTables.inc"
    defs_path = zydis_root / "src" / "Generated" / "InstructionDefinitions.inc"
    if not tables_path.is_file():
        raise GenError(f"missing Zydis table source: {tables_path}")
    if not defs_path.is_file():
        raise GenError(f"missing Zydis definition source: {defs_path}")
    ttext = strip_comments(tables_path.read_text(encoding="utf-8-sig"))
    dtext = strip_comments(defs_path.read_text(encoding="utf-8-sig"))

    tables: dict[str, list[list[tuple[int, int]]]] = {}
    for m in re.finditer(
        r"const\s+ZydisDecoderTreeNode\s+(FILTERS_[A-Z0-9_]+)\s*\[\s*\]\s*\[\s*(\d+)\s*\]\s*=\s*\{(.*?)\n\s*\};",
        ttext,
        re.S,
    ):
        name, cols, body = m.group(1), int(m.group(2)), m.group(3)
        short = name[len("FILTERS_"):]
        if short == "MODE_CENTAUR":
            continue
        if "FILTER_" + short not in FILTER_NODES:
            raise GenError(f"unhandled filter table: {name}")
        tables[short] = parse_filter_table(body, name, cols)
    needed = {k[len("FILTER_"):] for k in FILTER_NODES}
    missing = needed - set(tables)
    if missing:
        raise GenError(f"missing filter tables: {sorted(missing)}")

    defs: dict[str, list[int]] = {}
    for family in ENCODINGS:
        chunks = parse_definitions(dtext, family)
        defs[family] = [parse_definition_entry(c, family, i) for i, c in enumerate(chunks)]
    encodings = parse_encodings(zydis_root)

    out: list[str] = []
    w = out.append
    w("/* Generated by scripts/gen_zydis_length_tables.py. Do not edit. */")
    w("/* Source: Zydis " + manifest["revisions"]["zydis"] + " + Zycore " +
      manifest["revisions"]["zycore"] + " (input manifest schema " +
      str(manifest["schema_version"]) + "). */")
    w("/* Profiles: legacy32 ZYDIS_MACHINE_MODE_LEGACY_32/STACK_WIDTH_32; "
      "long64 ZYDIS_MACHINE_MODE_LONG_64/STACK_WIDTH_64. */")
    w("/* Generated data is length-only: selector paths, packed legality constraints and field sizes. */")
    w("#ifndef LENDIZA_ZYDIS_TABLES_HPP")
    w("#define LENDIZA_ZYDIS_TABLES_HPP")
    w("")
    w("#include <stdint.h>")
    w("")
    w("namespace lendiza::zydis_tables {")
    w("")
    w("enum NodeType : uint8_t {")
    w("    NODE_INVALID = 0x00,")
    order = [
        ("FILTER_XOP", 0x01), ("FILTER_VEX", 0x02), ("FILTER_EMVEX", 0x03),
        ("FILTER_OPCODE", 0x04), ("FILTER_MODE", 0x05), ("FILTER_MODRM_MOD", 0x06),
        ("FILTER_MODRM_MOD_COMPACT", 0x07), ("FILTER_MODRM_REG", 0x08),
        ("FILTER_MODRM_RM", 0x09), ("FILTER_PREFIX_GROUP1", 0x0A),
        ("FILTER_MANDATORY_PREFIX", 0x0B), ("FILTER_OPERAND_SIZE", 0x0C),
        ("FILTER_ADDRESS_SIZE", 0x0D), ("FILTER_VECTOR_LENGTH", 0x0E),
        ("FILTER_REX_W", 0x0F), ("FILTER_REX_B", 0x10), ("FILTER_MODE_COMPACT", 0x11),
        ("FILTER_MODE_AMD", 0x12), ("FILTER_MODE_KNC", 0x13), ("FILTER_MODE_MPX", 0x14),
        ("FILTER_MODE_CET", 0x15), ("FILTER_MODE_LZCNT", 0x16), ("FILTER_MODE_TZCNT", 0x17),
        ("FILTER_MODE_WBNOINVD", 0x18), ("FILTER_MODE_CLDEMOTE", 0x19),
        ("FILTER_EVEX_B", 0x1A), ("FILTER_MVEX_E", 0x1B),
        ("FILTER_MODE_IPREFETCH", 0x1C), ("FILTER_MODE_UD0_COMPAT", 0x1D),
    ]
    for name, value in order:
        w(f"    NODE_{name[7:]} = 0x{value:02X},")
    w("    NODE_DEFINITION_MASK = 0x80")
    w("};")
    w("")
    w("struct FilterTable {")
    w("    const uint32_t* nodes;")
    w("    uint16_t rows;")
    w("    uint16_t cols;")
    w("};")
    w("")
    for name, value in order:
        short = name[7:]
        rows = tables[short]
        cols = len(rows[0])
        flat = [node for row in rows for node in row]
        w(f"static const uint32_t kFilter_{short}[{len(flat)}] = {{")
        line = "    "
        for node in flat:
            ntype, nvalue = node
            text = f"0x{((ntype << 16) | nvalue):06X}u, "
            if len(line) + len(text) > 100:
                w(line.rstrip())
                line = "    "
            line += text
        if line.strip():
            w(line.rstrip())
        w("};")
        w("")
    w("static const FilterTable kTables[0x20] = {")
    index = {value: name[7:] for name, value in order}
    for t in range(0x20):
        if t in index:
            rows = tables[index[t]]
            w(f"    {{ kFilter_{index[t]}, {len(rows)}, {len(rows[0])} }},")
        else:
            w("    { nullptr, 0, 0 },")
    w("};")
    w("")
    w("static inline void GetChildNode(uint8_t type, uint16_t value, uint16_t index,") 
    w("                                uint8_t& out_type, uint16_t& out_value) noexcept")
    w("{")
    w("    out_type = NODE_INVALID;")
    w("    out_value = 0;")
    w("    if (type >= 0x20) return;")
    w("    const FilterTable& t = kTables[type];")
    w("    if (!t.nodes || value >= t.rows || index >= t.cols) return;")
    w("    const uint32_t n = t.nodes[static_cast<size_t>(value) * t.cols + index];")
    w("    if (!n) return;")
    w("    out_type = static_cast<uint8_t>(n >> 16);")
    w("    out_value = static_cast<uint16_t>(n);")
    w("}")
    w("")
    w("inline const FilterTable& GetTable(uint8_t type) noexcept { return kTables[type]; }")
    w("")
    for family in ENCODINGS:
        arr = defs[family]
        w(f"static const uint64_t kDefinitions_{family}[{len(arr)}] = {{")
        line = "    "
        for val in arr:
            text = f"0x{val:09X}ull, "
            if len(line) + len(text) > 100:
                w(line.rstrip())
                line = "    "
            line += text
        if line.strip():
            w(line.rstrip())
        w("};")
        w("")
    w("struct DefinitionTable {")
    w("    const uint64_t* defs;")
    w("    uint16_t count;")
    w("};")
    w("static const DefinitionTable kDefinitionTables[6] = {")
    for family in ENCODINGS:
        w(f"    {{ kDefinitions_{family}, {len(defs[family])} }},")
    w("};")
    w("")
    w("struct EncodingInfo {")
    w("    uint8_t flags;")
    w("    uint8_t disp[3];")
    w("    uint8_t imm[2][3];")
    w("};")
    w(f"static const EncodingInfo kEncodings[{len(encodings)}] = {{")
    for flags, disp, imm0, imm1 in encodings:
        d = ", ".join(str(x) for x in disp)
        a = ", ".join(str(x) for x in imm0)
        b = ", ".join(str(x) for x in imm1)
        w(f"    {{ 0x{flags:02X}, {{ {d} }}, {{ {{ {a} }}, {{ {b} }} }} }},")
    w("};")
    w("")
    w("} // namespace lendiza::zydis_tables")
    w("")
    w("#endif /* LENDIZA_ZYDIS_TABLES_HPP */")
    w("")
    return "\n".join(out)


def write_atomic(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    tmp = pathlib.Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def check_output(path: pathlib.Path, data: bytes) -> str | None:
    """Read-only freshness/obsolete check; returns an error or None."""
    if not path.is_file():
        return f"missing generated header: {path}"
    if path.read_bytes() != data:
        return f"stale generated header: {path}"
    obsolete = []
    for candidate in sorted(path.parent.glob("lendiza_zydis_*_tables.hpp")):
        if candidate.resolve() != path.resolve():
            obsolete.append(candidate.name)
    for candidate in sorted(path.parent.glob("lendiza_zydis_tables.hpp.tmp*")):
        obsolete.append(candidate.name)
    if obsolete:
        return f"obsolete generated outputs: {', '.join(obsolete)}"
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zydis", default=os.environ.get("LENDIZA_ZYDIS_ROOT", ""),
                    help="path to the pinned Zydis checkout")
    ap.add_argument("--out", default=str(pathlib.Path(__file__).resolve().parent.parent / "include" /
                                         "lendiza_zydis_tables.hpp"),
                    help="generated header path")
    ap.add_argument("--manifest",
                    default=str(pathlib.Path(__file__).resolve().parent / "zydis-manifest.json"),
                    help="pinned reference input manifest")
    ap.add_argument("--check", action="store_true",
                    help="verify the header is current without modifying files")
    args = ap.parse_args()
    if not args.zydis:
        print("error: --zydis or LENDIZA_ZYDIS_ROOT is required", file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(pathlib.Path(args.manifest))
        text = generate(pathlib.Path(args.zydis), manifest)
    except GenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    data = text.encode("utf-8")
    out_path = pathlib.Path(args.out)
    if args.check:
        problem = check_output(out_path, data)
        if problem is not None:
            print(f"error: {problem}", file=sys.stderr)
            return 1
        print(f"ok: {out_path} is up to date ({len(data)} bytes)")
        return 0
    write_atomic(out_path, data)
    print(f"wrote {out_path} ({len(data)} bytes)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
