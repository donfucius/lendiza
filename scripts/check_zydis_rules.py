#!/usr/bin/env python3
"""Independent offline reader/validator for zydis-rules-v1.jsonl.

This consumer never parses Lendiza headers and does not link either decoder.
It joins path definition references to exported definitions/operands.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

SCHEMA_VERSION = 1
KNOWN_KINDS = {"header", "definition", "operand", "path"}
KNOWN_SELECTORS = {
    "XOP", "VEX", "EMVEX", "OPCODE", "MODE", "MODRM_MOD", "MODRM_MOD_COMPACT",
    "MODRM_REG", "MODRM_RM", "PREFIX_GROUP1", "MANDATORY_PREFIX", "OPERAND_SIZE",
    "ADDRESS_SIZE", "VECTOR_LENGTH", "REX_W", "REX_B", "MODE_COMPACT", "MODE_AMD",
    "MODE_KNC", "MODE_MPX", "MODE_CET", "MODE_LZCNT", "MODE_TZCNT", "MODE_WBNOINVD",
    "MODE_CLDEMOTE", "EVEX_B", "MVEX_E", "MODE_IPREFETCH", "MODE_UD0_COMPAT",
}


def load(path: pathlib.Path) -> list[dict]:
    records = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}")
        if not isinstance(rec, dict):
            raise ValueError(f"{path}:{lineno}: record is not an object")
        records.append(rec)
    return records


def validate(records: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    if not records or records[0].get("kind") != "header":
        raise ValueError("missing header record")
    header = records[0]
    version = header.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ValueError(f"incompatible schema version {version!r}; expected {SCHEMA_VERSION}")
    definitions, operands, paths = [], [], []
    seen_defs: set[tuple[object, object]] = set()
    seen_ops: set[object] = set()
    seen_paths: dict[str, str] = {}
    for rec in records:
        kind = rec.get("kind")
        if kind not in KNOWN_KINDS:
            raise ValueError(f"unsupported rule kind {kind!r}")
        if rec.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"record kind {kind!r} has incompatible schema version")
        if kind == "definition":
            key = (rec.get("encoding_family"), rec.get("index"))
            if key in seen_defs:
                raise ValueError(f"duplicate definition reference {key}")
            seen_defs.add(key)
            definitions.append(rec)
        elif kind == "operand":
            if rec.get("index") in seen_ops:
                raise ValueError(f"duplicate operand index {rec.get('index')!r}")
            seen_ops.add(rec.get("index"))
            encoding = rec.get("encoding")
            implicit = rec.get("implicit")
            if encoding is not None and (not isinstance(encoding, str) or not encoding
                                         or encoding != encoding.strip() or "}" in encoding):
                raise ValueError(f"malformed operand encoding at index {rec.get('index')!r}")
            if implicit is None:
                if encoding is None:
                    raise ValueError(f"operand {rec.get('index')!r} has neither encoding nor implicit data")
            elif (encoding is not None or not isinstance(implicit, dict)
                  or implicit.get("kind") not in {"reg", "mem", "id"}):
                raise ValueError(f"malformed implicit operand at index {rec.get('index')!r}")
            operands.append(rec)
        elif kind == "path":
            paths.append(rec)
            if not isinstance(rec.get("path_id"), str) or not rec["path_id"]:
                raise ValueError(f"path without an id in profile {rec.get('profile')!r}")
            canonical = json.dumps(rec, sort_keys=True, separators=(",", ":"))
            previous = seen_paths.get(rec["path_id"])
            if previous is not None and previous != canonical:
                raise ValueError(f"conflicting path records for {rec['path_id']}")
            seen_paths[rec["path_id"]] = canonical
            selectors = rec.get("selectors", [])
            if not isinstance(selectors, list):
                raise ValueError(f"selection path is not ordered: {rec['path_id']}")
            for position, selector in enumerate(selectors):
                if not isinstance(selector, dict) or "index" not in selector:
                    raise ValueError(f"malformed selector at {position} in path {rec['path_id']}")
                node = selector.get("node")
                if node not in KNOWN_SELECTORS:
                    raise ValueError(f"unknown selector {node!r} at {position} in path {rec['path_id']}")
                try:
                    int(selector["index"])
                except (TypeError, ValueError):
                    raise ValueError(f"non-integer selector index at {position} in path {rec['path_id']}")
            layout = rec.get("layout")
            if not isinstance(layout, dict):
                raise ValueError(f"missing layout in path {rec['path_id']}")
            if bool(layout.get("flags", 0) & 1) != bool(layout.get("has_modrm")):
                raise ValueError(f"conflicting ModR/M layout in path {rec['path_id']}")
    defs = {(d.get("encoding_family"), d.get("index")): d for d in definitions}
    ops = {o.get("index"): o for o in operands}
    for rec in paths:
        ref = rec.get("definition_ref", {})
        key = (ref.get("encoding_family"), ref.get("family_local_index"))
        if key not in defs:
            raise ValueError(f"unresolved definition reference {key} in path {rec.get('path_id')}: "
                             f"{rec.get('profile')}")
        d = defs[key]
        start = d.get("operand_reference", 0)
        count = d.get("operand_count", 0)
        if count and ops and any(i not in ops for i in range(start, start + count)):
            raise ValueError(f"unresolved operand reference {start}+{count} in {key}")
    return definitions, operands, paths


def equal_length_groups(definitions: list[dict], paths: list[dict]) -> list[dict]:
    """Show metadata still recoverable when selector paths share a layout.

    This is an offline metadata probe, not a claim that every concrete prefix
    variant has equal length.  Distinct definition refs survive the length
    projection and retain mnemonic, ISA and operand metadata.
    """
    by_key = {(d["encoding_family"], d["index"]): d for d in definitions}
    groups: dict[tuple, set[tuple[str, int]]] = {}
    for rec in paths:
        if rec.get("profile") not in ("legacy32", "long64"):
            continue
        layout = rec.get("layout", {})
        signature = (
            rec.get("profile"), rec.get("encoding_info_class"),
            layout.get("flags"), tuple(layout.get("displacement_sizes", [])),
            tuple(tuple(x) for x in layout.get("immediate_sizes", [])),
        )
        ref = rec.get("definition_ref", {})
        key = (ref.get("encoding_family"), ref.get("family_local_index"))
        if key in by_key:
            groups.setdefault(signature, set()).add(key)
    out = []
    for signature, keys in sorted(groups.items(), key=lambda kv: str(kv[0])):
        if len(keys) < 2:
            continue
        defs = [by_key[k] for k in sorted(keys, key=str)]
        if len({d.get("mnemonic") for d in defs}) < 2:
            continue
        out.append({"signature": signature, "definitions": defs})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rules", required=True, type=pathlib.Path)
    ap.add_argument("--query", help="FAMILY:INDEX lookup")
    ap.add_argument("--same-length", action="store_true",
                    help="show definitions whose path layout shares a lambda-like tail")
    args = ap.parse_args()
    try:
        records = load(args.rules)
        definitions, operands, paths = validate(records)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    by_key = {(d["encoding_family"], d["index"]): d for d in definitions}
    op_by_index = {o["index"]: o for o in operands}
    if args.same_length:
        groups = equal_length_groups(definitions, paths)
        if not groups:
            print("error: no shared-layout definitions with distinct mnemonics", file=sys.stderr)
            return 1
        for group in groups[:10]:
            print(json.dumps(group, sort_keys=True))
        return 0
    if args.query:
        try:
            family, index = args.query.rsplit(":", 1)
            d = by_key[(family, int(index, 0))]
        except (KeyError, ValueError):
            print(f"error: unresolved definition reference {args.query}", file=sys.stderr)
            return 1
        start = d.get("operand_reference", 0)
        d = dict(d)
        d["operands"] = [op_by_index.get(i) for i in range(start, start + d.get("operand_count", 0))]
        print(json.dumps(d, sort_keys=True, indent=2))
        return 0
    print(f"ok: schema {SCHEMA_VERSION}, {len(definitions)} definitions, {len(operands)} operands, "
          f"{len(paths)} paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
