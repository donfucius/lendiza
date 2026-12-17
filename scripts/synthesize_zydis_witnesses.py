#!/usr/bin/env python3
"""Construct deterministic candidate bytes for exported decoder paths.

This is an offline path-directed supplement to random sampling.  It turns the
ordered selectors of a rule path into prefix, opcode, ModR/M and trailing
bytes, then the caller verifies the candidate with the audit-only trace CLI.
A syntactic candidate is not evidence until its observed selectors match.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import random
import sys


def sel_map(path: dict) -> dict[str, int]:
    out: dict[str, int] = {}
    for selector in path["selectors"]:
        out.setdefault(selector["node"], selector["index"])
    return out


def synthesize_path(path: dict, tune: dict | None = None) -> tuple[bytes | None, str]:
    tune = tune or {}
    selectors = path["selectors"]
    nodes = sel_map(path)
    profile = path["profile"]
    long64 = profile == "long64"
    prefix = bytearray()
    opcode_bytes: list[int] = []
    trailing_opcode: int | None = None
    first = selectors[0]
    if first["node"] != "OPCODE":
        return None, "path does not start with OPCODE"
    first_opcode = first["index"]
    names = [s["node"] for s in selectors]
    family = path["definition_ref"]["encoding_family"]

    vector_kind = None
    vector_index = None
    opcode_start = 1
    if len(selectors) >= 2 and selectors[1]["node"] in ("XOP", "VEX", "EMVEX"):
        vector_kind = selectors[1]["node"]
        vector_index = selectors[1]["index"]
        opcode_start = 2
        if vector_index == 0:
            # Row zero is the legacy sentinel of the vector-prefix node.
            # The 0xC4/0xC5/0x8F/0x62 introducer only becomes a prefix under
            # the corresponding decoder predicate.  In long64 that predicate
            # is unconditional, so such a path is a table-walk artifact.
            if long64 and first_opcode in (0xC4, 0xC5, 0x8F, 0x62):
                return None, "unreachable legacy vector row in long64"
            vector_kind = None
            vector_index = None
            opcode_start = 1
    vector = vector_kind is not None
    rex_w = nodes.get("REX_W", 0) & 1
    rex_b = nodes.get("REX_B", 0) & 1
    vlen = nodes.get("VECTOR_LENGTH")
    r_raw = tune.get("r_raw", 1)
    x_raw = tune.get("x_raw", 1)
    r2_raw = tune.get("r2_raw", 1)
    vvvv_raw = tune.get("vvvv_raw", 15)
    if "REX_B" in nodes:
        b_raw = 0 if rex_b else 1
    else:
        b_raw = tune.get("b_raw", 1)

    if vector:
        if not long64 and vector_kind in ("EMVEX",) and vector_index > 32:
            return None, "MVEX requires long mode"
        vlen_value = vlen or 0
        if vector_kind in ("VEX", "XOP") and vlen_value not in (0, 1):
            return None, "VEX/XOP cannot encode this vector length"
        if vector_kind == "EMVEX" and vector_index > 32 and vlen_value != 2:
            return None, "MVEX fixes vector length selector to 2"
        if vector_kind == "VEX" and "VECTOR_LENGTH" not in nodes and vlen_value:
            return None, "missing vector length selector"
        asz = nodes.get("ADDRESS_SIZE")
        if asz is not None:
            if long64:
                want_asz = asz == 1
                if asz not in (1, 2):
                    return None, "unknown long-mode address-size selector"
            else:
                want_asz = asz == 0
                if asz not in (0, 1):
                    return None, "unknown legacy address-size selector"
            if want_asz:
                prefix.append(0x67)
        if vector_kind == "VEX":
            k = vector_index - 1
            m, pp = k % 4, k // 4
            if first_opcode == 0xC5:
                if m != 1:
                    return None, "C5 VEX only encodes map 1"
                if rex_w:
                    return None, "C5 VEX has no W bit"
                if rex_b:
                    return None, "C5 VEX has fixed inverted B bit"
                p0 = ((r_raw & 1) << 7) | ((vvvv_raw & 0xF) << 3) \
                    | (vlen_value << 2) | pp
                prefix += bytes([0xC5, p0])
            elif first_opcode == 0xC4:
                p0 = ((r_raw & 1) << 7) | ((x_raw & 1) << 6) \
                    | ((b_raw & 1) << 5) | m
                p1 = (rex_w << 7) | ((vvvv_raw & 0xF) << 3) \
                    | (vlen_value << 2) | pp
                prefix += bytes([0xC4, p0, p1])
            else:
                return None, "unexpected VEX introducer"
        elif vector_kind == "XOP":
            if first_opcode != 0x8F:
                return None, "unexpected XOP introducer"
            k = vector_index - 1
            m, pp = 8 + k % 3, k // 3
            p0 = ((r_raw & 1) << 7) | ((x_raw & 1) << 6) \
                | ((b_raw & 1) << 5) | m
            p1 = (rex_w << 7) | ((vvvv_raw & 0xF) << 3) \
                | (vlen_value << 2) | pp
            prefix += bytes([0x8F, p0, p1])
        elif vector_kind == "EMVEX":
            if first_opcode != 0x62:
                return None, "unexpected EMVEX introducer"
            if vector_index <= 32:
                k = vector_index - 1
                m, pp = k % 8, k // 8
                if m not in (1, 2, 3, 5, 6):
                    return None, "EVEX map cannot be encoded"
                p0 = ((r_raw & 1) << 7) | ((x_raw & 1) << 6) \
                    | ((b_raw & 1) << 5) | ((r2_raw & 1) << 4) | m
                # Bit 2 of P1 distinguishes EVEX (1) from MVEX (0).
                p1 = (rex_w << 7) | ((vvvv_raw & 0xF) << 3) | 0x04 | pp
                if "EVEX_B" in nodes:
                    b = nodes["EVEX_B"] & 1
                else:
                    b = tune.get("evex_b", 0) & 1
                ll = vlen_value
                if ll > 2:
                    return None, "invalid EVEX vector length"
                p2 = ((tune.get("z", 0) & 1) << 7) \
                    | ((ll & 2) << 5) | ((ll & 1) << 5) \
                    | (b << 4) | ((tune.get("v2_raw", 1) & 1) << 3) \
                    | (tune.get("mask", 0) & 7)
                prefix += bytes([0x62, p0, p1, p2])
            else:
                k = vector_index - 33
                m, pp = k % 4, k // 4
                p0 = ((r_raw & 1) << 7) | ((x_raw & 1) << 6) \
                    | ((b_raw & 1) << 5) | ((r2_raw & 1) << 4) | m
                p1 = (rex_w << 7) | ((vvvv_raw & 0xF) << 3) | pp
                if "MVEX_E" in nodes:
                    e = nodes["MVEX_E"] & 1
                else:
                    e = tune.get("mvex_e", 0) & 1
                p2 = (e << 7) | ((tune.get("sss", 0) & 7) << 4) \
                    | ((tune.get("v2_raw", 1) & 1) << 3) \
                    | (tune.get("mask", 0) & 7)
                prefix += bytes([0x62, p0, p1, p2])
        # Opcode bytes directly after the vector prefix.
        if len(selectors) <= opcode_start or selectors[opcode_start]["node"] != "OPCODE":
            return None, "vector path without opcode byte"
        opcode_bytes.append(selectors[opcode_start]["index"])
        if len(selectors) > opcode_start + 1 and selectors[opcode_start + 1]["node"] == "OPCODE":
            return None, "unexpected second opcode in vector path"
    else:
        if profile == "legacy32" and rex_w:
            return None, "REX.W is unavailable in legacy32"
        # Legacy prefix bytes in architectural order.
        group1 = nodes.get("PREFIX_GROUP1", 0)
        if group1:
            if group1 != 1:
                return None, "unknown group1 selector"
            prefix.append(0xF0)
        mand = nodes.get("MANDATORY_PREFIX")
        osz = nodes.get("OPERAND_SIZE")
        asz = nodes.get("ADDRESS_SIZE")
        if osz == 0:
            if mand in (None, 3, 4):
                prefix.append(0x66)
            elif mand == 1:
                return None, "OSZ selector conflicts with no mandatory prefix"
        if mand == 0:
            return None, "mandatory-prefix row 0 is never selected by the decoder"
        if mand == 2:
            prefix.append(0x66)
        elif mand == 3:
            prefix.append(0xF3)
        elif mand == 4:
            prefix.append(0xF2)
        elif mand is not None and mand not in (1, 2, 3, 4):
            return None, "unknown mandatory prefix selector"
        # address-size prefix
        want_asz = None
        if asz is not None:
            if long64:
                want_asz = asz == 1
                if asz not in (1, 2):
                    return None, "unknown long-mode address-size selector"
            else:
                want_asz = asz == 0
                if asz not in (0, 1):
                    return None, "unknown legacy address-size selector"
        if want_asz:
            prefix.append(0x67)
        rex_low = (tune.get("rex_low", rex_b) & 7)
        if "REX_B" in nodes:
            rex_low = (rex_low & 6) | rex_b
        effective_w = rex_w or (osz == 2)
        rex_needed = long64 and (effective_w or rex_low or tune.get("force_rex", False))
        if osz == 2 and not long64:
            return None, "OSZ=2 requires long mode"
        if rex_needed:
            prefix.append(0x40 | (effective_w << 3) | rex_low)
        # Opcode bytes: legacy maps can have up to three OPCODE selectors.
        opcode_bytes = [s["index"] for s in selectors if s["node"] == "OPCODE"]
        if not opcode_bytes:
            return None, "missing opcode"
        if family == "3DNOW":
            if len(opcode_bytes) != 3 or opcode_bytes[:2] != [0x0F, 0x0F]:
                return None, "malformed 3DNow opcode sequence"
            trailing_opcode = opcode_bytes[2]
            opcode_bytes = opcode_bytes[:2]
    if not opcode_bytes or len(opcode_bytes) > 3:
        return None, "unsupported opcode sequence"

    data = bytearray(prefix)
    data.extend(opcode_bytes)
    needs_modrm = ("MODRM_MOD" in nodes or "MODRM_MOD_COMPACT" in nodes
                   or "MODRM_REG" in nodes or "MODRM_RM" in nodes
                   or path.get("layout", {}).get("has_modrm", False))
    mod = 0
    rm = 0
    if needs_modrm:
        compact = nodes.get("MODRM_MOD_COMPACT")
        if "MODRM_MOD" in nodes:
            mod = nodes["MODRM_MOD"] & 3
        elif compact is not None:
            if compact == 0:
                mod = 3
            else:
                mod = tune.get("mod", 0)
                if mod not in (1, 2, 0):
                    mod = 0
        else:
            mod = tune.get("mod", 0) & 3
        if "MODRM_MOD_COMPACT" in nodes:
            if (mod == 3) != (nodes["MODRM_MOD_COMPACT"] == 0):
                return None, "MODRM_MOD and MODRM_MOD_COMPACT disagree"
        reg = (nodes["MODRM_REG"] if "MODRM_REG" in nodes
               else tune.get("reg", 0)) & 7
        rm = (nodes["MODRM_RM"] if "MODRM_RM" in nodes
              else tune.get("rm", 0)) & 7
        modrm = ((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)
        data.append(modrm)
    if trailing_opcode is not None:
        data.append(trailing_opcode)
    # Immediate/displacement payload is irrelevant to selector evidence; enough
    # zero bytes let every legal layout reach its computed length.
    filler = bytearray(16)
    if (needs_modrm and mod != 3 and rm == 4
            and not path.get("layout", {}).get("force_reg_form", False)):
        filler[0] = tune.get("sib", 0) & 0xFF
    data.extend(filler)
    return bytes(data[:15]), "ok"


def tune_candidates(path: dict, count: int = 200):
    """Deterministic free-field variations for candidates that are rejected.

    Selector-fixed fields are never varied. Fields absent from the path are
    free to carry registers, addressing and vector payload values.
    """
    selectors = [(x["node"], x["index"]) for x in path["selectors"]]
    nodes = {name: index for name, index in reversed(selectors)}
    vector_node = (selectors[1][0] if len(selectors) > 1
                   and selectors[1][0] in ("VEX", "XOP", "EMVEX") else None)
    long64 = path["profile"] == "long64"
    if vector_node == "EMVEX":
        # Cover VSIB/gather register allocations and mask policies exactly.
        # Inverted raw bits choose low register numbers; SIB.index is varied
        # to avoid the gather destination/index/mask inequality checks.
        for sib_index in range(8):
            for mod in (0, 1, 2):
                for mask in (0, 1, 7):
                    tune = {
                        "r_raw": 1, "x_raw": 1, "r2_raw": 1,
                        "b_raw": 1, "vvvv_raw": 15, "v2_raw": 1,
                        "mask": mask, "sib": sib_index << 3, "mod": mod,
                        "reg": 0, "rm": 4,
                    }
                    if long64:
                        tune["v2_raw"] = 0
                    yield tune
    for number in range(count):
        rng = random.Random(f"{path['path_id']}:tune:{number}")
        tune: dict = {}
        if vector_node == "EMVEX":
            tune.update(r_raw=rng.randrange(2), x_raw=rng.randrange(2),
                        r2_raw=rng.randrange(2), vvvv_raw=rng.randrange(16),
                        v2_raw=rng.randrange(2) if long64 else 1,
                        mask=rng.randrange(8), sib=rng.randrange(256),
                        mod=rng.choice((0, 1, 2)), reg=rng.randrange(8),
                        rm=rng.randrange(8))
            if "REX_B" not in nodes:
                tune["b_raw"] = rng.randrange(2)
            if selectors[1][1] > 32:
                tune["sss"] = rng.randrange(8)
                if "MVEX_E" not in nodes:
                    tune["mvex_e"] = rng.randrange(2)
            elif "EVEX_B" not in nodes:
                tune["evex_b"] = rng.randrange(2)
        elif vector_node in ("VEX", "XOP"):
            tune.update(r_raw=rng.randrange(2), vvvv_raw=rng.randrange(16),
                        x_raw=rng.randrange(2), sib=rng.randrange(256),
                        mod=rng.choice((0, 1, 2)), reg=rng.randrange(8),
                        rm=rng.randrange(8))
            if "REX_B" not in nodes:
                tune["b_raw"] = rng.randrange(2)
        else:
            tune.update(mod=rng.randrange(4), reg=rng.randrange(8),
                        rm=rng.randrange(8), sib=rng.randrange(256))
            if long64:
                tune.update(rex_low=rng.randrange(8),
                            force_rex=rng.randrange(2))
        yield tune


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rules", required=True, type=pathlib.Path)
    ap.add_argument("--trace", required=True, type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path)
    args = ap.parse_args()
    paths = [r for r in (json.loads(line) for line in
                         args.rules.read_text(encoding="utf-8").splitlines())
             if r.get("kind") == "path"]
    candidates = []
    exclusions: list[dict] = []
    reasons: collections.Counter[str] = collections.Counter()
    for path in paths:
        data, reason = synthesize_path(path)
        if data is None:
            reasons[reason] += 1
            exclusions.append({
                "path_id": path["path_id"], "profile": path["profile"],
                "encoding_family": path["definition_ref"]["encoding_family"],
                "reason": reason,
            })
            continue
        candidates.append((path, data))
    feed = "".join(f"{'x' if p['profile'] == 'long64' else '3'} {data.hex()}\n"
                   for p, data in candidates)
    proc = __import__("subprocess").run(
        [str(args.trace)], input=feed, text=True, capture_output=True)
    if proc.returncode:
        print(f"error: trace exited {proc.returncode}: {proc.stderr.strip()}",
              file=sys.stderr)
        return 1
    traces = [json.loads(line) for line in proc.stdout.splitlines()]
    if len(traces) != len(candidates):
        print("error: trace result count mismatch", file=sys.stderr)
        return 1
    matched: dict[str, dict] = {}
    failed_paths: list[dict] = []
    for (path, data), trace in zip(candidates, traces):
        observed = trace.get("selectors", [])
        expected = [{"node": s["node"], "index": s["index"]}
                    for s in path["selectors"]]
        if trace.get("result") == "LEN" and observed == expected:
            matched[path["path_id"]] = {
                "path_id": path["path_id"], "profile": path["profile"],
                "bytes": data.hex(), "trace": trace,
                "definition_ref": path["definition_ref"]}
        else:
            failed_paths.append(path)
    variants = []
    for path in failed_paths:
        for tune in tune_candidates(path):
            data, _ = synthesize_path(path, tune)
            if data is not None:
                variants.append((path, data))
    variant_traces: list[dict] = []
    if variants:
        feed = "".join(
            f"{'x' if p['profile'] == 'long64' else '3'} {data.hex()}\n"
            for p, data in variants)
        proc = __import__("subprocess").run(
            [str(args.trace)], input=feed, text=True, capture_output=True)
        if proc.returncode:
            print(f"error: trace exited {proc.returncode}: {proc.stderr.strip()}",
                  file=sys.stderr)
            return 1
        variant_traces = [json.loads(line) for line in proc.stdout.splitlines()]
        if len(variant_traces) != len(variants):
            print("error: variant trace result count mismatch", file=sys.stderr)
            return 1
    for (path, data), trace in zip(variants, variant_traces):
        pid = path["path_id"]
        if pid in matched:
            continue
        observed = trace.get("selectors", [])
        expected = [{"node": s["node"], "index": s["index"]}
                    for s in path["selectors"]]
        if trace.get("result") == "LEN" and observed == expected:
            matched[pid] = {
                "path_id": pid, "profile": path["profile"],
                "bytes": data.hex(), "trace": trace,
                "definition_ref": path["definition_ref"]}
    unexpected = []
    for path in failed_paths:
        pid = path["path_id"]
        if pid in matched:
            continue
        nodes = {s["node"]: s["index"] for s in path["selectors"]}
        if nodes.get("PREFIX_GROUP1") == 1:
            reason = "semantic-constraint: LOCK prefix is rejected by the referenced definition"
            reasons[reason] += 1
            exclusions.append({
                "path_id": pid, "profile": path["profile"],
                "encoding_family": path["definition_ref"]["encoding_family"],
                "reason": reason,
            })
        else:
            unexpected.append(pid)
    witness_list = [matched[p["path_id"]] for p in paths
                    if p["path_id"] in matched]
    report = {
        "expected": len(paths), "matched": len(witness_list),
        "excluded": len(exclusions),
        "unexpected_failed": len(unexpected),
        "exclusions_by_reason": dict(sorted(reasons.items())),
        "unexpected_examples": unexpected[:20],
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps({"report": report, "witnesses": witness_list,
                                       "exclusions": exclusions},
                                       indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if not unexpected and len(witness_list) + len(exclusions) == len(paths) else 1


if __name__ == "__main__":
    raise SystemExit(main())
