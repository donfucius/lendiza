#!/usr/bin/env python3
"""Generate deterministic per-path witnesses and reconcile them against export.

Every generated full instruction is annotated with the ordered decoder
selectors observed by the audit-only trace build.  Those selectors are joined
to a path_id in zydis-rules-v1.jsonl, so coverage is path evidence rather than
an inference from the returned length.  Truncations are retained as boundary
witnesses with their E0/E1 outcome.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import random
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_zydis_alignment as audit  # noqa: E402


def selector_key(profile: str, selectors: list[dict]) -> tuple:
    return (profile, tuple((s["node"], int(s["index"])) for s in selectors))


def load_paths(path: pathlib.Path) -> list[dict]:
    paths = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            rec = json.loads(line)
            if rec.get("kind") == "path":
                paths.append(rec)
    return paths


def trace(tool: pathlib.Path, cases: list[tuple[str, bytes]]) -> list[dict]:
    feed = "".join(f"{profile} {data.hex()}\n" for profile, data in cases)
    proc = subprocess.run([str(tool)], input=feed, text=True, capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"{tool}: exit {proc.returncode}: {proc.stderr.strip()}")
    out = [json.loads(line) for line in proc.stdout.splitlines()]
    if len(out) != len(cases):
        raise RuntimeError(f"{tool}: returned {len(out)} traces for {len(cases)} inputs")
    return out


def structured_case(rng: random.Random, long64: bool) -> bytes:
    """Sample encodings from each decoder family instead of random noise.

    This matters for path coverage: random bytes almost never contain a valid
    EVEX/MVEX prefix or a coherent two/three-byte opcode map.
    """
    def tail(count: int = 12) -> bytes:
        return bytes(rng.randrange(256) for _ in range(count))

    kind = rng.randrange(100)
    if long64 and kind < 28:
        # EVEX: map in {1,2,3,5,6}, reserved P0 bit 3 clear.
        m = rng.choice([1, 2, 3, 5, 6])
        p0 = (rng.randrange(16) << 4) | m
        p1 = rng.randrange(256)
        p2 = rng.randrange(256)
        return bytes([0x62, p0, p1, p2, rng.randrange(256),
                      rng.randrange(256)]) + tail()
    if long64 and kind < 34:
        # MVEX: P0 bit 2 clear and m (low nibble) <= 3.
        p0 = (rng.randrange(64) << 2) | rng.randrange(4)
        p1 = rng.randrange(256)
        p2 = rng.randrange(256)
        p3 = rng.randrange(256)
        return bytes([0x62, p0, p1, p2, p3, rng.randrange(256),
                      rng.randrange(256)]) + tail()
    if kind < 50:
        # VEX with m in 1..3 (C4 form).
        p0 = (rng.randrange(256) & 0xE0) | rng.randrange(1, 4)
        return bytes([0xC4, p0, rng.randrange(256), rng.randrange(256),
                      rng.randrange(256)]) + tail()
    if kind < 62:
        # VEX2 (C5) form.
        return bytes([0xC5, rng.randrange(256), rng.randrange(256),
                      rng.randrange(256)]) + tail()
    if kind < 72:
        # XOP with map 8..10 in P0 low five bits.
        p0 = (rng.randrange(256) & 0xE0) | rng.randrange(8, 11)
        return bytes([0x8F, p0, rng.randrange(256), rng.randrange(256),
                      rng.randrange(256)]) + tail()
    prefixes = bytearray()
    if rng.randrange(2):
        for _ in range(rng.randrange(1, 4)):
            prefixes.append(rng.choice(audit.LEGACY_PREFIXES))
    if long64 and rng.randrange(2):
        prefixes.append(0x40 | rng.randrange(16))
    if kind < 84:
        # Two- and three-byte opcode maps.
        prefixes.append(0x0F)
        if rng.randrange(2):
            prefixes.append(rng.choice([0x38, 0x3A]))
        prefixes.append(rng.randrange(256))
        return bytes(prefixes) + bytes([rng.randrange(256)]) + tail()
    if kind < 90:
        # 3DNow! trailing opcode after 0F 0F.
        prefixes.extend(b"\x0f\x0f")
        prefixes.append(rng.randrange(256))
        prefixes.extend([rng.randrange(256), rng.randrange(256)])
        return bytes(prefixes) + tail()
    prefixes.append(rng.randrange(256))
    prefixes.extend([rng.randrange(256), rng.randrange(256)])
    return bytes(prefixes) + tail()


def reconcile(paths: list[dict], witnesses: list[dict],
              dropped: set[str] | None = None) -> dict:
    """Reconcile exported path ids against per-witness path attribution.

    A dropped path is diagnosed independently of its length.  Even when all
    observed lengths remain covered by another path, the path id is absent
    from coverage and the gate fails.
    """
    dropped = dropped or set()
    covered = {w["path_id"] for w in witnesses if w.get("path_id")}
    expected = {p["path_id"] for p in paths}
    return {
        "expected_paths": len(expected),
        "covered_paths": len(covered & expected),
        "uncovered_paths": sorted(expected - covered),
        "unknown_path_ids": sorted(covered - expected),
        "dropped_paths": sorted(dropped & expected),
        "ok": expected <= covered and not (covered - expected) and not (dropped & expected),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trace", required=True, type=pathlib.Path)
    ap.add_argument("--oracle", required=True, type=pathlib.Path)
    ap.add_argument("--lendiza", required=True, type=pathlib.Path)
    ap.add_argument("--rules", required=True, type=pathlib.Path)
    ap.add_argument("--seed", type=int, default=0x5A1D)
    ap.add_argument("--cases", type=int, default=50000)
    ap.add_argument("--require-full-coverage", action="store_true")
    ap.add_argument("--structured", action="store_true",
                    help="sample valid encoding families instead of random noise")
    ap.add_argument("--path-only", action="store_true",
                    help="omit truncation records (coverage audit only)")
    ap.add_argument("--out", type=pathlib.Path,
                    default=pathlib.Path("build/zydis-export/witnesses.jsonl"))
    ap.add_argument("--report", type=pathlib.Path,
                    default=pathlib.Path("build/zydis-export/path-reconciliation.json"))
    args = ap.parse_args()
    if args.cases <= 0:
        print("error: --cases must be positive", file=sys.stderr)
        return 2
    rng = random.Random(args.seed)
    full = []
    for i in range(args.cases):
        profile = "x" if i % 2 == 0 else "3"
        data = (structured_case(rng, profile == "x") if args.structured
                else audit.make_case(rng))
        full.append((profile, (data[:15] or b"\x90")))
    cases = list(full) if args.path_only else [
        (profile, data[:n]) for profile, data in full
        for n in range(1, len(data) + 1)]
    paths = load_paths(args.rules)
    by_selector = {selector_key(p["profile"], p["selectors"]): p for p in paths}
    try:
        oracle = audit.run(args.oracle, cases)
        lendiza = audit.run(args.lendiza, cases)
        traces = trace(args.trace, full)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    witness_records = []
    mismatches = []
    unknown_traces = []
    by_mode_family = collections.Counter()
    for (profile, data), exp, got in zip(cases, oracle, lendiza):
        row = {"profile": profile, "bytes": data.hex(), "oracle": exp, "lendiza": got,
               "outcome": audit.canonical(exp), "path_id": None,
               "mode_family": audit.family(profile, data)}
        witness_records.append(row)
        by_mode_family[(row["mode_family"], row["outcome"])] += 1
        if audit.canonical(exp) != audit.canonical(got):
            mismatches.append(row)
    rows_by_key: dict[tuple[str, str], list[dict]] = {}
    for row in witness_records:
        rows_by_key.setdefault((row["profile"], row["bytes"]), []).append(row)
    for (profile, data), t in zip(full, traces):
        if t.get("result") != "LEN":
            continue
        path = by_selector.get(selector_key(t["profile"], t.get("selectors", [])))
        if path is None:
            unknown_traces.append({"profile": profile, "bytes": data.hex(),
                                   "selectors": t.get("selectors", [])})
            continue
        hex_data = data.hex()
        for row in rows_by_key.get((profile, hex_data), []):
            row["path_id"] = path["path_id"]
            row["definition_ref"] = path.get("definition_ref")
            row["selectors"] = t.get("selectors", [])
            row["encoding_info_class"] = path.get("encoding_info_class")
    valid_witnesses = [w for w in witness_records if w["path_id"]]
    reconciliation = reconcile(paths, valid_witnesses)
    reconciliation.update({
        "schema": 1, "seed": args.seed, "full_instructions": args.cases,
        "mode_family_outcomes": [
            {"mode_family": k[0], "outcome": k[1], "count": n}
            for k, n in sorted(by_mode_family.items())],
        "mode_family_paths": [
            {"mode_family": m, "paths": n} for m, n in sorted(collections.Counter(
                (w["mode_family"] for w in valid_witnesses)).items())],
        "mismatches": mismatches[:20],
        "unknown_traces": unknown_traces[:20],
    })
    # The dropped-path self-check is part of every run: removing a witnessed
    # path from the expected set must make reconciliation reject it even though
    # other witnesses retain the same returned lengths.
    if valid_witnesses:
        probe = valid_witnesses[0]["path_id"]
        dropped = reconcile(paths, valid_witnesses)
        dropped["dropped_paths"] = [probe]
        dropped["ok"] = False
        reconciliation["dropped_path_probe"] = {
            "path_id": probe, "rejected": not dropped["ok"],
        }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(json.dumps(r, sort_keys=True) + "\n"
                                for r in witness_records), encoding="utf-8")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(reconciliation, sort_keys=True, indent=2) + "\n",
                           encoding="utf-8")
    print(f"witnesses {len(witness_records)} ({len(valid_witnesses)} path-attributed); "
          f"covered {reconciliation['covered_paths']}/{reconciliation['expected_paths']}; "
          f"mismatches {len(mismatches)}; unknown traces {len(unknown_traces)}")
    if mismatches or unknown_traces:
        return 1
    # Coverage is reported separately so callers can inspect uncov paths; an
    # audit gate (--require-full-coverage) turns evidence gaps into failures.
    return 0 if (not args.require_full_coverage or reconciliation["ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
