#!/usr/bin/env python3
"""Deterministic randomized length/invalid/truncation alignment audit.

Both CLIs use the same public line protocol. Failures are fatal and include
the exact profile and bytes so every witness is reproducible from --seed.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import random
import subprocess
import sys

LEGACY_PREFIXES = [0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65]
MODRM_SIB_TAIL = list(range(256))


def make_case(rng: random.Random) -> bytes:
    kind = rng.randrange(10)
    if kind == 0:
        return bytes([rng.randrange(256) for _ in range(rng.randrange(1, 16))])
    prefixes = bytearray()
    for _ in range(rng.randrange(0, 4)):
        prefixes.append(rng.choice(LEGACY_PREFIXES))
    if kind in (1, 2, 3, 4):
        # VEX/EVEX/XOP maps with random selectors and tails.
        lead = rng.choice([0xC4, 0xC5, 0x62, 0x8F])
        body = bytes([lead] + [rng.randrange(256) for _ in range(rng.randrange(1, 11))])
        return bytes(prefixes + bytearray(body))
    if rng.randrange(3) == 0:
        prefixes.append(rng.randrange(0x40, 0x50))  # REX, meaningful in long mode
    if rng.randrange(2) == 0:
        prefixes.append(0x0F)
        if rng.randrange(2) == 0:
            prefixes.append(rng.choice([0x38, 0x3A]))
    prefixes.append(rng.randrange(256))
    length = rng.randrange(0, 9)
    return bytes(prefixes) + bytes(rng.choice(MODRM_SIB_TAIL) for _ in range(length))


def make_cases(seed: int, count: int) -> list[tuple[str, bytes]]:
    rng = random.Random(seed)
    out = []
    for i in range(count):
        profile = "x" if i % 2 == 0 else "3"
        full = make_case(rng)[:15]
        if not full:
            full = b"\x90"
        # Always test the full witness and every truncation of it.
        for length in range(1, len(full) + 1):
            out.append((profile, full[:length]))
    return out


def run(path: pathlib.Path, cases: list[tuple[str, bytes]]) -> list[str]:
    feed = "".join(f"{profile} {data.hex()}\n" for profile, data in cases)
    proc = subprocess.run([str(path)], input=feed, text=True, capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"{path}: exit {proc.returncode}: {proc.stderr.strip()}")
    lines = proc.stdout.splitlines()
    if len(lines) != len(cases):
        raise RuntimeError(f"{path}: returned {len(lines)} results for {len(cases)} inputs")
    return lines


def family(profile: str, data: bytes) -> str:
    if 0x62 in data[:5] and data and data[0] == 0x62:
        return profile + "/evex"
    if data and data[0] in (0xC4, 0xC5):
        return profile + "/vex"
    if data and data[0] == 0x8F:
        return profile + "/xop-or-pop"
    if profile == "legacy32":
        return profile + "/legacy"
    return profile + "/legacy-or-long"


def canonical(result: str) -> str:
    """Both decoders return the single E1 code for invalid and overlength.

    Their diagnostic sub-label (INVALID vs OVERLENGTH) is useful for fixed
    examples, but the public Lendiza contract deliberately does not expose
    that distinction, so randomized reconciliation compares the E1 class.
    """
    return "INVALID" if result in ("INVALID", "OVERLENGTH") else result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--oracle", required=True, type=pathlib.Path)
    ap.add_argument("--lendiza", required=True, type=pathlib.Path)
    ap.add_argument("--seed", type=int, default=0x5A1D)
    ap.add_argument("--cases", type=int, default=20000,
                    help="generated full instructions; every truncation is added")
    ap.add_argument("--report", type=pathlib.Path)
    args = ap.parse_args()
    if args.cases <= 0:
        print("error: --cases must be positive", file=sys.stderr)
        return 2
    cases = make_cases(args.seed, args.cases)
    try:
        expected = run(args.oracle, cases)
        actual = run(args.lendiza, cases)
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    mismatches = []
    by_mode_family = collections.Counter()
    outcome_counts = collections.Counter()
    for (profile, data), exp, got in zip(cases, expected, actual):
        outcome_counts[(profile, exp)] += 1
        by_mode_family[(family(profile, data), canonical(exp), canonical(got))] += 1
        if canonical(exp) != canonical(got):
            mismatches.append({"profile": profile, "bytes": data.hex(),
                               "oracle": exp, "lendiza": got,
                               "oracle_class": canonical(exp),
                               "lendiza_class": canonical(got)})
    report = {
        "schema": 1, "seed": args.seed, "generated_full_cases": args.cases,
        "tested": len(cases), "mismatches": len(mismatches),
        "outcomes": {f"{p}:{o}": n for (p, o), n in sorted(outcome_counts.items())},
        "mode_family": [{"mode_family": k[0], "oracle": k[1], "lendiza": k[2],
                         "count": n} for k, n in sorted(by_mode_family.items())],
        "first_mismatches": mismatches[:50],
    }
    text = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(f"tested {len(cases)} cases ({args.cases} full instructions, every truncation); "
          f"mismatches: {len(mismatches)}")
    for row in report["mode_family"]:
        if row["oracle"] != row["lendiza"]:
            print(f"  {row['mode_family']}: oracle={row['oracle']} "
                  f"lendiza={row['lendiza']} count={row['count']}")
    for row in mismatches[:10]:
        print(f"  MISMATCH {row['profile']} {row['bytes']}: "
              f"oracle={row['oracle']} lendiza={row['lendiza']}")
    return 0 if not mismatches else 1


if __name__ == "__main__":
    raise SystemExit(main())
