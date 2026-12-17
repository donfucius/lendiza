#!/usr/bin/env python3
"""Run fixed public oracle examples through the optional Zydis CLI."""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

PROFILE_TOKEN = {"long64": "x", "legacy32": "3"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--oracle", required=True, type=pathlib.Path)
    ap.add_argument("--examples", default="tools/zydis_fixed_examples.jsonl",
                    type=pathlib.Path)
    ap.add_argument("--lendiza", type=pathlib.Path,
                    help="also check the installed/public Lendiza CLI")
    args = ap.parse_args()
    examples = []
    for lineno, line in enumerate(args.examples.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            rec = json.loads(line)
            if rec["profile"] not in PROFILE_TOKEN:
                print(f"error: {args.examples}:{lineno}: unknown profile {rec['profile']!r}",
                      file=sys.stderr)
                return 1
            examples.append(rec)
    if not examples:
        print("error: no fixed examples", file=sys.stderr)
        return 1
    feed = "".join(f"{PROFILE_TOKEN[x['profile']]} {x['bytes']}\n" for x in examples)

    def run(path: pathlib.Path) -> list[str]:
        proc = subprocess.run([str(path)], input=feed, text=True, capture_output=True)
        if proc.returncode:
            raise RuntimeError(proc.stderr.strip() or f"exit {proc.returncode}")
        return proc.stdout.splitlines()

    try:
        oracle_results = run(args.oracle)
        lendiza_results = run(args.lendiza) if args.lendiza else None
    except (OSError, RuntimeError) as exc:
        print(f"error: tool execution failed: {exc}", file=sys.stderr)
        return 1
    for index, rec in enumerate(examples, 1):
        got = oracle_results[index - 1] if index <= len(oracle_results) else "<missing>"
        print(f"{index:02d} {rec['profile']} {rec['bytes']}: {got} (expected {rec['expected']})")
        if got != rec["expected"]:
            print(f"error: oracle mismatch on fixed example {index}", file=sys.stderr)
            return 1
        if lendiza_results is not None:
            got_l = lendiza_results[index - 1] if index <= len(lendiza_results) else "<missing>"
            if got_l != rec["expected"]:
                print(f"error: Lendiza mismatch on fixed example {index}: {got_l}", file=sys.stderr)
                return 1
    if lendiza_results is not None:
        print("ok: fixed examples agree for Lendiza and Zydis")
    else:
        print("ok: fixed examples agree for Zydis")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
