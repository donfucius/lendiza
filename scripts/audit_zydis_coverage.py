#!/usr/bin/env python3
"""Reconcile path witnesses and compare them with two independent decoders.

Every exported path must have exactly one confirmed witness or one justified
exclusion.  A witness is accepted only when its trace, the public Zydis oracle
and the production Lendiza wrapper all report the same length.
"""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import subprocess
import sys


def run_cli(path: pathlib.Path, cases: list[tuple[str, str]]) -> list[str]:
    feed = "".join(f"{profile} {hexdata}\n" for profile, hexdata in cases)
    proc = subprocess.run([str(path)], input=feed, text=True,
                          capture_output=True)
    if proc.returncode:
        raise RuntimeError(f"{path}: exit {proc.returncode}: {proc.stderr.strip()}")
    lines = proc.stdout.splitlines()
    if len(lines) != len(cases):
        raise RuntimeError(f"{path}: returned {len(lines)} results for {len(cases)} inputs")
    return lines


def load_paths(path: pathlib.Path) -> dict[str, dict]:
    paths = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        record = json.loads(line)
        if record.get("kind") != "path":
            continue
        pid = record.get("path_id")
        if pid in paths:
            raise ValueError(f"duplicate path id at line {number}: {pid}")
        paths[pid] = record
    return paths


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rules", type=pathlib.Path, required=True)
    ap.add_argument("--witnesses", type=pathlib.Path, required=True)
    ap.add_argument("--oracle", type=pathlib.Path, required=True)
    ap.add_argument("--lendiza", type=pathlib.Path, required=True)
    ap.add_argument("--baseline", type=pathlib.Path,
                    help="optional pre-alignment Lendiza CLI for difference accounting")
    ap.add_argument("--report", type=pathlib.Path)
    args = ap.parse_args()
    try:
        paths = load_paths(args.rules)
        bundle = json.loads(args.witnesses.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    witnesses = bundle.get("witnesses", [])
    exclusions = bundle.get("exclusions", [])
    seen_w = collections.Counter(w.get("path_id") for w in witnesses)
    seen_x = collections.Counter(x.get("path_id") for x in exclusions)
    errors: list[str] = []
    for pid, count in seen_w.items():
        if pid not in paths:
            errors.append(f"unknown witness path {pid}")
        if count != 1:
            errors.append(f"witness count {count} for path {pid}")
    for pid, count in seen_x.items():
        if pid not in paths:
            errors.append(f"unknown excluded path {pid}")
        if count != 1:
            errors.append(f"exclusion count {count} for path {pid}")
        if pid in seen_w:
            errors.append(f"path has both witness and exclusion: {pid}")
        if not exclusions:
            errors.append(f"exclusion lacks reason: {pid}")
    for pid in paths:
        if pid not in seen_w and pid not in seen_x:
            errors.append(f"path dropped without witness or exclusion: {pid}")
    for exclusion in exclusions:
        if not exclusion.get("reason"):
            errors.append(f"exclusion lacks reason: {exclusion.get('path_id')}")
    for witness in witnesses:
        pid = witness.get("path_id")
        expected = [(s["node"], s["index"]) for s in paths[pid]["selectors"]] \
            if pid in paths else []
        trace = witness.get("trace", {})
        observed = [(s["node"], s["index"]) for s in trace.get("selectors", [])]
        if trace.get("result") != "LEN" or observed != expected:
            errors.append(f"invalid witness trace for path {pid}")
    cases = []
    for witness in witnesses:
        profile = "x" if witness.get("profile") == "long64" else "3"
        cases.append((profile, witness.get("bytes", "")))
    try:
        expected_lines = run_cli(args.oracle, cases)
        actual_lines = run_cli(args.lendiza, cases)
        baseline_lines = run_cli(args.baseline, cases) if args.baseline else None
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    evidence = []
    mismatches = []
    baseline_differences = []
    covered_by_mode_family = collections.Counter()
    covered_by_length = collections.Counter()
    baseline_by_mode_family = collections.Counter()
    baseline_by_length = collections.Counter()

    def canonical(line: str) -> str:
        # INVALID and OVERLENGTH are one public error class (Lendiza 0xE1);
        # only the diagnostic sub-label differs between the two CLIs.
        text = line.strip()
        return "INVALID" if text in ("INVALID", "OVERLENGTH") else text

    baseline_iter = baseline_lines if baseline_lines is not None else [None] * len(witnesses)
    for witness, expected, actual, baseline in zip(
            witnesses, expected_lines, actual_lines, baseline_iter):
        pid = witness.get("path_id")
        trace = witness.get("trace", {})
        trace_len = trace.get("length")
        expected_len = expected[4:].strip() if expected.startswith("LEN ") else None
        actual_len = actual[4:].strip() if actual.startswith("LEN ") else None
        mode_family = (
            f"{witness.get('profile')}/"
            f"{witness.get('definition_ref', {}).get('encoding_family')}"
        )
        ok = (expected.startswith("LEN ")
              and actual.startswith("LEN ")
              and trace_len is not None
              and int(expected_len) == trace_len
              and int(actual_len) == trace_len)
        record = {
            "path_id": pid, "profile": witness.get("profile"),
            "bytes": witness.get("bytes"), "expected": expected,
            "observed": actual, "trace_length": trace_len,
            "trace_selectors": trace.get("selectors", []),
            "encoding_family": witness.get("definition_ref", {}).get("encoding_family"),
            "equal": ok,
        }
        evidence.append(record)
        if not ok:
            mismatches.append(record)
        else:
            covered_by_mode_family[mode_family] += 1
            covered_by_length[f"{witness.get('profile')}:" + expected] += 1
        if baseline is not None and canonical(baseline) != canonical(expected):
            delta = {
                "path_id": pid, "profile": witness.get("profile"),
                "encoding_family": record["encoding_family"],
                "bytes": witness.get("bytes"), "oracle": expected,
                "baseline": baseline.strip(),
                "oracle_class": canonical(expected),
                "baseline_class": canonical(baseline),
            }
            baseline_differences.append(delta)
            baseline_by_mode_family[mode_family] += 1
            baseline_by_length[f"{witness.get('profile')}:{pid}"] += 1
    if mismatches:
        errors.append(f"{len(mismatches)} witness length/status mismatches")
    reconciliation = {
        "rules_paths": len(paths),
        "witnesses": len(witnesses),
        "exclusions": len(exclusions),
        "reconciled": len(witnesses) + len(exclusions),
        "all_paths_accounted": not any("dropped without" in e for e in errors),
        "exclusions_by_reason": dict(sorted(collections.Counter(
            x["reason"] for x in exclusions if x.get("reason")).items())),
        "witnesses_by_mode_family": dict(sorted(covered_by_mode_family.items())),
        "witness_lengths_by_mode": dict(sorted(covered_by_length.items())),
        "baseline_compared_witnesses": len(witnesses) if baseline_lines is not None else 0,
        "baseline_differences": len(baseline_differences),
        "baseline_differences_by_mode_family": dict(sorted(baseline_by_mode_family.items())),
        "baseline_difference_paths": len(baseline_by_length),
        "mismatches": len(mismatches),
        "errors": errors,
    }
    report = {"schema": 1, "reconciliation": reconciliation,
              "evidence": evidence, "first_mismatches": mismatches[:30],
              "baseline_differences": baseline_differences}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                               encoding="utf-8")
    print(json.dumps(reconciliation, sort_keys=True, indent=2))
    return 0 if not errors and not mismatches else 1


if __name__ == "__main__":
    raise SystemExit(main())
