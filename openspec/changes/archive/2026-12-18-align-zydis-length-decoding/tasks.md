# Tasks

## 1. Establish the independent baseline

- [x] 1.1 Add opt-in reference tooling, manifest, attribution and setup instructions. Test missing inputs, revision drift and modified hashes. Verify a normal build requires no reference checkout.
- [x] 1.2 Capture existing 32/64 behavior, table bytes and throughput with documented corpora and flags. Save a reproducible baseline including known differential exceptions.
- [x] 1.3 Build a public Zydis oracle for both profiles. Test length, invalid, incomplete and overlength mappings with fixed examples and document how to rerun them.

## 2. Export reusable rules

- [x] 2.1 Walk pinned decoder paths and export typed ordered predicates and layouts. Test mode splits, prefix precedence, unknown selectors and conflict diagnostics.
- [x] 2.2 Document the versioned offline schema and definition joins. Test incompatible versions, missing references and a second consumer recovering distinct mnemonic, ISA and operand metadata from equal-length forms.
- [x] 2.3 Generate and confirm witnesses. Publish baseline differences by mode and family with path exclusions and normalized counts. Verify a dropped path fails reconciliation even when lengths agree.

## 3. Generate and verify length tables

- [x] 3.1 Emit length-only selectors and layouts. Test legacy, vector and trailing-opcode forms, including C4/C5/62 and 8F overlaps. Inspect output for unwanted semantic payloads.
- [x] 3.2 Exercise the staged decoder against reference witnesses and varied ModR/M, SIB, VSIB, widths, displacements and immediate bytes. Confirm mutated selectors and wrong lengths fail.
- [x] 3.3 Implement documented write and check modes. Verify identical outputs across build roots, stale and obsolete file detection, read-only checks and recovery after a failed publication.

## 4. Integrate production decoding

- [x] 4.1 Switch x86 and amd64 traits to the generated rules. Test 67h addressing, long-mode 66h branches, XBEGIN, 3DNow! and vector forms in all applicable modes. Update public prefix and error documentation.
- [x] 4.2 Extend guard-page and sanitizer probes over every truncation boundary, invalid selectors and 15-byte limits. Run kernel safety and public API suites and confirm matching results across wrappers.
- [x] 4.3 Review old oracle deltas individually, revise obsolete tests and exception buckets, and document retained fixture differences. Run quick suites and lendiza_diff with required data present.
- [x] 4.4 Install generated headers and document offline builds. Verify an independent installed C/C++ consumer and the freestanding compile probe without generator or sibling repositories.

## 5. Verify the release candidate

- [x] 5.1 Run the full production audit, deterministic randomized comparisons, freshness checks and CTest. Require no skipped alignment checks, unaccounted paths, false successes or unexplained differences.
- [x] 5.2 Repeat the baseline benchmarks with matching flags. Publish table bytes, throughput, coverage and reviewed regression explanations for each mode.
