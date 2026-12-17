# Design

## Context

The x86 and amd64 traits implement separate prefix handling and length tables behind the freestanding core. The C wrappers and hosted interfaces expose the same result. Existing differential fixtures include data-specific exceptions and intentional disagreements such as 32-bit C5 and long-mode 66 E8. The recorded oracle captures old behavior. It cannot decide which changes are corrections.

## Goals / Non-Goals

Generate and ship length rules for both default modes, preserve bounded kernel-safe use and let another offline emitter consume the same source paths. Exclude 16-bit execution mode, optional profiles, execution semantics, CPU feature checks and Xendiza implementation. Address-size override in 32-bit mode remains in scope.

## Decisions

### Reference and independent audit

Start with the Xendiza audit pair Zydis v4.1.1 (a2278f1d254e492f6a6b39f6cb5d1f5d515659dc) and Zycore 0b2432ced0884fd152b471d97ecf0258ff4d859f. Use opt-in local checkouts verified against a manifest. Keep bundled regression dumps separate from these source inputs. Record decoder defaults, LEGACY_32/STACK_WIDTH_32 and LONG_64/STACK_WIDTH_64. Review version upgrades by diffing inputs, paths and outcomes.

Walk reachable decoder paths before normalization. Generate concrete inputs and confirm selection with the reference. Preserve per-path evidence and reasons for proved unreachable paths. Reconcile raw paths and normalized forms separately. Xendiza's 18,977 normalized forms are a cross-check only. Use independent public Zydis calls for expected lengths and status, passing only bytes, mode and bound to production Lendiza. Map no-more-data to 0xE0 and invalid or too-long input to 0xE1. Treat unexpected tool errors as audit failures.

### Shared offline format

Keep a producer under scripts with a typed adapter for the pinned decoder tree. Export deterministic, versioned records before merging. Retain prefix precedence, family, map, opcode, mode, selector predicates, validity, addressing and tail fields, plus the source revision, encoding family and family-local definition index. Supply a definition index or adapter for resolving these references offline. Path identifiers distinguish routes reaching one definition. Validate all references and reject unhandled filters.

Use two independent consumers in tests. The Lendiza emitter projects length rules. A small metadata reader joins source definitions and demonstrates that future Xendiza generation can recover distinct ISA, mnemonic and operand metadata even after the length emitter merges equivalent layouts. No sibling checkout, shared runtime library or Token policy is required. Version the format and fixtures before considering extraction into a separate package.

### Runtime

Generate compact selector tables and shared layout records for the existing architecture headers. Retain a bounded byte cursor for prefix scanning and variable fields. A fixed opcode-to-byte-count lookup would lose SIB, displacement and immediate dependencies. Resolve C4/C5/62 and 8F overlaps in mode context, preserve prefix ordering and validate reserved combinations before accepting a length. Cover REX, vector selectors, 16-bit addressing under 67h, VSIB, two immediates and trailing 3DNow! opcodes. Keep every read within the caller bound and architectural limit.

Emit immutable C++17 data with no runtime metadata for operand display, ISA or Token generation. Include generated headers in the install set. Keep default builds offline. Stage outputs in a build directory, compile and verify before publishing with rollback on failure. Provide explicit write and read-only check modes with stable ordering, LF and no absolute paths or timestamps.

## Risks / Trade-offs

- Equal lengths can mask missing selectors. Reconcile paths and vary register, memory, width, prefix and displacement choices. Mutate representative rules to prove test sensitivity.
- New accepted encodings change linear walks. Review each oracle delta and distinguish old policy, reference version and fixture errors. Remove obsolete exceptions in tests/diff and retain documented out-of-profile evidence.
- More selectors can hurt instruction-cache use. Measure compiled table bytes and throughput on identical legacy, mixed and vector corpora before and after. Report compiler settings, coverage changes and regressions.
- A finite witness set cannot prove all input strings. Add truncations at each byte boundary, invalid fields, guard pages and deterministic randomized differential cases.

## Migration Plan

Capture the existing baseline first. Validate staged tables in isolation, then switch both production traits and rerun public, kernel, install and differential tests. Update public headers and README with changed examples. Keep the generator, snapshot, notices and reviewed oracle deltas together. Roll back the integration and matching tables and baselines together if necessary.
