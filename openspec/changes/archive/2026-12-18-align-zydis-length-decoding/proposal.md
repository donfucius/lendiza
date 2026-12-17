# Proposal

## Why

Lendiza rejects valid vector encodings and has mode and prefix policies that can move a linear scan to the wrong instruction boundary. A reproducible length table derived from Zydis can cover both supported modes and let Xendiza reuse the offline work.

## What Changes

- Audit legacy-32 and long-64 against pinned Zydis defaults and integrate generated length tables into both production decoders.
- **BREAKING** Align previously divergent decoding outcomes, including VEX/EVEX recognition and long-mode branch lengths under 66h. Preserve signatures, error numbers and the length-only return contract.
- Separate offline rule extraction from table emission. Provide a versioned interchange format for future independent Xendiza generation.
- Require differential, malformed-input, kernel safety, regeneration and performance checks.

## Capabilities

### New Capabilities

- `instruction-length-decoding` covers observable decoding, mode selection, errors and bounded reads.
- `length-table-generation` covers reproducible offline generation, reusable rules and reference verification.

### Modified Capabilities

None. This is the first OpenSpec change in Lendiza.

## Impact

Both architecture headers, generated tables, installation, documentation, oracle baselines and differential tests are affected. Ordinary builds remain independent of Zydis, Xendiza and the generator. Xendiza code, Token emission, ISA reporting and operand decoding are outside this change.
