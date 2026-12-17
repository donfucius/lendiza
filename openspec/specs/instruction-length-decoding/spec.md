# instruction-length-decoding Specification

## Purpose

Define the first instruction boundary and error behavior for every supported Lendiza entry point.

## Requirements

### Requirement: Length parity in both modes
For each valid first instruction, Lendiza SHALL return the same length from 1 through 15 as the pinned default Zydis legacy-32 or long-64 profile, including prefixes. All reachable encoding families in those profiles MUST participate.

#### Scenario: Distinguish overlapping lead bytes
- **WHEN** a 32-bit stream starts with C4, C5 or 62
- **THEN** the decoder selects LES, LDS, BOUND or a vector encoding using the applicable mode and byte constraints and returns the reference outcome

#### Scenario: Default branch width
- **WHEN** long-64 input starts with 66 E8 00 00 00 00 followed by 90
- **THEN** the first length is 6 and the next instruction starts at 90

#### Scenario: Vector and trailing opcode forms
- **WHEN** a valid VEX, EVEX, XOP or 3DNow! instruction precedes another instruction
- **THEN** its length includes all required addressing and trailing bytes and excludes the next instruction

### Requirement: Bounded decoding and errors
The decoder MUST read only within the first min(available, 15) bytes. It SHALL return 0xE0 for missing input and 0xE1 for reference-invalid or overlength instructions. The existing 0xE2 internal error MUST NOT stand in for an unimplemented encoding.

#### Scenario: Truncated input
- **WHEN** a buffer ends before a required prefix continuation, ModR/M, SIB, displacement or immediate and the reference needs more input
- **THEN** decoding returns 0xE0 without reading beyond the buffer, including at a guard page

#### Scenario: Invalid or too long
- **WHEN** a reserved encoding is rejected or a fifteenth prefix leaves no room for an opcode
- **THEN** decoding returns 0xE1 without reading a sixteenth byte

### Requirement: Length-only public contract
The C, hosted C++ and freestanding core interfaces SHALL preserve their signatures and return only a length or an existing error code. The header-only core MUST remain usable without STL, allocation, exceptions, RTTI, mutable global state or runtime decoder dependencies.

#### Scenario: Equivalent callers
- **WHEN** callers supply the same mode, bytes and bound through each entry point
- **THEN** every result agrees and requires no ISA, Token or operand output
