# lendiza Test Suite

The length decoder is aligned with the pinned Zydis operand/tree decoder. The
authoritative code and generated tables live in `include/lendiza_zydis_decoder.hpp`
and `include/lendiza_zydis_tables.hpp`; `include/lendiza_x86.hpp` and
`include/lendiza_amd64.hpp` route both public profiles through it. The legacy
hand-written tables and dead decoder code remain in those headers for reference;
they do not drive length results.

`tests/lendiza_test.h` provides a small zero-dependency GoogleTest-shaped API
(`TEST`, `EXPECT_EQ`, `EXPECT_TRUE`, `--filter=`).

## Suites

- `test_basic_instructions.cpp`, `test_x86_basic.cpp`, `test_opcode_extensions.cpp`,
  `test_2byte_opcodes.cpp`, `test_x87_opcodes.cpp`, `test_system_opcodes.cpp`:
  one-byte opcodes, extension groups (including 3DNow!), `0F` escapes, x87 and
  system instructions. Expected lengths use the independent ModRM/SIB model in
  `lendiza_decode_helpers.h`; expectations follow Zydis behavior, including
  rejected prefix/operand combinations.
- `test_prefixes.cpp`, `test_prefix_operand_size.cpp`,
  `test_prefix_address_size.cpp`: legacy prefix accounting and duplicates,
  LOCK/REP/segment stacking, REX ordering, 66/67 width effects, VEX/EVEX/XOP
  decoding, and the 15-byte cap. Duplicate REX/LOCK/REP handling and VEX/EVEX
  in legacy mode are deliberately different from the old length tables.
- `test_boundary.cpp`: every buffer length must yield a length `<= n` or an error;
  named truncation, ModRM/SIB/displacement, immediate, VEX/EVEX, and 15-byte
  boundaries.
- `test_oracle_regression.cpp` (`OracleTest`) and `test_group_oracle.cpp`
  (`GroupOracleTest`): replay committed snapshots
  `tests/data/oracle_before.bin` (718,297 cases per profile) and
  `tests/data/group_before.bin` (1,892,352 cases). **Both snapshots were
  regenerated with the aligned decoder**, so the suite currently requires zero
  differences. The pre-alignment behavior is retained, with counts and
  witnesses, in `bench/zydis_alignment_baseline.json`, not as live exceptions.
  `lendiza_baseline.h` still names the historical legacy exception categories;
  they are review tooling, not permission for a new mismatch.
- `test_public_api.cpp`: hosted `std::span` call operator, polymorphic
  `ldiza::ldisasm`, inline core helpers, C ABI, null/empty inputs, error-code
  agreement, and freedom from call-to-call state.
- `test_group_tables.cpp`: retains compile-time sanity checks for the legacy
  dispatch arrays. It does not validate the active generated Zydis tables;
  `audit.cmd`/`scripts/audit_zydis_coverage.py` and the generator's `--check`
  mode are the active-table gates.

`guard_page.cpp` and `asan_truncation.c` are standalone boundary probes over the
C and C++ entries. They include negative controls and run against guard/no-access
pages and AddressSanitizer; the current implementation has zero reported
over-reads over their full matrices. `kernel_compile_probe.cpp` is the
freestanding compile fixture used by the installed-consumer check.

## Regenerating snapshots (reviewed change only)

The snapshot tools are `tests/tools/dump_baseline.cpp` and
`tests/tools/dump_group_baseline.cpp`. The group dumper refuses to overwrite an
existing file unless `--force` is supplied. Overwriting the baseline is the
point where an intentional behavior change is reviewed and recorded. Do not
regenerate merely to make a failing test pass. The current aligned snapshots were
recorded after the Zydis alignment and reviewed; `OracleTest` and
`GroupOracleTest` now pass with zero exceptions.

## External differential data

`tests/diff/` contains the optional `lendiza_diff` harness for the third-party
Zydis/Capstone instruction corpora when those data and PyYAML are available.
It is not a default quick-test gate. The permanent offline audit in this change
uses a pinned Zydis build and recorded documentation witnesses under
`build/zydis-export/`; see `tools/README.md` for setup and commands.

## Running tests

```bash
cmake -S . -B build -G Ninja && cmake --build build
ctest --test-dir build -L quick --output-on-failure
ctest --test-dir build -L kernel-safety --output-on-failure
ctest --test-dir build --output-on-failure
./build/lendiza_tests --filter=Prefix67
```

Standalone quick rebuild from the repository root:

```bash
g++ -std=c++20 -Iinclude -Itests \
    -DLENDIZA_ORACLE_PATH='"tests/data/oracle_before.bin"' \
    -DLENDIZA_WALK_PATH='"tests/data/walk_before.txt"' \
    -DLENDIZA_GROUP_BASELINE_PATH='"tests/data/group_before.bin"' \
    tests/test_*.cpp src/lendiza.cpp -o lendiza_tests
```

Last full run of the C++ suite: **169 tests, 1,408 checks, 0 failures**. The
kernel-safety probes are registered as separate CTest tests because they need
their platform compiler and sanitizer support. The installed freestanding
consumer is checked separately with `scripts/check_installed_consumer.py`.
