# lendiza
A fast x86/x86_64 length disassembler — usable from user space and kernel.

### Which header do I include?
| context | header | needs |
|---|---|---|
| user-space C++ | `lendiza.hpp` | C++20 (`std::span`) |
| user-space C / other languages | `lendiza_export.h` + `liblendiza` | none |
| Windows driver (`cl /kernel`) | `lendiza_core.hpp` | C++17, WDK headers |
| Linux kernel module | `lendiza_core.hpp` | C++17, `-nostdinc++` |
| any kernel: types & error codes only | `lendiza_kernel.h` | C or C++ |

The core is header-only, has no STL, no exceptions, no RTTI, no virtual dispatch
and no mutable global state, so it is safe at `DISPATCH_LEVEL` or from interrupt
context. The static library only carries the `extern "C"` wrappers; **never link
a user-built `.lib`/`.a` into a driver** — compile the headers with the module.

### Build (Ninja recommended)
```bash
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build -L quick          # suites
ctest --test-dir build -L kernel-safety  # guard-page + ASan probes
ctest --test-dir build -R lendiza_diff   # Zydis/Capstone differential vectors
```
Produces two static libraries (`lendiza`, `lendiza_d`), the example executables
and the test binaries; `cmake --install build --prefix <dir>` installs libraries,
headers and CMake package files, so downstream projects can use
`find_package(lendiza CONFIG REQUIRED)`.

### C++ usage
```c++
#include "lendiza.hpp"

constexpr std::array<uint8_t, /* N */> code = {
    0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x68, 0x48, 0x89, 0xCE, /* ... */
};
constexpr std::span<const uint8_t> buffer{ code };
size_t len{ 0 };
for (auto itor = buffer.begin(); itor < buffer.end(); itor += len) {
    const std::span<const uint8_t> remaining{ itor, static_cast<std::size_t>(buffer.size() - (itor - buffer.begin())) };
    len = lendiza::ldiza_x86<64>()(remaining);
}
```

### C usage
```c
#include "lendiza_export.h"
#include <stdio.h>

int main(void) {
    const uint8_t code[] = { 0x90, 0x90, 0xC3 };
    size_t offset = 0;
    while (offset < sizeof(code)) {
        const size_t len = lendiza_disasm_x64(code + offset, sizeof(code) - offset);
        if (len >= LENDIZA_ERR_INSUFFICIENT_BUFFER) {
            fprintf(stderr, "decode error: %zu\n", len);
            return 1;
        }
        offset += len;
    }
    return 0;
}
```

### Kernel usage
```c++
/* Windows driver or Linux module: same two lines, plus the platform's headers. */
#include "lendiza_core.hpp"

uint8_t window[LDZ_MAX_INSNS_LEN];        /* 15: longest instruction, prefixes included */
copy_in(bytes, window);                   /* copy_from_user / MmCopyMemory - see below */

const size_t len = lendiza::disasm_x64(window, sizeof(window));
if (lendiza::is_error(len)) { /* 0xE0 not enough bytes, 0xE1 undefined, 0xE2 internal */ }
```

Two rules make this safe:

1. **Hand over at most `LDZ_MAX_INSNS_LEN` (15) readable bytes.** If fewer remain
   in the buffer, pass what you have: a truncated encoding returns
   `LENDIZA_ERR_INSUFFICIENT_BUFFER` rather than a guessed length, and the decoder
   never touches a byte outside `[buffer, buffer+length)`.
2. **Only pass memory you may read at the current IRQL.** For user-mode code in a
   driver, probe and copy first (`MmCopyMemory`/`ProbeForRead` on Windows,
   `copy_from_user` on Linux) — lendiza never probes an address itself.

Working examples: [`kernel-examples/`](kernel-examples/README.md), including
`scripts/check_kernel_compile.cmd` (`cl /kernel` plus a `dumpbin` check that the
object references no CRT/RTTI/exception symbol) and
`scripts/check_kernel_compile.sh` (`g++ -ffreestanding -nostdinc++`, `nm -u`
check, a recompile with `-Dauto=__auto_type` to enforce the no-`auto` rule from
`lendiza_kernel.h`, and a real `make -C /lib/modules/.../build` when headers are
present).

### Prefix and overlap semantics
Lendiza follows the pinned Zydis default profiles for legacy 32-bit and long
64-bit decoding (`ZYDIS_MACHINE_MODE_LEGACY_32`/`STACK_WIDTH_32` and
`LONG_64`/`STACK_WIDTH_64`). A prefix byte belongs to the instruction it
precedes and is included in the returned length: `66 B8 34 12` is one 4-byte
instruction and `48 B8 imm64` is one 10-byte instruction. Prefix bytes,
mandatory prefixes, operand/address-size overrides and REX/VEX/EVEX selection
all affect the selected path and field widths; the generated rules decide the
length rather than a fixed opcode-width table.

- Repeated legacy prefixes remain part of the instruction. Validation follows
  the selected definition, so an illegal combination (for example a trailing
  `LOCK` on an instruction that does not accept it) returns `0xE1` even though
  all bytes are present. The default-mode examples are exercised by the
  `PrefixTest`, `PrefixTest32`, `Prefix66Test` and `Prefix67Test` suites.
- `0x66` changes the operand-size selector. In long mode `CALL/JMP rel32` and
  `Jcc rel32` keep their 32-bit displacement, while register and immediate
  forms may select a 16-bit form. The selected Zydis definition is authoritative.
- `0x67` selects the address-size selector: ModR/M, SIB, displacement and
  `moffs` widths follow the resulting 16/32/64-bit addressing rule in each mode.
- Leading `C4`, `C5` and `62` are mode- and byte-dependent: a well-formed vector
  prefix selects VEX/EVEX, otherwise they can be `LES`, `LDS` or `BOUND` in
  legacy 32-bit mode. `8F` similarly overlaps XOP and `POP r/m`. Valid VEX, EVEX,
  XOP and trailing-`3DNow!` forms are decoded in both supported profiles,
  including their ModR/M, SIB/VSIB, displacement and immediate fields.
- A missing byte returns `0xE0` (`INSUFFICIENT_BUFFER`), without reading past
  `min(available, 15)`. A reference-invalid encoding or an instruction longer
  than 15 bytes returns `0xE1` (`UNDEFINED_INSTRUCTION`); `0xE2` is reserved
  for an internal error and is not used for an unimplemented encoding. This is
  decided from the bytes and bound alone; memory faults caused by register
  values are outside the length contract.

The generated table, opt-in reference tooling and alignment audit are documented in
[`tools/README.md`](tools/README.md). Normal builds and installed headers do
not need a Zydis checkout or Python generator; rebuilding the generated table
requires the opt-in pinned reference inputs.

### Examples
```bash
./build/lendiza_example_c
./build/lendiza_example_cpp
```

### Tests
`tests/README.md` documents the suites, the aligned prefix/vector semantics, the
reviewed snapshot regeneration, and how to run guard-page/ASan and installed
freestanding checks. The old oracle snapshots were replaced with recordings
from the aligned decoder; pre-alignment deltas remain as reproducible evidence
in `bench/README.md` and the JSON baseline. `tests/diff/` remains the optional
external Zydis/Capstone corpus harness when its data is installed.

MSVC 14.44 (19.44) mis-evaluates the nested range-for over a 2-D array in
`test_group_tables.cpp`'s constexpr check (C2131); the affected loops carry a
version-gated index-based equivalent (`_MSC_VER >= 1944`), so the suites build
with MSVC and clang-cl alike.

### Benchmark
`bench/bench_lde.cpp` sweeps real `.text` twice — once per decoder — and reports
elapsed time, throughput and successfully decoded instruction counts for the
same buffer. lde64 is chosen as the comparator because it is the only reference
available that is measured in the same units: it too returns nothing but an
instruction length. Timing lendiza against Zydis or Capstone would compare a
length lookup against a full decode and say nothing useful.

```bash
cmake -S . -B build-bench -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DLENDIZA_BUILD_TESTS=OFF -DLENDIZA_BUILD_BENCH=ON
cmake --build build-bench --target lendiza_bench
./build-bench/lendiza_bench.exe                            # ntdll + kernelbase + kernel32
./build-bench/lendiza_bench.exe --fixture ntdll --iters 80 # one corpus, more passes
./build-bench/lendiza_bench.exe --file some_dump.text.bin
```

The corpora are `.text` sections of Windows system DLLs; `LENDIZA_BENCH_FIXTURE_DIR`
points at the directory holding them and `LENDIZA_LDE64_LIB` at the lde64
archive. Both default to local checkouts, and the benchmark is off unless asked
for, since neither file is part of this repository.

3,751,936 bytes of `.text`, 40 passes, g++ 15.2 (MinGW-w64) Ninja Release:

| decoder | MiB/s | Minsn/s | decoded | errors | avg step |
|---|---:|---:|---:|---:|---:|
| lendiza | 209–262 | 62–78 | 42,558,520 | 17,480 | 3.62 B |
| lde64 | 77–96 | 23–29 | 42,556,960 | 21,720 | 3.53 B |

About 2.7x, holding between 2.6x and 2.9x across the individual fixtures. The
timing columns drift up to ~11% run to run; `decoded`, `errors` and `avg step`
are deterministic and identical across repeats. Two readings matter here:

- The decoders visit the same instruction boundaries — their counts differ by
  0.002% — so the ratio is per-decode cost rather than one walker stepping more
  times because it advances shorter.
- The `lendiza (C ABI)` row repeats the sweep through `lendiza_disasm_x64`
  because a header-only decoder called inline would otherwise be compared
  against a library call. It tracks the inlined row, so inlining is not the
  source of the gap.

Two lde64 traps, both handled by `bench/lde64_stub.s` but worth knowing before
calling it anywhere else:

- Its second argument is an **architecture selector** (`0` = IA-32, `64` =
  EM64T), not a buffer size. Passing anything except 64 silently decodes 64-bit
  code as IA-32, where every REX byte is a legitimate one-byte `inc`/`dec` and
  the result looks merely fast rather than wrong. It receives no bound at all, so
  the benchmark appends slack bytes after the corpus.
- Its `0x67` handler writes `ebx` without the prologue saving it, which violates
  the x64 callee-saved contract and surfaces as a crash long after the call, in
  whichever caller happened to keep a value in that register. The stub saves and
  restores it.

### Self-contained benchmark
`bench/bench_decode.cpp` is a dependency-free alternative to `bench_lde.cpp`: it
sweeps a corpus through the `lendiza_disasm_x86/x64` C ABI and reports MiB/s
and Minstructions/s, without the lde64 archive or an external fixture
directory. `bench/extract_text.py` pulls the `.text` section out of any local
PE image to build a corpus:

```bash
python bench/extract_text.py C:/Windows/System32/ntdll.dll ntdll.text.bin

cl /std:c++20 /O2 /DNDEBUG /I include bench/bench_decode.cpp src/lendiza.cpp
bench_decode.exe ntdll.text.bin kernel32.text.bin   # timed sweep per corpus
bench_decode.exe --arch x86 ntdll.text.bin          # IA-32 decode of the same bytes
bench_decode.exe --dump out.bin ntdll.text.bin      # per-offset results, no timing
```

With no file arguments a deterministic 8 MiB synthetic corpus is generated in
memory. `--dump` writes one result byte per offset — the decoded length 1–15,
or `0xF0|error-code` — and byte-comparing dumps before and after a decoder
change is a differential check. The pre-alignment table/throughput baseline,
before/after isolated-length comparisons and their limits are recorded in
[`bench/README.md`](bench/README.md) and
[`bench/zydis_alignment_baseline.json`](bench/zydis_alignment_baseline.json).
