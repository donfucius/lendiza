# Opt-in Zydis alignment tooling

These tools inspect or compare against a pinned Zydis checkout. A normal
Lendiza build does not download, link, or execute any of them. The installed
headers, generated length table, example programs and C/C++ libraries have no
runtime dependency on Zydis, Zycore, Python or this tooling.

## Pinned reference and attribution

`scripts/zydis-manifest.json` is the source of truth:

| input | revision |
|---|---|
| Zydis | `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc` (v4.1.1) |
| Zycore | `0b2432ced0884fd152b471d97ecf0258ff4d859f` |

Both SHA-256 hashes and sizes are recorded for every generator input, along
with the default profiles `ZYDIS_MACHINE_MODE_LEGACY_32`/`ZYDIS_STACK_WIDTH_32`
and `ZYDIS_MACHINE_MODE_LONG_64`/`ZYDIS_STACK_WIDTH_64`. The export/generator
reject a missing input, a hash/size mismatch, an invalid manifest schema, an
inconsistent revision/profile, or a checkout whose git `HEAD` disagrees.

Zydis is distributed under MIT OR Apache-2.0 and Zycore under MIT. The manifest
records links to both projects and the license files are hashed as inputs.
Generated Lendiza headers contain only numeric selector and length data derived
from these inputs. The reviewed upstream licenses remain at their respective
repositories; no upstream source code is copied into Lendiza headers.

## Reference setup (opt-in)

The commands below use a local scratch tree outside the repository. Substitute
your own paths. Git must be available to check the revision; without `.git`,
the SHA-256 checks still protect the input bytes.

```bash
ZYDIS_ROOT="$HOME/tmp/xendiza-audit/zydis"
ZYDIS_BUILD="$HOME/tmp/zydis-build"
ZYDIS_INSTALL="$HOME/tmp/zydis-install"

git clone https://github.com/zyantific/zydis.git "$ZYDIS_ROOT"
git -C "$ZYDIS_ROOT" checkout a2278f1d254e492f6a6b39f6cb5d1f5d515659dc
git -C "$ZYDIS_ROOT/dependencies/zycore" checkout 0b2432ced0884fd152b471d97ecf0258ff4d859f

cmake -S "$ZYDIS_ROOT" -B "$ZYDIS_BUILD" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DZYDIS_BUILD_SHARED_LIB=OFF \
  -DZYDIS_BUILD_EXAMPLES=OFF -DZYDIS_BUILD_TOOLS=OFF
cmake --build "$ZYDIS_BUILD" -j
cmake --install "$ZYDIS_BUILD" --prefix "$ZYDIS_INSTALL"
```

PowerShell users can use the same commands with `$ZYDIS_ROOT`, `$ZYDIS_BUILD`
and `$ZYDIS_INSTALL` paths and a C++17 compiler such as MinGW `g++`:

```powershell
$gxx = "C:\Program Files\JetBrains\CLion\bin\mingw\bin\g++.exe"
& $gxx -std=c++17 -Iinclude tools/lendiza_length_cli.cpp `
  -o build/zydis-export/lendiza_length_cli.exe
& $gxx -std=c++17 -DZYDIS_STATIC_BUILD -DZYAN_STATIC_BUILD `
  -I"$ZYDIS_ROOT/include" -I"$ZYDIS_ROOT/dependencies/zycore/include" `
  tools/zydis_oracle.cpp -L"$ZYDIS_BUILD" -L"$ZYDIS_BUILD/zycore" `
  -lZydis -lZycore -o build/zydis-export/zydis_oracle.exe
```

On ELF platforms link the same two translation units against the installed
`libZydis` and `libZycore`. The libraries must be built from the manifest
revisions. On failures, run with the offending root visible: the tool prints
the missing/modified relative path and expected hash or revision.

## Generate and check the length table

```bash
python scripts/gen_zydis_length_tables.py --zydis "$ZYDIS_ROOT" --check
python scripts/gen_zydis_length_tables.py --zydis "$ZYDIS_ROOT" \
  --out include/lendiza_zydis_tables.hpp
python scripts/gen_zydis_length_tables.py --zydis "$ZYDIS_ROOT" --check
```

`--check` is read-only and fails on missing, stale or obsolete generated
outputs. Publication writes a temporary file in the destination directory,
fsyncs it, and replaces the destination atomically; a failed replacement leaves
the previous file in place and removes the temporary file. The generated
header has no timestamps, absolute paths or runtime metadata and is
byte-identical across build roots for identical verified inputs. A normal CMake
build uses the checked-in header and never runs this command.

## Export versioned offline rules

`scripts/export_zydis_rules.py` emits `zydis-rules-v1.jsonl`: one header record,
then typed `definition`, `operand` and `path` records. Each path retains
profile, ordered selector predicates, encoding family, definition reference,
layout sizes/flags and provenance; definitions retain mnemonic, ISA and operand
references. The format is schema version 1 and contains no runtime dependency.

```bash
python scripts/export_zydis_rules.py --zydis "$ZYDIS_ROOT" \
  --manifest scripts/zydis-manifest.json \
  --out build/zydis-export/zydis-rules-v1.jsonl
python scripts/check_zydis_rules.py \
  --rules build/zydis-export/zydis-rules-v1.jsonl
python scripts/check_zydis_rules.py \
  --rules build/zydis-export/zydis-rules-v1.jsonl --query LEGACY:0
python scripts/check_zydis_rules.py \
  --rules build/zydis-export/zydis-rules-v1.jsonl --same-length
```

The independent reader validates the schema, selectors, definition/operand
joins and conflicts without reading Lendiza headers or linking a decoder. The
`--same-length` probe demonstrates that distinct mnemonics, ISA and operand
metadata remain recoverable when selector paths share a layout.

Current export totals (this pinned manifest): 7,919 definitions, 7,947 operand
records, 16,901 paths and 22,905,674 bytes. The exact byte count is printed by
the script; the counts are checked by the audit.

## Witnesses and independent length audit

The public oracle and production length CLI share a line protocol:
`x <hex>` selects long-64 and `3 <hex>` selects legacy-32. Each emits one
result per line: `LEN <n>`, `INCOMPLETE`, `INVALID`, or `OVERLENGTH`.
Reference mappings are:

* `NO_MORE_DATA` below 15 supplied bytes -> `INCOMPLETE` (`0xE0`);
* invalid opcode/selector -> `INVALID` (`0xE1`);
* `INSTRUCTION_TOO_LONG` or missing data with 15 bytes already supplied ->
  `OVERLENGTH` (`0xE1`).

`tools/zydis_fixed_examples.jsonl` fixes one example for each of length,
invalid, incomplete and overlength in both profiles. Run them with:

```bash
python scripts/run_zydis_oracle.py \
  --examples tools/zydis_fixed_examples.jsonl \
  --oracle build/zydis-export/zydis_oracle.exe
```

The full path workflow is:

```bash
python scripts/synthesize_zydis_witnesses.py \
  --rules build/zydis-export/zydis-rules-v1.jsonl \
  --trace build/zydis_trace_cli.exe \
  --out build/zydis-export/zydis-witnesses-v1.json

python scripts/audit_zydis_coverage.py \
  --rules build/zydis-export/zydis-rules-v1.jsonl \
  --witnesses build/zydis-export/zydis-witnesses-v1.json \
  --oracle build/zydis-export/zydis_oracle.exe \
  --lendiza build/zydis-export/lendiza_length_cli.exe \
  --baseline build/old-length-cli.exe \
  --report build/zydis-export/zydis-coverage-audit.json
```

Current reconciliation: all 16,901 paths are accounted for — 15,736 confirmed
witnesses and 1,165 justified exclusions — with 0 unexplained failures and 0
length/status mismatches against the public Zydis oracle and production
Lendiza. Exclusions are recorded per path with a reason (for example impossible
prefix/selector combinations, long-mode-only vector state, a mandatory-prefix
row never selected, or `LOCK` rejected by the referenced definition). A dropped
path, an unexpected failure, an unknown selector or a witness whose bytes no
longer trace to its path fails the audit.

`--baseline` is optional and takes a CLI linked against the pre-alignment
library (`build/old-length-cli.exe` in the workspace). The audit compares it
with the oracle on the same confirmed witnesses, treats `INVALID` and
`OVERLENGTH` as one normalized public error class, and publishes per-profile /
encoding-family counts plus every differing path. On the pinned export, 12,693
of 15,736 confirmed witnesses differ from the pre-alignment decoder:
`legacy32/{3DNOW:48, EVEX:3561, LEGACY:397, VEX:2198, XOP:176}` and
`long64/{3DNOW:48, EVEX:3645, LEGACY:93, MVEX:10, VEX:2341, XOP:176}`. These are
retained baseline deltas, not mismatches between the current decoder and the
oracle. The synthetic-corpus deltas and reproducible byte witnesses are in
`bench/zydis_alignment_baseline.json`.

For deterministic randomized comparisons and tools tests:

```bash
python scripts/audit_zydis_alignment.py \
  --oracle build/zydis-export/zydis_oracle.exe \
  --lendiza build/zydis-export/lendiza_length_cli.exe \
  --cases 20000 --seed 0x1119 \
  --report build/zydis-export/zydis-random-audit.json
python scripts/test_zydis_tooling.py
```

The random audit compares both modes over complete inputs, every truncation and
15-byte overlength cases. The tooling tests exercise manifest missing input,
revision drift, modified hashes, schema/selector/conflict rejection, atomic
publication recovery, read-only freshness checks, fixed oracle examples and
the dropped-path/mutated-selector audit gates. `LENDIZA_ZYDIS_ROOT` can be set
to additionally regenerate the table in two temporary directories and compare
it byte-for-byte with the checked-in header.

The oracle and trace executable are optional reference tools. Normal CMake and
CTest runs do not compile them; the C++ regression suites use the checked-in
baseline snapshots and generated headers directly.

## Installed and freestanding consumer

`scripts/check_installed_consumer.py` installs the normal CMake targets into a
scratch prefix, builds the C and C++ consumer fixtures against the installed
headers (the C consumer uses the installed library), compiles
`tests/kernel_compile_probe.cpp` with `-nostdinc++`, checks with `nm -u` that
the freestanding object has no C++ runtime references, and repeats the compile
with `-Dauto=__auto_type`. It does not use the source tree's include directory
for those consumers. Example for a configured MinGW build:

```bash
python scripts/check_installed_consumer.py --build build-test \
  --cc "C:/Program Files/JetBrains/CLion/bin/mingw/bin/gcc.exe" \
  --cxx "C:/Program Files/JetBrains/CLion/bin/mingw/bin/g++.exe"
```
