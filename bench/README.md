# Length-decoder baselines

`zydis_alignment_baseline.json` records the pre-Zydis-alignment baseline
(`c6b18a99902c9a0249ce58ea360462ba2f24cfe8`), its deterministic behavior, and a
before/after comparison. All offsets below are isolated calls bounded to
`min(15, bytes_remaining)`, not linear-sweep results.

## Reproduce

Requirements: a configured current `build-test` with `lendiza` built, the
pinned Zydis development build, and MinGW g++ 15.2. Replace `<zydis>` with that
checkout's include path and library paths. The baseline source is extracted
from git, never checked out over the worktree.

```powershell
git archive --format=zip -o build/baseline-src.zip HEAD
# expand into build/baseline-src
cmake -S build/baseline-src -B build/baseline-build -G Ninja `
  -DCMAKE_BUILD_TYPE=Release -DLENDIZA_BUILD_TESTS=OFF
cmake --build build/baseline-build --target lendiza
$gxx = 'C:/Program Files/JetBrains/CLion/bin/mingw/bin/g++.exe'
& $gxx -std=c++20 -O2 -I build/baseline-src/include bench/bench_decode.cpp `
  build/baseline-build/liblendiza.a -o build/old-bench.exe
& $gxx -std=c++20 -O2 -I include bench/bench_decode.cpp `
  build-test/liblendiza.a -o build/new-bench.exe
& $gxx -std=c++20 -O2 -I build/baseline-src/include bench/diff_length_driver.cpp `
  build/baseline-build/liblendiza.a -o build/old-driver.exe
& $gxx -std=c++20 -O2 -I include bench/diff_length_driver.cpp `
  build-test/liblendiza.a -o build/new-driver.exe
```

The 8 MiB corpus is exactly the in-memory corpus of `bench/bench_decode.cpp`
(xorshift64* seed `0x9E3779B97F4A7C15`, 8,388,608 bytes). Its SHA-256, all
commands, compiler flags, timings, and transition witnesses are in the JSON.
Build the development-only Zydis driver from `tools/zydis_audit_driver.cpp`
with `-DZYDIS_STATIC_BUILD -DZYAN_STATIC_BUILD`; run the three drivers in each
profile, writing one little-endian `uint32` per offset.

## Results

Compiler: g++ 15.2, library `-O3 -DNDEBUG`, drivers `-O2`. Old/new tables:
123,452 B (two old headers) versus 498,325 B (one generated header).

| profile | offsets | old vs Zydis | new vs Zydis | old vs new |
|---|---:|---:|---:|---:|
| long64 | 8,388,608 | 110,782 | 0 | 110,782 |
| legacy32 | 8,388,608 | 163,652 | 0 | 163,652 |

These are the retained pre-alignment differential exceptions. The JSON stores
every old→Zydis transition with count and byte witnesses, plus a lead-byte
family summary: legacy/REX prefixes, 8F/XOP-or-POP, VEX/EVEX, 0F escapes, and
legacy 6B/6C group forms all changed. The new decoder has zero differences
against the oracle in both profiles on this deterministic corpus.

## Throughput

`bench_decode --arch x64 --iters 60` / `--arch x86 --iters 60`, best of 60
passes on the same machine, MinGW-w64 g++ 15.2:

| profile | baseline MiB/s | aligned MiB/s | baseline/ aligned |
|---|---:|---:|---:|
| long64 | 238.03 | 69.19 | 3.44× |
| legacy32 | 274.55 | 70.27 | 3.91× |

Wall clock moves with machine/load; the decoded/error/sum-length/FNV
fingerprints in the JSON are deterministic. The synthetic corpus is uniform
random bytes, so the old decoder is highly optimized for rejected/invalid
leads while the generated tree interpreter pays unpredictable branch costs on
the same error-dense data. This is a worst-case synthetic regression, not a
claim about real instruction streams; `bench_lde.cpp` with real `.text`
corpora remains the realistic benchmark. The aligned decoder's deterministic
fingerprints differ from the baseline because its invalid/prefix semantics now
follow Zydis.
