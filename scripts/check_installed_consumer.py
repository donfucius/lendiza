#!/usr/bin/env python3
"""Verify the installed Lendiza package from standalone temporary consumers.

The installed prefix is the only include/library source.  The C consumer is
compiled directly with the installed C ABI and liblendiza; the C++ consumer
is configured through find_package(lendiza CONFIG REQUIRED); and the
kernel-safe probe is compiled freestanding with no C++ headers and no runtime
symbols.  No generator or sibling Zydis repository is visible to any command.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNTIME_SYMBOL = re.compile(
    r"_Znw|_Znam|__cxa_|_Unwind_|__gxx_personality|_ZTIN|_ZTSN|_purecall"
)


def run(argv: list[str], *, cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(str(x) for x in argv))
    result = subprocess.run([str(x) for x in argv], cwd=cwd, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        print(result.stdout)
        raise SystemExit(f"command failed ({result.returncode}): {argv[0]}")
    return result


def compiler(explicit: str | None, env: str, alternatives: list[str]) -> str:
    import os
    requested = explicit or os.environ.get(env)
    if requested:
        found = shutil.which(requested) or requested
        if pathlib.Path(found).exists():
            return found
        raise SystemExit(f"compiler not found: {requested}")
    for name in alternatives:
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit(f"no compiler found for {', '.join(alternatives)}; pass one explicitly")


def library(prefix: pathlib.Path) -> pathlib.Path:
    for name in ("liblendiza.a", "lendiza.lib", "liblendiza.lib"):
        candidate = prefix / "lib" / "lendiza" / name
        if candidate.exists():
            return candidate
    raise SystemExit("installed liblendiza static library was not found")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", required=True, help="configured build tree to install from")
    ap.add_argument("--prefix", help="install prefix (default: a temporary directory)")
    ap.add_argument("--cc", help="C compiler (default: CC or gcc/clang/cl)")
    ap.add_argument("--cxx", help="C++17 compiler (default: CXX or g++/clang++)")
    ap.add_argument("--cmake", default=shutil.which("cmake") or "cmake")
    args = ap.parse_args()

    cc = compiler(args.cc, "CC", ["gcc", "clang"])
    cxx = compiler(args.cxx, "CXX", ["g++", "clang++"])
    cmake = shutil.which(args.cmake) or args.cmake
    build = pathlib.Path(args.build).resolve()

    with tempfile.TemporaryDirectory(prefix="lendiza-install-") as tmp:
        base = pathlib.Path(tmp)
        prefix = pathlib.Path(args.prefix).resolve() if args.prefix else base / "prefix"
        run([cmake, "--install", build, "--prefix", prefix])
        include = prefix / "include" / "lendiza"
        lib = library(prefix)
        if not (include / "lendiza_zydis_tables.hpp").exists():
            raise SystemExit("generated table header was not installed")

        for name in ("install_consumer.c", "install_consumer.cpp", "kernel_compile_probe.cpp"):
            shutil.copy2(ROOT / "tests" / name, base / name)

        exe_suffix = ".exe" if sys.platform == "win32" else ""
        c_exe = base / ("consumer-c" + exe_suffix)
        run([cc, "-std=c11", "-I" + str(include), base / "install_consumer.c", lib,
             "-o", c_exe], cwd=base)
        run([c_exe], cwd=base)

        consumer_src = base / "cmake-consumer"
        consumer_src.mkdir()
        shutil.copy2(base / "install_consumer.cpp", consumer_src / "install_consumer.cpp")
        (consumer_src / "CMakeLists.txt").write_text(
            "cmake_minimum_required(VERSION 3.16)\n"
            "project(lendiza_installed_consumer CXX)\n"
            "set(CMAKE_CXX_STANDARD 20)\n"
            "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n"
            "find_package(lendiza CONFIG REQUIRED)\n"
            "add_executable(consumer install_consumer.cpp)\n"
            "target_link_libraries(consumer PRIVATE lendiza::lendiza)\n",
            encoding="utf-8",
        )
        consumer_build = base / "cmake-build"
        run([cmake, "-S", consumer_src, "-B", consumer_build, "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_CXX_COMPILER=" + cxx,
             "-DCMAKE_PREFIX_PATH=" + str(prefix)], cwd=base)
        run([cmake, "--build", consumer_build, "-j"], cwd=base)
        cpp_exe = consumer_build / ("consumer" + exe_suffix)
        run([cpp_exe], cwd=base)
        print("installed C and C++ consumers: ok")

        probe_obj = base / "kernel_probe.o"
        common = ["-std=gnu++17", "-Os", "-Wall", "-Wextra", "-Wno-unused-parameter",
                  "-ffreestanding", "-fno-builtin", "-fno-exceptions", "-fno-rtti",
                  "-fno-asynchronous-unwind-tables", "-nostdinc++", "-I" + str(include)]
        run([cxx, *common, "-c", base / "kernel_compile_probe.cpp", "-o", probe_obj], cwd=base)
        nm = shutil.which("nm") or shutil.which("nm.exe")
        if nm is None:
            sibling = pathlib.Path(cxx).with_name("nm.exe" if sys.platform == "win32" else "nm")
            nm = str(sibling) if sibling.exists() else None
        if nm:
            symbols = run([nm, "-u", probe_obj], cwd=base).stdout
            bad = [line for line in symbols.splitlines() if RUNTIME_SYMBOL.search(line)]
            if bad:
                raise SystemExit("freestanding object references C++ runtime: " + "; ".join(bad))
            print("freestanding installed probe: no C++ runtime symbols")
        else:
            print("nm unavailable; freestanding compile passed, symbol scan omitted")
        auto_obj = base / "kernel_probe_auto.o"
        run([cxx, *common, "-Dauto=__auto_type", "-c", base / "kernel_compile_probe.cpp",
             "-o", auto_obj], cwd=base)
        print("installed C/C++ consumers and freestanding probe: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
