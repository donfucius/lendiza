/* Installed-package C++ consumer for the CMake package target. */
#include "lendiza.hpp"
#include "lendiza_export.h"

#include <array>
#include <cstdint>
#include <cstdio>

int main()
{
    constexpr std::array<std::uint8_t, 4> vex { 0xC5, 0xF8, 0x58, 0xC1 };
    constexpr std::array<std::uint8_t, 5> add { 0x48, 0x83, 0xC4, 0x20 , 0x90 };
    const std::span<const std::uint8_t> v { vex };
    const std::span<const std::uint8_t> a { add.data(), 4 };
    const lendiza::ldiza_x86<64> decoder;
    const lendiza::ldiza& base = decoder;
    if (decoder(v) != 4 || base.ldisasm(v) != 4 || lendiza::disasm_x64(add.data(), 4) != 4 ||
        lendiza_disasm_x64(a.data(), a.size()) != 4) {
        std::fprintf(stderr, "installed C++ consumer disagreed across entry points\n");
        return 1;
    }
    return 0;
}
