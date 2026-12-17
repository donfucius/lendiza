/* Isolated offset-by-offset length oracle for baseline comparisons.
 *
 *   diff_length_driver <corpus.bin> <x64|x86> <out.u32>
 *
 * For every offset in the corpus, hand the decoder a window of at most 15
 * bytes ending at EOF (the same bound as a linear sweep) and write the
 * returned length/error code as one little-endian uint32.  Linking this same
 * driver against an older and a newer liblendiza makes behavior differences
 * directly comparable without mixing sweep resynchronization into the data.
 */
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "lendiza_export.h"

using Disasm = size_t (*)(const uint8_t*, size_t);

int main(int argc, char** argv)
{
    if (argc != 4) {
        std::cerr << "usage: diff_length_driver <corpus.bin> <x64|x86> <out.u32>\n";
        return 2;
    }
    const std::string mode = argv[2];
    Disasm disasm = nullptr;
    if (mode == "x64") {
        disasm = &lendiza_disasm_x64;
    } else if (mode == "x86") {
        disasm = &lendiza_disasm_x86;
    } else {
        std::cerr << "unknown mode: " << mode << "\n";
        return 2;
    }
    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
        std::cerr << "cannot read corpus: " << argv[1] << "\n";
        return 2;
    }
    std::vector<uint8_t> data{std::istreambuf_iterator<char>(in),
                              std::istreambuf_iterator<char>{}};
    std::ofstream out(argv[3], std::ios::binary);
    if (!out) {
        std::cerr << "cannot write output: " << argv[3] << "\n";
        return 2;
    }
    for (size_t off = 0; off < data.size(); ++off) {
        const size_t window = std::min<size_t>(LENDIZA_MAX_INSNS_LEN, data.size() - off);
        const uint32_t value = static_cast<uint32_t>(disasm(data.data() + off, window));
        uint8_t bytes[4] = {static_cast<uint8_t>(value), static_cast<uint8_t>(value >> 8),
                            static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 24)};
        out.write(reinterpret_cast<const char*>(bytes), sizeof bytes);
    }
    return out ? 0 : 1;
}
