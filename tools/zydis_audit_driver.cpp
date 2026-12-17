/* Offset-by-offset Zydis oracle matching diff_length_driver's output format.
 *
 *   zydis_audit_driver <corpus.bin> <x64|x86> <out.u32> --zydis <zydis-root>
 *
 * The public Lendiza E1 class covers both invalid and overlength instructions,
 * so failures are normalized to 0xE1 here and incomplete input to 0xE0.  This
 * is a development audit tool only; production builds never include Zydis.
 */
#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv)
{
    if (argc != 4) {
        std::cerr << "usage: zydis_audit_driver <corpus.bin> <x64|x86> <out.u32>\n";
        return 2;
    }
    const std::string mode = argv[2];
    ZydisMachineMode machine = ZYDIS_MACHINE_MODE_LONG_64;
    ZydisStackWidth stack = ZYDIS_STACK_WIDTH_64;
    if (mode == "x86") {
        machine = ZYDIS_MACHINE_MODE_LEGACY_32;
        stack = ZYDIS_STACK_WIDTH_32;
    } else if (mode != "x64") {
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
    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, machine, stack))) {
        return 2;
    }
    for (size_t off = 0; off < data.size(); ++off) {
        ZydisDecodedInstruction instruction;
        ZydisDecoderContext context;
        const size_t window = std::min<size_t>(ZYDIS_MAX_INSTRUCTION_LENGTH, data.size() - off);
        const ZyanStatus status = ZydisDecoderDecodeInstruction(
            &decoder, &context, data.data() + off, window, &instruction);
        uint32_t value = instruction.length;
        if (status == ZYDIS_STATUS_NO_MORE_DATA) {
            value = 0xE0;
        } else if (!ZYAN_SUCCESS(status)) {
            value = 0xE1;
        }
        uint8_t bytes[4] = {static_cast<uint8_t>(value), static_cast<uint8_t>(value >> 8),
                            static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 24)};
        out.write(reinterpret_cast<const char*>(bytes), sizeof bytes);
    }
    return out ? 0 : 1;
}
