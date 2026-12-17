// Public reference oracle built from an installed pinned Zydis checkout.
// Input: one "<profile> <hex>" per line, profile x=long64 / 3=legacy32.
// Output: LEN <decimal>, INCOMPLETE, INVALID, or OVERLENGTH.
#include <Zydis/Zydis.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex(const std::string& text, std::vector<ZyanU8>& out)
{
    if (text.size() % 2 != 0) return false;
    for (size_t i = 0; i < text.size(); i += 2) {
        const int hi = hex_digit(text[i]);
        const int lo = hex_digit(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<ZyanU8>((hi << 4) | lo));
    }
    return true;
}

int main()
{
    ZydisDecoder decoder32, decoder64;
    if (ZYAN_FAILED(ZydisDecoderInit(&decoder64, ZYDIS_MACHINE_MODE_LONG_64,
                                     ZYDIS_STACK_WIDTH_64)) ||
        ZYAN_FAILED(ZydisDecoderInit(&decoder32, ZYDIS_MACHINE_MODE_LEGACY_32,
                                     ZYDIS_STACK_WIDTH_32))) {
        std::cerr << "decoder init failed\n";
        return 2;
    }
    std::string profile, hex;
    while (std::cin >> profile >> hex) {
        if (profile != "x" && profile != "3") {
            std::cerr << "invalid profile: " << profile << "\n";
            return 2;
        }
        std::vector<ZyanU8> bytes;
        if (!parse_hex(hex, bytes)) {
            std::cerr << "invalid hex: " << hex << "\n";
            return 2;
        }
        ZydisDecodedInstruction instruction {};
        const ZydisDecoder* decoder = profile == "x" ? &decoder64 : &decoder32;
        const ZyanStatus status = ZydisDecoderDecodeInstruction(
            decoder, nullptr, bytes.data(), bytes.size(), &instruction);
        if (ZYAN_SUCCESS(status)) {
            std::cout << "LEN " << static_cast<unsigned>(instruction.length) << "\n";
        } else if (status == ZYDIS_STATUS_NO_MORE_DATA) {
            // With 15 bytes already supplied, asking for another byte is an
            // architectural limit failure rather than caller truncation.
            std::cout << (bytes.size() >= 15 ? "OVERLENGTH\n" : "INCOMPLETE\n");
        } else if (status == ZYDIS_STATUS_INSTRUCTION_TOO_LONG) {
            std::cout << "OVERLENGTH\n";
        } else {
            std::cout << "INVALID\n";
        }
    }
    return 0;
}
