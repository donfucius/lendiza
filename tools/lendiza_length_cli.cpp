// Standalone length CLI used by scripts/audit_zydis_alignment.py.
// This target includes only the public installed headers.
#include "lendiza_core.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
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

static bool parse_hex(const std::string& text, std::vector<ldz_u8>& out)
{
    if (text.size() % 2 != 0) return false;
    for (size_t i = 0; i < text.size(); i += 2) {
        const int hi = hex_digit(text[i]);
        const int lo = hex_digit(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<ldz_u8>((hi << 4) | lo));
    }
    return true;
}

int main()
{
    std::string profile, hex;
    while (std::cin >> profile >> hex) {
        if (profile != "x" && profile != "3") {
            std::cerr << "invalid profile: " << profile << "\n";
            return 2;
        }
        std::vector<ldz_u8> bytes;
        if (!parse_hex(hex, bytes)) {
            std::cerr << "invalid hex: " << hex << "\n";
            return 2;
        }
        const ldz_size result = profile == "x"
            ? lendiza::disasm_x64(bytes.data(), bytes.size())
            : lendiza::disasm_x86(bytes.data(), bytes.size());
        if (result == static_cast<ldz_size>(lendiza::ErrorCode::INSUFFICIENT_BUFFER)) {
            std::cout << "INCOMPLETE\n";
        } else if (result == static_cast<ldz_size>(lendiza::ErrorCode::UNDEFINED_INSTRUCTION)) {
            std::cout << (bytes.size() >= LDZ_MAX_INSNS_LEN ? "OVERLENGTH\n" : "INVALID\n");
        } else if (lendiza::is_error(result)) {
            std::cout << "INVALID\n";
        } else {
            std::cout << "LEN " << result << "\n";
        }
    }
    return 0;
}
