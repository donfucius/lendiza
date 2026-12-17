// Audit-only selector tracer.  Compile with -DLENDIZA_ZYDIS_TRACE.
// Input: "x HEX" (long64) or "3 HEX" (legacy32), one instruction per line.
// Output: one JSON object per line with result, length and ordered selectors.
#include "lendiza_core.hpp"
#include "lendiza_zydis_decoder.hpp"

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

const char* const kNames[] = {
    "INVALID", "XOP", "VEX", "EMVEX", "OPCODE", "MODE", "MODRM_MOD",
    "MODRM_MOD_COMPACT", "MODRM_REG", "MODRM_RM", "PREFIX_GROUP1",
    "MANDATORY_PREFIX", "OPERAND_SIZE", "ADDRESS_SIZE", "VECTOR_LENGTH",
    "REX_W", "REX_B", "MODE_COMPACT", "MODE_AMD", "MODE_KNC", "MODE_MPX",
    "MODE_CET", "MODE_LZCNT", "MODE_TZCNT", "MODE_WBNOINVD", "MODE_CLDEMOTE",
    "EVEX_B", "MVEX_E", "MODE_IPREFETCH", "MODE_UD0_COMPAT",
};

int hex_digit(const char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex(const std::string& text, std::vector<ldz_u8>& out)
{
    if (text.size() % 2 != 0) return false;
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int hi = hex_digit(text[i]);
        const int lo = hex_digit(text[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<ldz_u8>((hi << 4) | lo));
    }
    return true;
}

} // namespace

int main()
{
    std::string profile, hex;
    while (std::cin >> profile >> hex) {
        if (profile != "x" && profile != "3") {
            std::cerr << "invalid profile\n";
            return 2;
        }
        std::vector<ldz_u8> bytes;
        if (!parse_hex(hex, bytes)) {
            std::cerr << "invalid hex\n";
            return 2;
        }
        lendiza::detail::zydis_decode::Decoder decoder(
            bytes.data(), bytes.size(), profile == "x");
        const bool ok = decoder.run();
        const ldz_size value = ok ? decoder.length() : decoder.error();
        std::cout << "{\"result\":\"";
        if (ok) {
            std::cout << "LEN\",\"length\":" << value;
        } else if (value == static_cast<ldz_size>(lendiza::ErrorCode::INSUFFICIENT_BUFFER)) {
            std::cout << "INCOMPLETE\",\"error\":\"E0\"";
        } else {
            std::cout << "INVALID\",\"error\":\"E1\"";
        }
        std::cout << ",\"selectors\":[";
        for (unsigned i = 0; i < decoder.trace_count(); ++i) {
            const auto& step = decoder.trace_at(i);
            if (i) std::cout << ',';
            const char* name = step.parent_type < sizeof(kNames) / sizeof(kNames[0])
                ? kNames[step.parent_type] : "UNKNOWN";
            std::cout << "{\"node\":\"" << name << "\",\"index\":" << step.index << '}';
        }
        std::cout << "],\"profile\":\""
                  << (profile == "x" ? "long64" : "legacy32") << "\"}\n";
    }
    return 0;
}
