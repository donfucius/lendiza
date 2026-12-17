/* Installed-package C consumer.  Compiled with only <prefix>/include/lendiza on
 * the include path and the installed liblendiza; no repository source is used. */
#include "lendiza_export.h"

#include <stddef.h>
#include <stdint.h>

static int expect(const char* name, size_t got, size_t want)
{
    if (got == want) {
        return 1;
    }
    return 0;
}

int main(void)
{
    static const uint8_t vex[] = { 0xC5, 0xF8, 0x58, 0xC1 };
    static const uint8_t evex[] = { 0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC0 };
    static const uint8_t nop10[] = {
        0x66, 0x66, 0x0F, 0x1F, 0x84, 0x00, 0, 0, 0, 0
    };
    static const uint8_t lea32[] = { 0x8D, 0x04, 0x15, 0, 0, 0, 0 };
    static const uint8_t lea_reg[] = { 0x8D, 0xC0 };
    static const uint8_t overlength[] = {
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x0F, 0x1F, 0x00
    };
    static const uint8_t truncated[] = { 0x66 };

    if (!expect("x64 vex", lendiza_disasm_x64(vex, sizeof vex), 4)) return 1;
    if (!expect("x64 evex", lendiza_disasm_x64(evex, sizeof evex), 6)) return 2;
    if (!expect("x64 nop10", lendiza_disasm_x64(nop10, sizeof nop10), 10)) return 3;
    if (!expect("x86 lea32", lendiza_disasm_x86(lea32, sizeof lea32), 7)) return 4;
    if (!expect("x64 invalid lea", lendiza_disasm_x64(lea_reg, sizeof lea_reg),
                LENDIZA_ERR_UNDEFINED_INSTRUCTION)) return 5;
    if (!expect("x64 overlong", lendiza_disasm_x64(overlength, 15),
                LENDIZA_ERR_UNDEFINED_INSTRUCTION)) return 6;
    if (!expect("x64 truncated", lendiza_disasm_x64(truncated, sizeof truncated),
                LENDIZA_ERR_INSUFFICIENT_BUFFER)) return 7;
    if (!expect("null", lendiza_disasm_x86(NULL, 4),
                LENDIZA_ERR_INSUFFICIENT_BUFFER)) return 8;
    return 0;
}
